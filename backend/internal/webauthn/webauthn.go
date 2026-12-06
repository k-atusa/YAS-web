package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"yas-web-backend/internal/config"
	"yas-web-backend/internal/models"

	"github.com/golang-jwt/jwt/v5"
)

var (
	consumedTokensMu sync.Mutex
	consumedTokens   = make(map[string]time.Time)
)

func GenerateChallenge() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func GenerateRegistrationOptions(username, userID, challenge string, existingCredentials ...models.WebAuthnCredential) map[string]any {
	excludeCreds := make([]map[string]any, 0, len(existingCredentials))
	for _, cred := range existingCredentials {
		excludeCreds = append(excludeCreds, map[string]any{
			"type": "public-key",
			"id":   cred.ID,
		})
	}

	return map[string]any{
		"challenge": challenge,
		"rp": map[string]any{
			"name": "YAS Web",
			"id":   config.App.Domain,
		},
		"user": map[string]any{
			"id":          base64.RawURLEncoding.EncodeToString([]byte(userID)),
			"name":        username,
			"displayName": username,
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": -7},   // ES256
			{"type": "public-key", "alg": -257}, // RS256
		},
		"timeout":            60000,
		"attestation":        "none",
		"excludeCredentials": excludeCreds,
		"authenticatorSelection": map[string]any{
			"residentKey":        "required",
			"requireResidentKey": true,
			"userVerification":   "required",
		},
	}
}

func GenerateLoginOptions(challenge string) map[string]any {
	return map[string]any{
		"challenge":        challenge,
		"rpId":             config.App.Domain,
		"timeout":          60000,
		"userVerification": "required",
		"allowCredentials": []any{},
	}
}

func GenerateAuthenticationOptions(challenge string, allowedCredentials []models.WebAuthnCredential) map[string]any {
	allowCreds := make([]map[string]any, 0, len(allowedCredentials))
	for _, cred := range allowedCredentials {
		item := map[string]any{
			"type": "public-key",
			"id":   cred.ID,
		}
		if len(cred.Transports) > 0 {
			item["transports"] = cred.Transports
		}
		allowCreds = append(allowCreds, item)
	}

	return map[string]any{
		"challenge":        challenge,
		"timeout":          60000,
		"userVerification": "required",
		"allowCredentials": allowCreds,
	}
}

func NormalizeCredentialID(id string) (string, error) {
	b, err := DecodeBase64Flexible(id)
	if err != nil || len(b) == 0 {
		return "", errors.New("invalid credentialId base64")
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
func DecodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

type CollectedClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func VerifyClientData(clientDataJSONBytes []byte, expectedType, storedChallenge string) error {
	var cdata CollectedClientData
	if err := json.Unmarshal(clientDataJSONBytes, &cdata); err != nil {
		return errors.New("malformed clientDataJSON")
	}
	if cdata.Type != expectedType {
		return fmt.Errorf("unexpected clientData type: got %q, expected %q", cdata.Type, expectedType)
	}

	clientChalBytes, err := DecodeBase64Flexible(cdata.Challenge)
	if err != nil {
		return errors.New("invalid challenge in clientDataJSON")
	}
	storedChalBytes, err := DecodeBase64Flexible(storedChallenge)
	if err != nil {
		return errors.New("invalid stored challenge")
	}
	if !bytes.Equal(clientChalBytes, storedChalBytes) {
		return errors.New("challenge mismatch")
	}

	if cdata.Origin == "" {
		return errors.New("missing origin in clientDataJSON")
	}
	parsedOrigin, err := url.Parse(cdata.Origin)
	if err != nil || (parsedOrigin.Scheme != "https" && parsedOrigin.Scheme != "http") {
		return fmt.Errorf("invalid origin: %q", cdata.Origin)
	}
	host := parsedOrigin.Hostname()
	if config.App.Domain != "" && config.App.Domain != "localhost" {
		if !strings.EqualFold(host, config.App.Domain) {
			return fmt.Errorf("origin mismatch: got %q, expected domain %q", cdata.Origin, config.App.Domain)
		}
	} else {
		if host != "localhost" && host != "127.0.0.1" {
			return fmt.Errorf("origin mismatch for localhost: got %q", cdata.Origin)
		}
	}
	return nil
}

func VerifyAuthenticatorData(authData []byte, expectedRPID string, storedCounter int) (int, error) {
	if len(authData) < 37 {
		return 0, errors.New("authenticatorData too short (must be at least 37 bytes)")
	}

	expectedHash := sha256.Sum256([]byte(expectedRPID))
	if !bytes.Equal(authData[0:32], expectedHash[:]) {
		if expectedRPID != "" && expectedRPID != "localhost" {
			return 0, errors.New("rpIdHash mismatch")
		}
		localHash := sha256.Sum256([]byte("localhost"))
		if !bytes.Equal(authData[0:32], localHash[:]) {
			return 0, errors.New("rpIdHash mismatch")
		}
	}

	flags := authData[32]
	if flags&0x01 == 0 {
		return 0, errors.New("user present (UP) flag not set")
	}
	if flags&0x04 == 0 {
		return 0, errors.New("user verified (UV) flag not set")
	}

	newCounter := int(binary.BigEndian.Uint32(authData[33:37]))
	if storedCounter > 0 && newCounter <= storedCounter {
		return 0, errors.New("invalid counter: potential cloned authenticator")
	}

	return newCounter, nil
}

func ValidatePublicKey(pubKeyBase64 string) error {
	pubKeyBytes, err := DecodeBase64Flexible(pubKeyBase64)
	if err != nil {
		return errors.New("invalid public key base64")
	}
	pub, err := x509.ParsePKIXPublicKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("invalid SPKI public key: %w", err)
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		return nil
	default:
		return fmt.Errorf("unsupported public key type: %T (must be ECDSA or RSA)", pub)
	}
}

func VerifySignature(storedPubKeyBase64 string, authData, clientDataJSONBytes, sigBytes []byte) error {
	pubKeyBytes, err := DecodeBase64Flexible(storedPubKeyBase64)
	if err != nil {
		return errors.New("invalid stored public key base64")
	}

	pub, err := x509.ParsePKIXPublicKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("failed to parse stored public key: %w", err)
	}

	cdataHash := sha256.Sum256(clientDataJSONBytes)
	signedData := make([]byte, 0, len(authData)+32)
	signedData = append(signedData, authData...)
	signedData = append(signedData, cdataHash[:]...)

	digest := sha256.Sum256(signedData)

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest[:], sigBytes) {
			return errors.New("ECDSA signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sigBytes); err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type: %T", pub)
	}
}

// GenerateVerificationToken issues a signed token certifying successful WebAuthn or password verification.
func GenerateVerificationToken(userID string, expirySeconds int) (string, time.Time, error) {
	if expirySeconds <= 0 {
		expirySeconds = 60
	}
	now := time.Now().UTC()
	expiresAt := now.Add(time.Duration(expirySeconds) * time.Second)

	claims := jwt.MapClaims{
		"sub":  userID,
		"type": "webauthn_verified",
		"iat":  now.Unix(),
		"exp":  expiresAt.Unix(),
		"jti":  GenerateChallenge(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(config.App.JWTSecret))
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}

// VerifyAndConsumeVerificationToken verifies a single-use verification token and consumes its jti so it cannot be replayed.
func VerifyAndConsumeVerificationToken(tokenStr, expectedUserID string) error {
	tokenStr = strings.TrimSpace(tokenStr)
	if tokenStr == "" {
		return errors.New("missing verification token")
	}

	tok, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(config.App.JWTSecret), nil
	})
	if err != nil || !tok.Valid {
		return errors.New("invalid or expired verification token")
	}

	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return errors.New("invalid verification token claims")
	}

	tokType, _ := claims["type"].(string)
	if tokType != "webauthn_verified" {
		return errors.New("invalid token type")
	}

	sub, _ := claims["sub"].(string)
	if sub == "" || (expectedUserID != "" && sub != expectedUserID) {
		return errors.New("verification token user mismatch")
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return errors.New("missing token jti")
	}

	now := time.Now().UTC()
	consumedTokensMu.Lock()
	defer consumedTokensMu.Unlock()

	for k, exp := range consumedTokens {
		if now.After(exp) {
			delete(consumedTokens, k)
		}
	}

	if _, used := consumedTokens[jti]; used {
		return errors.New("verification token already used")
	}

	consumedTokens[jti] = now.Add(5 * time.Minute)
	return nil
}
