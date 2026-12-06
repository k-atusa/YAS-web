package routes

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"yas-web-backend/internal/config"
	"yas-web-backend/internal/db"
	"yas-web-backend/internal/middleware"
	"yas-web-backend/internal/models"
	"yas-web-backend/internal/webauthn"

	"github.com/go-chi/chi/v5"
)

const challengeTTL = 5 * time.Minute

func WebAuthnRouter() http.Handler {
	r := chi.NewRouter()
	authRateLimit := middleware.RateLimit(30, time.Minute)

	// Public passkey-only account login routes (independent of WebAuthn PRF)
	r.With(authRateLimit).Post("/login-options", handleLoginOptions)
	r.With(authRateLimit).Post("/login-verify", handleLoginVerify)

	// Authenticated passkey management & PRF key-unlock routes
	r.Group(func(authed chi.Router) {
		authed.Use(middleware.RequireAuth)
		authed.Get("/credentials", handleListCredentials)
		authed.Delete("/credentials", handleDeleteCredential)
		authed.Post("/credentials/delete", handleDeleteCredential)
		authed.Put("/credentials/master-key", handleUpdateCredentialMasterKey)
		authed.With(authRateLimit).Post("/register-options", handleRegisterOptions)
		authed.Post("/register-verify", handleRegisterVerify)
		authed.With(authRateLimit).Post("/authenticate-options", handleAuthenticateOptions)
		authed.Post("/authenticate-verify", handleAuthenticateVerify)
	})

	return r
}

func verifyAssertionAgainstCredential(
	cred *models.WebAuthnCredential,
	challenge string,
	clientDataJSONB64 string,
	authenticatorDataB64 string,
	signatureB64 string,
) (int, error) {
	cdataBytes, err := webauthn.DecodeBase64Flexible(clientDataJSONB64)
	if err != nil {
		return 0, errors.New("Invalid clientDataJSON base64")
	}
	if err := webauthn.VerifyClientData(cdataBytes, "webauthn.get", challenge); err != nil {
		return 0, fmt.Errorf("ClientData verification failed: %w", err)
	}

	authDataBytes, err := webauthn.DecodeBase64Flexible(authenticatorDataB64)
	if err != nil {
		return 0, errors.New("Invalid authenticatorData base64")
	}
	newCounter, err := webauthn.VerifyAuthenticatorData(authDataBytes, config.App.Domain, cred.Counter)
	if err != nil {
		return 0, fmt.Errorf("AuthenticatorData verification failed: %w", err)
	}

	sigBytes, err := webauthn.DecodeBase64Flexible(signatureB64)
	if err != nil {
		return 0, errors.New("Invalid signature base64")
	}
	if err := webauthn.VerifySignature(cred.PublicKey, authDataBytes, cdataBytes, sigBytes); err != nil {
		return 0, errors.New("Signature verification failed: invalid passkey signature")
	}

	return newCounter, nil
}

func handleLoginOptions(w http.ResponseWriter, r *http.Request) {
	challenge := webauthn.GenerateChallenge()
	challengeID, err := db.CreateWebAuthnChallenge("login", "", challenge, challengeTTL)
	if err != nil {
		log.Printf("WebAuthn login-options failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "패스키 로그인 옵션을 생성하지 못했습니다"})
		return
	}

	options := webauthn.GenerateLoginOptions(challenge)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"challengeId": challengeID,
		"options":     options,
	})
}

func handleLoginVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChallengeID       string `json:"challengeId"`
		CredentialID      string `json:"credentialId"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Invalid payload"})
		return
	}
	if body.ChallengeID == "" || body.CredentialID == "" || body.ClientDataJSON == "" || body.AuthenticatorData == "" || body.Signature == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "challengeId, credentialId, clientDataJSON, authenticatorData, and signature are required"})
		return
	}

	challenge, err := db.ConsumeWebAuthnChallenge(body.ChallengeID, "login", "")
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "유효하지 않거나 만료된 로그인 요청입니다"})
		return
	}

	credID, err := webauthn.NormalizeCredentialID(body.CredentialID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	cred, err := db.GetWebAuthnCredentialByID(credID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "등록되지 않은 패스키입니다"})
			return
		}
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "패스키 조회에 실패했습니다"})
		return
	}

	newCounter, err := verifyAssertionAgainstCredential(cred, challenge, body.ClientDataJSON, body.AuthenticatorData, body.Signature)
	if err != nil {
		log.Printf("[WebAuthn] Login assertion failed: %v", err)
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": err.Error()})
		return
	}

	if err := db.UpdateWebAuthnCredentialCounter(cred.ID, newCounter); err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "패스키 로그인 처리에 실패했습니다"})
		return
	}

	user, err := db.GetUserByID(cred.UserID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "사용자 정보를 찾을 수 없습니다"})
		return
	}

	writeLoginResponse(w, user)
}

func handleListCredentials(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	creds, err := db.ListWebAuthnCredentialsByUserID(reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to fetch credentials"})
		return
	}

	type credItem struct {
		ID           string    `json:"id"`
		Name         string    `json:"name"`
		Transports   []string  `json:"transports,omitempty"`
		HasMasterKey bool      `json:"hasMasterKey"`
		CreatedAt    time.Time `json:"createdAt"`
	}

	items := make([]credItem, 0, len(creds))
	for i, c := range creds {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			name = fmt.Sprintf("패스키 %d", i+1)
		}
		items = append(items, credItem{
			ID:           c.ID,
			Name:         name,
			Transports:   c.Transports,
			HasMasterKey: c.EncryptedMasterKey != nil && c.EncryptedMasterKey.CipherText != "",
			CreatedAt:    c.CreatedAt,
		})
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]any{"credentials": items})
}

func handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	credID := strings.TrimSpace(r.URL.Query().Get("id"))
	if credID == "" {
		var body struct {
			CredentialID string `json:"credentialId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		credID = strings.TrimSpace(body.CredentialID)
	}
	if credID == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "credentialId is required"})
		return
	}

	normalizedID, err := webauthn.NormalizeCredentialID(credID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	if err := db.DeleteWebAuthnCredential(normalizedID, reqUser.Sub); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			middleware.WriteJSON(w, http.StatusNotFound, map[string]string{"message": "패스키를 찾을 수 없습니다"})
			return
		}
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "패스키 삭제에 실패했습니다"})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]string{"message": "패스키가 삭제되었습니다"})
}

func handleUpdateCredentialMasterKey(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	var body struct {
		CredentialID       string                   `json:"credentialId"`
		EncryptedMasterKey *models.WrappedMasterKey `json:"encryptedMasterKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.CredentialID == "" || body.EncryptedMasterKey == nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Invalid payload"})
		return
	}
	if body.EncryptedMasterKey.CipherText == "" || body.EncryptedMasterKey.IV == "" || body.EncryptedMasterKey.Salt == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "encryptedMasterKey fields are required"})
		return
	}

	normalizedID, err := webauthn.NormalizeCredentialID(body.CredentialID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	if err := db.UpdateWebAuthnCredentialMasterKey(normalizedID, reqUser.Sub, body.EncryptedMasterKey); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			middleware.WriteJSON(w, http.StatusNotFound, map[string]string{"message": "Credential not found"})
			return
		}
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to save credential"})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]string{"message": "Master key bound to passkey"})
}

func handleRegisterOptions(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	user, err := db.GetUserByID(reqUser.Sub)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			middleware.WriteJSON(w, http.StatusNotFound, map[string]string{"message": "User not found"})
			return
		}
		log.Printf("WebAuthn register-options failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to generate registration options"})
		return
	}

	creds, err := db.ListWebAuthnCredentialsByUserID(user.ID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to generate registration options"})
		return
	}

	challenge := webauthn.GenerateChallenge()
	challengeID, err := db.CreateWebAuthnChallenge("register", user.ID, challenge, challengeTTL)
	if err != nil {
		log.Printf("WebAuthn register-options challenge save failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to generate registration options"})
		return
	}

	options := webauthn.GenerateRegistrationOptions(user.Username, user.ID, challenge, creds...)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"challengeId": challengeID,
		"options":     options,
	})
}

func handleRegisterVerify(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	var body struct {
		ChallengeID        string                   `json:"challengeId"`
		CredentialID       string                   `json:"credentialId"`
		Name               string                   `json:"name"`
		PublicKey          string                   `json:"publicKey"`
		ClientDataJSON     string                   `json:"clientDataJSON"`
		Counter            *int                     `json:"counter"`
		Transports         []string                 `json:"transports"`
		EncryptedMasterKey *models.WrappedMasterKey `json:"encryptedMasterKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Invalid payload"})
		return
	}
	if body.ChallengeID == "" || body.CredentialID == "" || body.PublicKey == "" || body.ClientDataJSON == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "challengeId, credentialId, publicKey, and clientDataJSON are required"})
		return
	}
	if len(body.CredentialID) > 1024 || len(body.PublicKey) > 4096 || len(body.Name) > 120 {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "패스키 입력 길이가 허용 범위를 초과했습니다"})
		return
	}
	if body.EncryptedMasterKey != nil && (body.EncryptedMasterKey.CipherText == "" || body.EncryptedMasterKey.IV == "" || body.EncryptedMasterKey.Salt == "") {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "encryptedMasterKey fields are required"})
		return
	}

	activeChallenge, err := db.ConsumeWebAuthnChallenge(body.ChallengeID, "register", reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "No active registration challenge found"})
		return
	}

	cdataBytes, err := webauthn.DecodeBase64Flexible(body.ClientDataJSON)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Invalid clientDataJSON base64"})
		return
	}
	if err := webauthn.VerifyClientData(cdataBytes, "webauthn.create", activeChallenge); err != nil {
		log.Printf("[WebAuthn] Register ClientData verification failed: %v", err)
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Registration challenge failed: " + err.Error()})
		return
	}

	if err := webauthn.ValidatePublicKey(body.PublicKey); err != nil {
		log.Printf("[WebAuthn] Invalid public key: %v", err)
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Invalid public key: " + err.Error()})
		return
	}

	credID, err := webauthn.NormalizeCredentialID(body.CredentialID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	if _, err := db.GetWebAuthnCredentialByID(credID); err == nil {
		middleware.WriteJSON(w, http.StatusConflict, map[string]string{"message": "이미 등록된 패스키입니다"})
		return
	} else if !errors.Is(err, db.ErrNotFound) {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to verify credential"})
		return
	}

	existingCreds, err := db.ListWebAuthnCredentialsByUserID(reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to verify credential"})
		return
	}

	initialCounter := 0
	if body.Counter != nil && *body.Counter >= 0 {
		initialCounter = *body.Counter
	}

	credName := strings.TrimSpace(body.Name)
	if credName == "" {
		credName = fmt.Sprintf("패스키 %d", len(existingCreds)+1)
	}

	if err := db.CreateWebAuthnCredential(models.WebAuthnCredential{
		ID:                 credID,
		UserID:             reqUser.Sub,
		Name:               credName,
		PublicKey:          body.PublicKey,
		Counter:            initialCounter,
		Transports:         body.Transports,
		EncryptedMasterKey: body.EncryptedMasterKey,
		CreatedAt:          time.Now().UTC(),
	}); err != nil {
		if errors.Is(err, db.ErrConflict) {
			middleware.WriteJSON(w, http.StatusConflict, map[string]string{"message": "이미 등록된 패스키입니다"})
			return
		}
		log.Printf("WebAuthn register-verify failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to verify credential"})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"message":      "Credential registered successfully",
		"credentialId": credID,
		"name":         credName,
	})
}

func handleAuthenticateOptions(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	var body struct {
		CredentialID string `json:"credentialId"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	creds, err := db.ListWebAuthnCredentialsByUserID(reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to generate authentication options"})
		return
	}
	if len(creds) == 0 {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "No WebAuthn credentials registered"})
		return
	}

	var allowed []models.WebAuthnCredential
	if body.CredentialID != "" {
		normID, err := webauthn.NormalizeCredentialID(body.CredentialID)
		if err != nil {
			middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
			return
		}
		for _, c := range creds {
			if c.ID == normID {
				allowed = append(allowed, c)
			}
		}
		if len(allowed) == 0 {
			middleware.WriteJSON(w, http.StatusNotFound, map[string]string{"message": "패스키를 찾을 수 없습니다"})
			return
		}
	} else {
		for _, c := range creds {
			if c.EncryptedMasterKey != nil && c.EncryptedMasterKey.CipherText != "" {
				allowed = append(allowed, c)
			}
		}
		if len(allowed) == 0 {
			middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "마스터키가 연동된 패스키가 없습니다"})
			return
		}
	}

	challenge := webauthn.GenerateChallenge()
	challengeID, err := db.CreateWebAuthnChallenge("unlock", reqUser.Sub, challenge, challengeTTL)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to generate authentication options"})
		return
	}

	options := webauthn.GenerateAuthenticationOptions(challenge, allowed)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"challengeId": challengeID,
		"options":     options,
	})
}

func handleAuthenticateVerify(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
		return
	}

	var body struct {
		ChallengeID       string `json:"challengeId"`
		CredentialID      string `json:"credentialId"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Invalid payload"})
		return
	}
	if body.ChallengeID == "" || body.CredentialID == "" || body.ClientDataJSON == "" || body.AuthenticatorData == "" || body.Signature == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "challengeId, credentialId, clientDataJSON, authenticatorData, and signature are required"})
		return
	}

	activeChallenge, err := db.ConsumeWebAuthnChallenge(body.ChallengeID, "unlock", reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "No active authentication challenge found"})
		return
	}

	credID, err := webauthn.NormalizeCredentialID(body.CredentialID)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	cred, err := db.GetWebAuthnCredentialByID(credID)
	if err != nil || cred.UserID != reqUser.Sub {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "Credential not found"})
		return
	}

	newCounter, err := verifyAssertionAgainstCredential(cred, activeChallenge, body.ClientDataJSON, body.AuthenticatorData, body.Signature)
	if err != nil {
		log.Printf("[WebAuthn] Unlock assertion failed: %v", err)
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	if err := db.UpdateWebAuthnCredentialCounter(cred.ID, newCounter); err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to verify authentication"})
		return
	}

	token, expiresAt, err := webauthn.GenerateVerificationToken(reqUser.Sub, 60)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "Failed to verify authentication"})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"token":              token,
		"expiresAt":          expiresAt,
		"verified":           true,
		"credentialId":       cred.ID,
		"encryptedMasterKey": cred.EncryptedMasterKey,
	})
}
