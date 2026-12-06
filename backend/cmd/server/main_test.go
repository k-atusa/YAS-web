package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"yas-web-backend/internal/config"
	"yas-web-backend/internal/db"
	"yas-web-backend/internal/webauthn"
	"yas-web-backend/internal/webui"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/sha3"
)

func setupTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	tmpDir := t.TempDir()

	config.App = config.Config{
		Port:      4000,
		DBPath:    filepath.Join(tmpDir, "test.db"),
		JWTSecret: "test-secret-key",
		Domain:    "localhost",
	}

	if err := db.Connect(config.App.DBPath); err != nil {
		t.Fatalf("failed to connect db: %v", err)
	}
	t.Cleanup(func() {
		if db.DB != nil {
			_ = db.DB.Close()
		}
	})

	r, err := newRouter()
	if err != nil {
		t.Fatalf("failed to build router: %v", err)
	}

	return httptest.NewServer(r)
}

func makeTestAuthSalt(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand failed: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func deriveTestAuthVerifier(password, authSaltB64 string) string {
	salt, _ := base64.StdEncoding.DecodeString(authSaltB64)
	mac := hmac.New(sha3.New512, salt)
	mac.Write([]byte("TEST_CLIENT_ARG2ST:"))
	mac.Write([]byte(password))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)[:32])
}

func fetchLoginParams(t *testing.T, client *http.Client, baseURL, username string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username})
	resp, err := client.Post(baseURL+"/api/auth/login-params", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login-params failed for %s: err=%v status=%d", username, err, resp.StatusCode)
	}
	defer resp.Body.Close()
	var res struct {
		AuthSalt string `json:"authSalt"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)
	decoded, err := base64.StdEncoding.DecodeString(res.AuthSalt)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("expected 32-byte authSalt for %s, got len=%d err=%v", username, len(decoded), err)
	}
	return res.AuthSalt
}

func signWebAuthnAssertion(
	t *testing.T,
	key *ecdsa.PrivateKey,
	challenge string,
	origin string,
	rpID string,
	flags byte,
	counter uint32,
) (clientDataJSONB64, authDataB64, sigB64 string) {
	t.Helper()
	cdataJSON := fmt.Sprintf(`{"type":"webauthn.get","challenge":"%s","origin":"%s"}`, challenge, origin)
	cdataBytes := []byte(cdataJSON)

	rpIdHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[0:32], rpIdHash[:])
	authData[32] = flags
	binary.BigEndian.PutUint32(authData[33:37], counter)

	cdataHash := sha256.Sum256(cdataBytes)
	signedData := append(authData, cdataHash[:]...)
	digest := sha256.Sum256(signedData)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	return base64.StdEncoding.EncodeToString(cdataBytes),
		base64.StdEncoding.EncodeToString(authData),
		base64.StdEncoding.EncodeToString(signature)
}

func assertStatus(t *testing.T, resp *http.Response, err error, want int, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s request failed: %v", label, err)
	}
	if resp.StatusCode != want {
		resp.Body.Close()
		t.Fatalf("%s failed: got status=%d, want=%d", label, resp.StatusCode, want)
	}
}

func TestEndToEndFlow(t *testing.T) {
	ts := setupTestServer(t)
	defer ts.Close()

	client := ts.Client()

	// 1. Health check & Embedded Frontend HTML check (when built into internal/webui/static)
	resp, err := client.Get(ts.URL + "/api/health")
	assertStatus(t, resp, err, http.StatusOK, "health check")
	resp.Body.Close()

	if staticFS, err := webui.FS(); err == nil {
		if _, statErr := fs.Stat(staticFS, "index.html"); statErr == nil {
			resp, err = client.Get(ts.URL + "/")
			assertStatus(t, resp, err, http.StatusOK, "embedded frontend root")
			var htmlBuf bytes.Buffer
			_, _ = htmlBuf.ReadFrom(resp.Body)
			resp.Body.Close()
			if !strings.Contains(htmlBuf.String(), "<div id=\"root\"></div>") {
				t.Fatalf("expected embedded index.html, got: %s", htmlBuf.String())
			}
		} else {
			t.Log("skipping embedded index.html assertion (frontend dist not copied to internal/webui/static)")
		}
	}

	// 2. Client-side arg2st Signup for Alice & Bob (no plaintext password sent)
	userSalts := map[string]string{}
	for _, u := range []string{"alice", "bob"} {
		authSalt := makeTestAuthSalt(t)
		userSalts[u] = authSalt
		verifier := deriveTestAuthVerifier("StrongPassword1!", authSalt)
		body, _ := json.Marshal(map[string]string{
			"username":     u,
			"authSalt":     authSalt,
			"authVerifier": verifier,
		})
		resp, err := client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("signup %s failed: %v, status=%d", u, err, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 2.1 Anti-enumeration check: unknown user also receives 200 OK with deterministic 32-byte fake authSalt
	fakeSalt1 := fetchLoginParams(t, client, ts.URL, "unknownuser99")
	fakeSalt2 := fetchLoginParams(t, client, ts.URL, "unknownuser99")
	if fakeSalt1 != fakeSalt2 {
		t.Fatalf("expected deterministic fake authSalt for unknown user")
	}

	// 3. Login Alice using client-derived authVerifier
	aliceAuthSalt := fetchLoginParams(t, client, ts.URL, "alice")
	if aliceAuthSalt != userSalts["alice"] {
		t.Fatalf("login-params returned unexpected authSalt")
	}
	aliceVerifier := deriveTestAuthVerifier("StrongPassword1!", aliceAuthSalt)

	// Wrong verifier rejected
	badLoginBody, _ := json.Marshal(map[string]string{
		"username":     "alice",
		"authVerifier": deriveTestAuthVerifier("WrongPassword!", aliceAuthSalt),
	})
	resp, err = client.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(badLoginBody))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login with wrong authVerifier must fail with 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Valid login succeeds
	loginBody, _ := json.Marshal(map[string]string{
		"username":     "alice",
		"authVerifier": aliceVerifier,
	})
	resp, err = client.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginBody))
	assertStatus(t, resp, err, http.StatusOK, "alice login")
	var loginRes struct {
		Token               string `json:"token"`
		R0Salt              string `json:"r0Salt"`
		HasPasskey          bool   `json:"hasPasskey"`
		HasMasterKeyPasskey bool   `json:"hasMasterKeyPasskey"`
		User                struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"user"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	resp.Body.Close()
	if loginRes.Token == "" || loginRes.HasPasskey || loginRes.HasMasterKeyPasskey {
		t.Fatalf("expected JWT token and hasPasskey=false/hasMasterKeyPasskey=false, got token=%q hasPasskey=%v hasMasterKeyPasskey=%v", loginRes.Token, loginRes.HasPasskey, loginRes.HasMasterKeyPasskey)
	}
	r0SaltBytes, err := base64.StdEncoding.DecodeString(loginRes.R0Salt)
	if err != nil || len(r0SaltBytes) != 32 {
		t.Fatalf("expected 32-byte random r0Salt on login, got len=%d, err=%v", len(r0SaltBytes), err)
	}

	// 4. Verify weak PBKDF2 KDF is rejected (400 Bad Request)
	salt := []byte("0123456789abcdef")
	iv := []byte("0123456789ab")
	weakPayload, _ := json.Marshal(map[string]any{
		"username":  "alice",
		"publicKey": base64.StdEncoding.EncodeToString([]byte("test-pqc1-public-key-placeholder-bytes-0123456789")),
		"encryptedPrivateKey": map[string]string{
			"cipherText": base64.StdEncoding.EncodeToString([]byte("ciphertext")),
			"iv":         base64.StdEncoding.EncodeToString(iv),
		},
		"kdf": map[string]any{
			"algorithm":  "PBKDF2",
			"salt":       base64.StdEncoding.EncodeToString(salt),
			"iterations": 1000,
			"keyLength":  32,
			"hash":       "SHA-256",
		},
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/accounts", bytes.NewReader(weakPayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("weak PBKDF2 should be rejected with 400, got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4.1 Upload Alice's Account (Encrypted Private Key with arg2st-prf / arg2st)
	prfSecret := []byte("0123456789abcdef0123456789abcdef")
	aesKey := argon2.IDKey(prfSecret, salt, 3, 65536, 4, 32)
	block, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(block)
	plainPrivKey := base64.StdEncoding.EncodeToString([]byte("test-pqc1-private-key-placeholder-bytes-0123456789"))
	sealed := gcm.Seal(nil, iv, []byte(plainPrivKey), nil)

	accPayload, _ := json.Marshal(map[string]any{
		"username":  "alice",
		"publicKey": base64.StdEncoding.EncodeToString([]byte("test-pqc1-public-key-placeholder-bytes-0123456789")),
		"encryptedPrivateKey": map[string]string{
			"cipherText": base64.StdEncoding.EncodeToString(sealed),
			"iv":         base64.StdEncoding.EncodeToString(iv),
		},
		"kdf": map[string]any{
			"algorithm":   "arg2st-prf",
			"salt":        base64.StdEncoding.EncodeToString(salt),
			"iterations":  3,
			"memoryCost":  262144,
			"parallelism": 6,
			"keyLength":   32,
			"hash":        "SHA3-512",
		},
	})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/accounts", bytes.NewReader(accPayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("save account failed: %v, status=%d", err, resp.StatusCode)
	}
	resp.Body.Close()

	// 5. Zero-Knowledge: Verify that server has NO decrypt endpoint (must return 404)
	decBody, _ := json.Marshal(map[string]string{"username": "alice"})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/accounts/decrypt", bytes.NewReader(decBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("server must not expose a decrypt endpoint (Zero-Knowledge), got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// 5.1 Verify public lookup GET /api/accounts/username/alice does NOT leak encryptedPrivateKey or kdf
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/accounts/username/alice", nil)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("get account failed: %v, status=%d", err, resp.StatusCode)
	}
	var rawPublicAcc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&rawPublicAcc)
	resp.Body.Close()
	if _, leaked := rawPublicAcc["encryptedPrivateKey"]; leaked {
		t.Fatalf("public endpoint must NOT expose encryptedPrivateKey")
	}
	if _, leaked := rawPublicAcc["kdf"]; leaked {
		t.Fatalf("public endpoint must NOT expose kdf")
	}
	if rawPublicAcc["hasPrivateKey"] != true {
		t.Fatalf("expected hasPrivateKey=true on public account metadata")
	}

	// 5.2 Verify GET /api/accounts/me/vault without JWT is rejected with 401
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/accounts/me/vault", nil)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated vault access must return 401, got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. WebAuthn: Login-only Passkey + PRF Key-Unlock Passkey + Passkey-Only Account Login
	authenticatorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}
	pubKeyDer, err := x509.MarshalPKIXPublicKey(&authenticatorKey.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal pkix: %v", err)
	}
	credID1 := base64.StdEncoding.EncodeToString([]byte("alice/passkey+cred-1"))
	credID2 := base64.StdEncoding.EncodeToString([]byte("alice/passkey+cred-2"))
	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKeyDer)

	// 6.1 Register Passkey 1 (with PRF wrapped Master Key)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/register-options", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn register-options failed: %v, status=%d", err, resp.StatusCode)
	}
	var regOptions struct {
		ChallengeID string `json:"challengeId"`
		Options     struct {
			Challenge string `json:"challenge"`
		} `json:"options"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&regOptions)
	resp.Body.Close()

	regClientDataJSON := fmt.Sprintf(`{"type":"webauthn.create","challenge":"%s","origin":"http://localhost:4000"}`, regOptions.Options.Challenge)
	regVerifyBody, _ := json.Marshal(map[string]any{
		"challengeId":    regOptions.ChallengeID,
		"credentialId":   credID1,
		"publicKey":      pubKeyB64,
		"clientDataJSON": base64.StdEncoding.EncodeToString([]byte(regClientDataJSON)),
		"counter":        1,
		"transports":     []string{"internal"},
		"name":           "MacBook Touch ID",
		"encryptedMasterKey": map[string]string{
			"cipherText": base64.StdEncoding.EncodeToString([]byte("wrapped-master-key-1")),
			"iv":         base64.StdEncoding.EncodeToString(iv),
			"salt":       base64.StdEncoding.EncodeToString(salt),
		},
	})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/register-verify", bytes.NewReader(regVerifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn register-verify failed: %v, status=%d", err, resp.StatusCode)
	}
	resp.Body.Close()

	// 6.2 Register Passkey 2 (Login-only passkey WITHOUT encryptedMasterKey / PRF)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/register-options", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn register-options 2 failed: %v, status=%d", err, resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&regOptions)
	resp.Body.Close()

	regClientDataJSON2 := fmt.Sprintf(`{"type":"webauthn.create","challenge":"%s","origin":"http://localhost:4000"}`, regOptions.Options.Challenge)
	regVerifyBody2, _ := json.Marshal(map[string]any{
		"challengeId":    regOptions.ChallengeID,
		"credentialId":   credID2,
		"publicKey":      pubKeyB64,
		"clientDataJSON": base64.StdEncoding.EncodeToString([]byte(regClientDataJSON2)),
		"counter":        1,
		"transports":     []string{"hybrid"},
		"name":           "Password Manager Passkey",
	})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/register-verify", bytes.NewReader(regVerifyBody2))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn register-verify 2 (login-only) failed: %v, status=%d", err, resp.StatusCode)
	}
	resp.Body.Close()

	// 6.3 List credentials: cred1 hasMasterKey=true, cred2 hasMasterKey=false, neither leaks encryptedMasterKey
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/webauthn/credentials", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list webauthn credentials failed: %v, status=%d", err, resp.StatusCode)
	}
	var credList struct {
		Credentials []map[string]any `json:"credentials"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&credList)
	resp.Body.Close()
	if len(credList.Credentials) != 2 || credList.Credentials[0]["hasMasterKey"] != true || credList.Credentials[1]["hasMasterKey"] != false {
		t.Fatalf("expected [hasMasterKey=true, hasMasterKey=false], got %+v", credList.Credentials)
	}
	if _, leaked := credList.Credentials[0]["encryptedMasterKey"]; leaked {
		t.Fatalf("GET /api/webauthn/credentials must NOT leak encryptedMasterKey")
	}

	// 6.4 Passkey-Only Account Login (unauthenticated, usernameless, using login-only Passkey 2)
	resp, err = client.Post(ts.URL+"/api/webauthn/login-options", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn login-options failed: %v, status=%d", err, resp.StatusCode)
	}
	var loginOpts struct {
		ChallengeID string `json:"challengeId"`
		Options     struct {
			Challenge string `json:"challenge"`
			RpID      string `json:"rpId"`
		} `json:"options"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginOpts)
	resp.Body.Close()
	if loginOpts.ChallengeID == "" || loginOpts.Options.Challenge == "" || loginOpts.Options.RpID != "localhost" {
		t.Fatalf("unexpected login-options payload: %+v", loginOpts)
	}

	// Negative test: UV flag missing (0x01 instead of 0x05) must fail
	cdataNoUV, authNoUV, sigNoUV := signWebAuthnAssertion(t, authenticatorKey, loginOpts.Options.Challenge, "http://localhost:4000", "localhost", 0x01, 2)
	badUVBody, _ := json.Marshal(map[string]any{
		"challengeId":       loginOpts.ChallengeID,
		"credentialId":      credID2,
		"clientDataJSON":    cdataNoUV,
		"authenticatorData": authNoUV,
		"signature":         sigNoUV,
	})
	resp, err = client.Post(ts.URL+"/api/webauthn/login-verify", "application/json", bytes.NewReader(badUVBody))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("passkey login without UV flag must return 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Replay same consumed challengeId must fail with 400
	resp, err = client.Post(ts.URL+"/api/webauthn/login-verify", "application/json", bytes.NewReader(badUVBody))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replaying consumed login challengeId must return 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Fresh login-options & valid passkey-only login (UP | UV = 0x05)
	resp, err = client.Post(ts.URL+"/api/webauthn/login-options", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn login-options 2 failed: %v, status=%d", err, resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginOpts)
	resp.Body.Close()

	cdataPasskeyLogin, authPasskeyLogin, sigPasskeyLogin := signWebAuthnAssertion(t, authenticatorKey, loginOpts.Options.Challenge, "http://localhost:4000", "localhost", 0x05, 2)
	passkeyLoginVerifyBody, _ := json.Marshal(map[string]any{
		"challengeId":       loginOpts.ChallengeID,
		"credentialId":      credID2,
		"clientDataJSON":    cdataPasskeyLogin,
		"authenticatorData": authPasskeyLogin,
		"signature":         sigPasskeyLogin,
	})
	resp, err = client.Post(ts.URL+"/api/webauthn/login-verify", "application/json", bytes.NewReader(passkeyLoginVerifyBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("passkey-only login-verify failed: %v, status=%d", err, resp.StatusCode)
	}
	var pkLoginRes struct {
		Token               string `json:"token"`
		HasPasskey          bool   `json:"hasPasskey"`
		HasMasterKeyPasskey bool   `json:"hasMasterKeyPasskey"`
		User                struct {
			Username string `json:"username"`
		} `json:"user"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pkLoginRes)
	resp.Body.Close()
	if pkLoginRes.Token == "" || pkLoginRes.User.Username != "alice" || !pkLoginRes.HasPasskey || !pkLoginRes.HasMasterKeyPasskey {
		t.Fatalf("unexpected passkey login response: %+v", pkLoginRes)
	}

	// Verify authenticate-options without credentialId returns ONLY MasterKey-bound credentials (credID1, not login-only credID2)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/authenticate-options", nil)
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	assertStatus(t, resp, err, http.StatusOK, "authenticate-options filter")
	var filteredAuthOpts struct {
		Options struct {
			AllowCredentials []struct {
				ID         string   `json:"id"`
				Transports []string `json:"transports"`
			} `json:"allowCredentials"`
		} `json:"options"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&filteredAuthOpts)
	resp.Body.Close()
	if len(filteredAuthOpts.Options.AllowCredentials) != 1 || filteredAuthOpts.Options.AllowCredentials[0].ID != credID1 {
		t.Fatalf("expected allowCredentials to contain only [%s], got %+v", credID1, filteredAuthOpts.Options.AllowCredentials)
	}

	// Verify authenticate-options with explicit credentialId preserves its registered transports (e.g. "hybrid")
	explicitOptBody, _ := json.Marshal(map[string]string{"credentialId": credID2})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/authenticate-options", bytes.NewReader(explicitOptBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	assertStatus(t, resp, err, http.StatusOK, "authenticate-options explicit credID2")
	_ = json.NewDecoder(resp.Body).Decode(&filteredAuthOpts)
	resp.Body.Close()
	if len(filteredAuthOpts.Options.AllowCredentials) != 1 ||
		filteredAuthOpts.Options.AllowCredentials[0].ID != credID2 ||
		len(filteredAuthOpts.Options.AllowCredentials[0].Transports) != 1 ||
		filteredAuthOpts.Options.AllowCredentials[0].Transports[0] != "hybrid" {
		t.Fatalf("expected explicit credID2 with hybrid transport, got %+v", filteredAuthOpts.Options.AllowCredentials)
	}

	// Delete Passkey 2 using the passkey-issued JWT
	delCredBody, _ := json.Marshal(map[string]string{"credentialId": credID2})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/credentials/delete", bytes.NewReader(delCredBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("delete webauthn credential failed: %v, status=%d", err, resp.StatusCode)
	}
	resp.Body.Close()

	// 6.5 PRF Key-Unlock Authenticate Options + Verify + Vault Access
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/authenticate-options", nil)
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn authenticate-options failed: %v, status=%d", err, resp.StatusCode)
	}
	var authOptions struct {
		ChallengeID string `json:"challengeId"`
		Options     struct {
			Challenge string `json:"challenge"`
		} `json:"options"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&authOptions)
	resp.Body.Close()

	cdataUnlock, authUnlock, sigUnlock := signWebAuthnAssertion(t, authenticatorKey, authOptions.Options.Challenge, "http://localhost:4000", "localhost", 0x05, 3)
	goodVerifyBody, _ := json.Marshal(map[string]any{
		"challengeId":       authOptions.ChallengeID,
		"credentialId":      credID1,
		"clientDataJSON":    cdataUnlock,
		"authenticatorData": authUnlock,
		"signature":         sigUnlock,
	})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/webauthn/authenticate-verify", bytes.NewReader(goodVerifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("webauthn authenticate-verify failed: %v, status=%d", err, resp.StatusCode)
	}
	var authVerifyRes struct {
		Token              string `json:"token"`
		ExpiresAt          string `json:"expiresAt"`
		Verified           bool   `json:"verified"`
		EncryptedMasterKey *struct {
			CipherText string `json:"cipherText"`
		} `json:"encryptedMasterKey"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&authVerifyRes)
	resp.Body.Close()
	if !authVerifyRes.Verified || authVerifyRes.Token == "" || authVerifyRes.EncryptedMasterKey == nil {
		t.Fatalf("expected successful verification and encryptedMasterKey from webauthn authenticate-verify")
	}

	// 6.6 Use one-time verificationToken to fetch encrypted private key vault & decrypt locally
	vaultReqBody, _ := json.Marshal(map[string]string{
		"verificationToken": authVerifyRes.Token,
	})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/accounts/me/vault", bytes.NewReader(vaultReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/accounts/me/vault, got status=%d", resp.StatusCode)
	}
	var fetchedVault struct {
		EncryptedPrivateKey struct {
			CipherText string `json:"cipherText"`
			IV         string `json:"iv"`
		} `json:"encryptedPrivateKey"`
		KDF struct {
			Salt      string `json:"salt"`
			KeyLength int    `json:"keyLength"`
		} `json:"kdf"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&fetchedVault)
	resp.Body.Close()

	fetchedSalt, _ := base64.StdEncoding.DecodeString(fetchedVault.KDF.Salt)
	fetchedIV, _ := base64.StdEncoding.DecodeString(fetchedVault.EncryptedPrivateKey.IV)
	fetchedCipher, _ := base64.StdEncoding.DecodeString(fetchedVault.EncryptedPrivateKey.CipherText)
	clientDerivedKey := argon2.IDKey(prfSecret, fetchedSalt, 3, 65536, 4, uint32(fetchedVault.KDF.KeyLength))
	cBlock, _ := aes.NewCipher(clientDerivedKey)
	cGcm, _ := cipher.NewGCM(cBlock)
	clientDecrypted, err := cGcm.Open(nil, fetchedIV, fetchedCipher, nil)
	if err != nil || string(clientDecrypted) != plainPrivKey {
		t.Fatalf("client-side decryption mismatch: err=%v got=%q", err, string(clientDecrypted))
	}

	// 6.7 Replay verificationToken rejected with 401
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/accounts/me/vault", bytes.NewReader(vaultReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed verificationToken must be rejected with 401, got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// 7. Verify Password & Account Deletion using client-derived authVerifier
	verifyReqBody, _ := json.Marshal(map[string]string{"authVerifier": aliceVerifier})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/auth/verify-password", bytes.NewReader(verifyReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("verify-password with valid authVerifier must return 200, got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	badDelBody, _ := json.Marshal(map[string]string{"authVerifier": deriveTestAuthVerifier("WrongPassword!", aliceAuthSalt)})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/auth/delete-account", bytes.NewReader(badDelBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("delete-account with wrong authVerifier must return 401, got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	goodDelBody, _ := json.Marshal(map[string]string{"authVerifier": aliceVerifier})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/auth/delete-account", bytes.NewReader(goodDelBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("delete-account with valid authVerifier must return 200, got status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = client.Get(ts.URL + "/api/accounts/username/alice")
	assertStatus(t, resp, err, http.StatusNotFound, "deleted user public lookup")
	resp.Body.Close()

	// 7.1 Verify passkey login fails after account deletion
	resp, err = client.Post(ts.URL+"/api/webauthn/login-options", "application/json", nil)
	assertStatus(t, resp, err, http.StatusOK, "login-options after delete")
	_ = json.NewDecoder(resp.Body).Decode(&loginOpts)
	resp.Body.Close()
	cdataDeleted, authDeleted, sigDeleted := signWebAuthnAssertion(t, authenticatorKey, loginOpts.Options.Challenge, "http://localhost:4000", "localhost", 0x05, 4)
	deletedPkBody, _ := json.Marshal(map[string]any{
		"challengeId":       loginOpts.ChallengeID,
		"credentialId":      credID1,
		"clientDataJSON":    cdataDeleted,
		"authenticatorData": authDeleted,
		"signature":         sigDeleted,
	})
	resp, err = client.Post(ts.URL+"/api/webauthn/login-verify", "application/json", bytes.NewReader(deletedPkBody))
	assertStatus(t, resp, err, http.StatusUnauthorized, "passkey login after delete")
	resp.Body.Close()

	// 7.2 Security check: Old JWT of deleted user "alice" MUST remain invalid even if a new "alice" signs up
	newAliceSalt := makeTestAuthSalt(t)
	newAliceSignup, _ := json.Marshal(map[string]string{
		"username":     "alice",
		"authSalt":     newAliceSalt,
		"authVerifier": deriveTestAuthVerifier("StrongPassword2!", newAliceSalt),
	})
	resp, err = client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(newAliceSignup))
	assertStatus(t, resp, err, http.StatusCreated, "re-register alice")
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/webauthn/credentials", nil)
	req.Header.Set("Authorization", "Bearer "+pkLoginRes.Token)
	resp, err = client.Do(req)
	assertStatus(t, resp, err, http.StatusUnauthorized, "stale JWT from deleted alice must be rejected")
	resp.Body.Close()
}

func TestWebAuthnOriginAndRPIDStrictness(t *testing.T) {
	origDomain := config.App.Domain
	config.App.Domain = "example.com"
	defer func() { config.App.Domain = origDomain }()

	chal := webauthn.GenerateChallenge()

	// Spoofed prefix/substring origin must be rejected
	spoofedOrigin := fmt.Sprintf(`{"type":"webauthn.get","challenge":"%s","origin":"https://evil-example.com"}`, chal)
	if err := webauthn.VerifyClientData([]byte(spoofedOrigin), "webauthn.get", chal); err == nil {
		t.Fatalf("expected evil-example.com origin to be rejected for domain example.com")
	}

	validOrigin := fmt.Sprintf(`{"type":"webauthn.get","challenge":"%s","origin":"https://example.com"}`, chal)
	if err := webauthn.VerifyClientData([]byte(validOrigin), "webauthn.get", chal); err != nil {
		t.Fatalf("expected valid origin to pass, got %v", err)
	}

	// Non-localhost domain must reject localhost rpIdHash
	localHash := sha256.Sum256([]byte("localhost"))
	authData := make([]byte, 37)
	copy(authData[0:32], localHash[:])
	authData[32] = 0x05
	if _, err := webauthn.VerifyAuthenticatorData(authData, "example.com", 0); err == nil {
		t.Fatalf("expected localhost rpIdHash to be rejected when expectedRPID is example.com")
	}

	prodHash := sha256.Sum256([]byte("example.com"))
	copy(authData[0:32], prodHash[:])
	if _, err := webauthn.VerifyAuthenticatorData(authData, "example.com", 0); err != nil {
		t.Fatalf("expected example.com rpIdHash to pass, got %v", err)
	}
}

func TestUsernameValidationRules(t *testing.T) {
	ts := setupTestServer(t)
	defer ts.Close()
	client := ts.Client()

	for _, validUser := range []string{"ko", "a1", "abcdefghijklmnop"} {
		authSalt := makeTestAuthSalt(t)
		body, _ := json.Marshal(map[string]string{
			"username":     validUser,
			"authSalt":     authSalt,
			"authVerifier": deriveTestAuthVerifier("StrongPassword1!", authSalt),
		})
		resp, err := client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected valid username %q to succeed (201), got err=%v status=%d", validUser, err, resp.StatusCode)
		}
		resp.Body.Close()
	}

	invalidUsers := []string{"a", "1", "1abc", "abcdefghijklmnopq", `"`, `ab"`, "ab!", "ab_cd", "ab cd", "한글", "ab한"}
	for _, invalidUser := range invalidUsers {
		authSalt := makeTestAuthSalt(t)
		body, _ := json.Marshal(map[string]string{
			"username":     invalidUser,
			"authSalt":     authSalt,
			"authVerifier": deriveTestAuthVerifier("StrongPassword1!", authSalt),
		})
		resp, err := client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected invalid username %q to return 400, got err=%v status=%d", invalidUser, err, resp.StatusCode)
		}
		var errBody map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		resp.Body.Close()
		if !strings.Contains(errBody["message"], "영문으로 시작하는 2~16자") {
			t.Fatalf("expected descriptive username error for %q, got %q", invalidUser, errBody["message"])
		}
	}

	koSalt := fetchLoginParams(t, client, ts.URL, "ko")
	loginBody, _ := json.Marshal(map[string]string{
		"username":     "ko",
		"authVerifier": deriveTestAuthVerifier("StrongPassword1!", koSalt),
	})
	resp, err := client.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login as ko failed: err=%v status=%d", err, resp.StatusCode)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	resp.Body.Close()

	for _, invalidContact := range []string{"1", `"`, "한글", "a!", "abcdefghijklmnopq"} {
		cBody, _ := json.Marshal(map[string]string{
			"contactUsername": invalidContact,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/contacts", bytes.NewReader(cBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+loginRes.Token)
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected invalid contactUsername %q to return 400, got err=%v status=%d", invalidContact, err, resp.StatusCode)
		}
		var errBody map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		resp.Body.Close()
		if !strings.Contains(errBody["message"], "영문으로 시작하는 2~16자") {
			t.Fatalf("expected descriptive contact error for %q, got %q", invalidContact, errBody["message"])
		}
	}
}

func TestHardeningSQLitePragmasCORSContactsJoinAndRateLimit(t *testing.T) {
	ts := setupTestServer(t)
	defer ts.Close()
	client := ts.Client()

	// 1. Verify SQLite PRAGMAs are active on the connection pool
	var fk, busyTimeout int
	var journalMode string
	if err := db.DB.QueryRow(`PRAGMA foreign_keys;`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d (err=%v)", fk, err)
	}
	if err := db.DB.QueryRow(`PRAGMA busy_timeout;`).Scan(&busyTimeout); err != nil || busyTimeout != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d (err=%v)", busyTimeout, err)
	}
	if err := db.DB.QueryRow(`PRAGMA journal_mode;`).Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected journal_mode=wal, got %q (err=%v)", journalMode, err)
	}

	// 2. CORS strictness: allowed localhost vs blocked evil.com
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	resp, err := client.Do(req)
	assertStatus(t, resp, err, http.StatusOK, "cors allowed origin")
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		resp.Body.Close()
		t.Fatalf("expected allowed origin header, got %q", got)
	}
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodOptions, ts.URL+"/api/health", nil)
	req.Header.Set("Origin", "https://evil.com")
	resp, err = client.Do(req)
	assertStatus(t, resp, err, http.StatusForbidden, "cors preflight disallowed origin")
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		resp.Body.Close()
		t.Fatalf("disallowed origin must not receive ACAO header, got %q", got)
	}
	resp.Body.Close()

	// 3. Duplicate signup returns 409 Conflict cleanly (atomic ON CONFLICT)
	salt1 := makeTestAuthSalt(t)
	ver1 := deriveTestAuthVerifier("StrongPassword1!", salt1)
	body1, _ := json.Marshal(map[string]string{"username": "u1", "authSalt": salt1, "authVerifier": ver1})
	resp, err = client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(body1))
	assertStatus(t, resp, err, http.StatusCreated, "first signup u1")
	resp.Body.Close()

	resp, err = client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(body1))
	assertStatus(t, resp, err, http.StatusConflict, "duplicate signup u1")
	resp.Body.Close()

	// 4. Contacts LEFT JOIN returns live public key from keys table after contact rotates key
	salt2 := makeTestAuthSalt(t)
	ver2 := deriveTestAuthVerifier("StrongPassword1!", salt2)
	body2, _ := json.Marshal(map[string]string{"username": "u2", "authSalt": salt2, "authVerifier": ver2})
	resp, err = client.Post(ts.URL+"/api/auth/signup", "application/json", bytes.NewReader(body2))
	assertStatus(t, resp, err, http.StatusCreated, "signup u2")
	resp.Body.Close()

	loginU1Body, _ := json.Marshal(map[string]string{"username": "u1", "authVerifier": ver1})
	resp, err = client.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginU1Body))
	assertStatus(t, resp, err, http.StatusOK, "login u1")
	var u1Login struct{ Token string `json:"token"` }
	_ = json.NewDecoder(resp.Body).Decode(&u1Login)
	resp.Body.Close()

	loginU2Body, _ := json.Marshal(map[string]string{"username": "u2", "authVerifier": ver2})
	resp, err = client.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginU2Body))
	assertStatus(t, resp, err, http.StatusOK, "login u2")
	var u2Login struct{ Token string `json:"token"` }
	_ = json.NewDecoder(resp.Body).Decode(&u2Login)
	resp.Body.Close()

	uploadKey := func(tok, uname, pubLabel string) string {
		pub := base64.StdEncoding.EncodeToString([]byte(pubLabel + "-pqc1-public-key-padding-012345678901234567890123456789"))
		p, _ := json.Marshal(map[string]any{
			"username":  uname,
			"publicKey": pub,
			"encryptedPrivateKey": map[string]string{
				"cipherText": base64.StdEncoding.EncodeToString([]byte("cipher")),
				"iv":         base64.StdEncoding.EncodeToString([]byte("0123456789ab")),
			},
			"kdf": map[string]any{
				"algorithm": "arg2st", "salt": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
				"iterations": 3, "memoryCost": 65536, "parallelism": 1, "keyLength": 32,
			},
		})
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/accounts", bytes.NewReader(p))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+tok)
		res, e := client.Do(r)
		if e != nil || (res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK) {
			t.Fatalf("uploadKey %s failed: %v status=%v", uname, e, res)
		}
		res.Body.Close()
		return pub
	}

	_ = uploadKey(u2Login.Token, "u2", "v1")

	cBody, _ := json.Marshal(map[string]string{"contactUsername": "u2"})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/contacts", bytes.NewReader(cBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+u1Login.Token)
	resp, err = client.Do(req)
	assertStatus(t, resp, err, http.StatusCreated, "u1 adds u2 contact")
	resp.Body.Close()

	v2Pub := uploadKey(u2Login.Token, "u2", "v2")

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/contacts", nil)
	req.Header.Set("Authorization", "Bearer "+u1Login.Token)
	resp, err = client.Do(req)
	assertStatus(t, resp, err, http.StatusOK, "u1 lists contacts")
	var contacts []struct {
		ContactUsername string `json:"contactUsername"`
		PublicKey       string `json:"publicKey"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&contacts)
	resp.Body.Close()
	if len(contacts) != 1 || contacts[0].PublicKey != v2Pub {
		t.Fatalf("expected contact u2 public key to dynamically reflect v2 (%q), got %+v", v2Pub, contacts)
	}

	// 5. Rate limiting on /api/auth/login-params returns 429 after 30 requests/min
	got429 := false
	for i := 0; i < 35; i++ {
		lpBody, _ := json.Marshal(map[string]string{"username": "u1"})
		r, e := client.Post(ts.URL+"/api/auth/login-params", "application/json", bytes.NewReader(lpBody))
		if e != nil {
			t.Fatalf("rate limit test request failed: %v", e)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			if r.Header.Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429 response")
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected 429 Too Many Requests after exceeding rate limit")
	}
}
