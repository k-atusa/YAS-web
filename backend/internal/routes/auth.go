package routes

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"yas-web-backend/internal/config"
	"yas-web-backend/internal/db"
	"yas-web-backend/internal/middleware"
	"yas-web-backend/internal/models"
	"yas-web-backend/internal/webauthn"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/sha3"
)

const (
	authVerifierLen = 32
	authSaltMinLen  = 16
	authSaltMaxLen  = 64
	serverSaltLen   = 16
)

var usernameRegex = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{1,15}$`)

func validateUsername(username string) error {
	if !usernameRegex.MatchString(username) {
		return errors.New("아이디는 영문으로 시작하는 2~16자의 영문·숫자만 사용할 수 있습니다 (한글·특수문자·공백 불가)")
	}
	return nil
}

func AuthRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RateLimit(30, time.Minute))
	r.Post("/login-params", handleLoginParams)
	r.Post("/signup", handleSignup)
	r.Post("/login", handleLogin)
	r.With(middleware.RequireAuth).Post("/verify-password", handleVerifyPassword)
	r.With(middleware.RequireAuth).Post("/delete-account", handleDeleteAccount)
	return r
}

func decodeBase64Exact(s string) ([]byte, error) {
	cleaned := strings.TrimSpace(s)
	if cleaned == "" {
		return nil, errors.New("empty base64")
	}
	b, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(b) != cleaned {
		return nil, errors.New("non-canonical base64")
	}
	return b, nil
}

func hashClientAuthVerifier(verifierB64 string) (string, error) {
	verifierBytes, err := decodeBase64Exact(verifierB64)
	if err != nil || len(verifierBytes) != authVerifierLen {
		return "", errors.New("invalid authVerifier")
	}

	salt := make([]byte, serverSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	mac := hmac.New(sha3.New512, salt)
	mac.Write([]byte("YAS_CLIENT_ARG2ST_V1:"))
	mac.Write(verifierBytes)
	digest := mac.Sum(nil)

	return fmt.Sprintf(
		"$client-arg2st$v=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(digest),
	), nil
}

func verifyClientAuthVerifier(verifierB64, encodedHash string) bool {
	verifierBytes, err := decodeBase64Exact(verifierB64)
	if err != nil || len(verifierBytes) != authVerifierLen {
		return false
	}

	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[1] != "client-arg2st" || parts[2] != "v=1" {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false
	}
	expectedDigest, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expectedDigest) == 0 {
		return false
	}

	mac := hmac.New(sha3.New512, salt)
	mac.Write([]byte("YAS_CLIENT_ARG2ST_V1:"))
	mac.Write(verifierBytes)
	actualDigest := mac.Sum(nil)

	return subtle.ConstantTimeCompare(actualDigest, expectedDigest) == 1
}

// fakeAuthSalt returns a deterministic 32-byte salt for unknown usernames to prevent user enumeration.
func fakeAuthSalt(username string) string {
	mac := hmac.New(sha3.New256, []byte(config.App.JWTSecret))
	mac.Write([]byte("YAS_FAKE_AUTH_SALT_V1:"))
	mac.Write([]byte(username))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func signToken(userID, username string) (string, error) {
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"sub":      userID,
		"username": username,
		"iat":      now.Unix(),
		"exp":      now.Add(24 * time.Hour).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString([]byte(config.App.JWTSecret))
}

func writeLoginResponse(w http.ResponseWriter, user *models.User) {
	token, err := signToken(user.ID, user.Username)
	if err != nil {
		log.Printf("Token sign failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "로그인에 실패했습니다"})
		return
	}

	hasPasskey, hasMasterKeyPasskey, _ := db.GetPasskeySummary(user.ID)

	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"token": token,
		"user": map[string]string{
			"id":       user.ID,
			"username": user.Username,
		},
		"r0Salt":              user.R0Salt,
		"hasPasskey":          hasPasskey,
		"hasMasterKeyPasskey": hasMasterKeyPasskey,
	})
}

func handleLoginParams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "아이디를 입력해주세요"})
		return
	}

	user, err := db.GetUserByUsername(body.Username)
	if err != nil || user == nil || user.AuthSalt == "" {
		middleware.WriteJSON(w, http.StatusOK, map[string]string{
			"authSalt": fakeAuthSalt(body.Username),
		})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]string{
		"authSalt": user.AuthSalt,
	})
}

func handleSignup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username     string `json:"username"`
		AuthSalt     string `json:"authSalt"`
		AuthVerifier string `json:"authVerifier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "잘못된 요청입니다"})
		return
	}

	if err := validateUsername(body.Username); err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}

	saltBytes, err := decodeBase64Exact(body.AuthSalt)
	if err != nil || len(saltBytes) < authSaltMinLen || len(saltBytes) > authSaltMaxLen {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "유효하지 않은 인증 솔트(authSalt)입니다"})
		return
	}

	hash, err := hashClientAuthVerifier(body.AuthVerifier)
	if err != nil {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "유효하지 않은 인증 해시(authVerifier)입니다"})
		return
	}

	user, err := db.CreateUser(body.Username, strings.TrimSpace(body.AuthSalt), hash)
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			middleware.WriteJSON(w, http.StatusConflict, map[string]string{"message": "이미 존재하는 사용자입니다"})
			return
		}
		log.Printf("Signup failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "회원가입에 실패했습니다"})
		return
	}

	middleware.WriteJSON(w, http.StatusCreated, map[string]string{
		"id":       user.ID,
		"username": user.Username,
	})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username     string `json:"username"`
		AuthVerifier string `json:"authVerifier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username == "" || body.AuthVerifier == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "잘못된 요청입니다"})
		return
	}

	user, err := db.GetUserByUsername(body.Username)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "아이디 또는 비밀번호가 올바르지 않습니다"})
			return
		}
		log.Printf("Login failed: %v", err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "로그인에 실패했습니다"})
		return
	}

	if !verifyClientAuthVerifier(body.AuthVerifier, user.PasswordHash) {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "아이디 또는 비밀번호가 올바르지 않습니다"})
		return
	}

	writeLoginResponse(w, user)
}

func handleVerifyPassword(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "로그인이 필요합니다"})
		return
	}

	var body struct {
		AuthVerifier string `json:"authVerifier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AuthVerifier == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "비밀번호 인증 정보가 필요합니다"})
		return
	}

	user, err := db.GetUserByID(reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "사용자 정보를 찾을 수 없습니다"})
		return
	}

	if !verifyClientAuthVerifier(body.AuthVerifier, user.PasswordHash) {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "비밀번호가 올바르지 않습니다"})
		return
	}

	token, expiresAt, err := webauthn.GenerateVerificationToken(user.ID, 60)
	if err != nil {
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "인증 토큰 발급에 실패했습니다"})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"token":     token,
		"expiresAt": expiresAt,
		"r0Salt":    user.R0Salt,
		"verified":  true,
	})
}

func handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	reqUser := middleware.GetUser(r)
	if reqUser == nil || reqUser.Sub == "" {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "로그인이 필요합니다"})
		return
	}

	var body struct {
		AuthVerifier string `json:"authVerifier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AuthVerifier == "" {
		middleware.WriteJSON(w, http.StatusBadRequest, map[string]string{"message": "비밀번호 인증 정보가 필요합니다"})
		return
	}

	user, err := db.GetUserByID(reqUser.Sub)
	if err != nil {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "사용자 정보를 찾을 수 없습니다"})
		return
	}

	if !verifyClientAuthVerifier(body.AuthVerifier, user.PasswordHash) {
		middleware.WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "비밀번호가 올바르지 않습니다"})
		return
	}

	if err := db.DeleteUserAndData(user.ID, user.Username); err != nil {
		log.Printf("Delete account failed for %s: %v", user.Username, err)
		middleware.WriteJSON(w, http.StatusInternalServerError, map[string]string{"message": "계정 탈퇴 처리에 실패했습니다"})
		return
	}

	middleware.WriteJSON(w, http.StatusOK, map[string]string{
		"message": "계정이 삭제되었습니다",
	})
}
