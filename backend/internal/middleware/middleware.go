package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"yas-web-backend/internal/config"
	"yas-web-backend/internal/db"

	"github.com/golang-jwt/jwt/v5"
)

type AuthPayload struct {
	Sub      string `json:"sub"`
	Username string `json:"username"`
}

type contextKey string

const userContextKey contextKey = "auth_user"

func GetUser(r *http.Request) *AuthPayload {
	val := r.Context().Value(userContextKey)
	if u, ok := val.(*AuthPayload); ok {
		return u
	}
	return nil
}

func WriteJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-XSS-Protection", "0")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func isAllowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	if config.App.Domain != "" && config.App.Domain != "localhost" {
		return strings.EqualFold(host, config.App.Domain)
	}
	return host == "localhost" || host == "127.0.0.1"
}

// Cors allows only origins matching the configured DOMAIN (or localhost/127.0.0.1 in local dev).
func Cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if isAllowedOrigin(origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type, X-CSRF-Token, X-Verification-Token")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			} else if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

// RateLimit enforces an in-memory per-IP fixed-window request limit.
func RateLimit(maxRequests int, window time.Duration) func(http.Handler) http.Handler {
	var mu sync.Mutex
	buckets := make(map[string]*rateBucket)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)
			now := time.Now()

			mu.Lock()
			if len(buckets) > 1024 {
				for k, b := range buckets {
					if now.After(b.resetAt) {
						delete(buckets, k)
					}
				}
			}

			b, ok := buckets[ip]
			if !ok || now.After(b.resetAt) {
				b = &rateBucket{count: 0, resetAt: now.Add(window)}
				buckets[ip] = b
			}
			if b.count >= maxRequests {
				retryAfter := int(time.Until(b.resetAt).Seconds()) + 1
				if retryAfter < 1 {
					retryAfter = 1
				}
				mu.Unlock()
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				WriteJSON(w, http.StatusTooManyRequests, map[string]string{
					"message": "요청이 너무 많습니다. 잠시 후 다시 시도해주세요",
				})
				return
			}
			b.count++
			mu.Unlock()

			next.ServeHTTP(w, r)
		})
	}
}

func MaxBodyBytes(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if header == "" || !strings.HasPrefix(strings.ToLower(header), "bearer ") {
			log.Println("[requireAuth] Missing or invalid Authorization header")
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
			return
		}

		tokenStr := strings.TrimSpace(header[len("bearer "):])
		token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, errors.New("unexpected signing method")
			}
			return []byte(config.App.JWTSecret), nil
		})
		if err != nil || !token.Valid {
			log.Printf("[requireAuth] Token verification failed: %v", err)
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Invalid token"})
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Invalid token"})
			return
		}

		sub, _ := claims["sub"].(string)
		username, _ := claims["username"].(string)
		if sub == "" || username == "" {
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Invalid token"})
			return
		}

		user, err := db.GetUserByID(sub)
		if err != nil || user.Username != username {
			log.Printf("[requireAuth] Token subject no longer valid: sub=%s", sub)
			WriteJSON(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
			return
		}

		log.Printf("[requireAuth] Token verified successfully, sub: %s", sub)
		ctx := context.WithValue(r.Context(), userContextKey, &AuthPayload{
			Sub:      sub,
			Username: username,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
