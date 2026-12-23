package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookieName = "syslog_session"
	sessionTTL        = 12 * time.Hour
)

type authStatusResponse struct {
	AuthEnabled        bool `json:"auth_enabled"`
	Authenticated      bool `json:"authenticated"`
	InsecureLANWarning bool `json:"insecure_lan_warning"`
}

type loginRequest struct {
	Password string `json:"password"`
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	enabled := s.cfg.AuthEnabled()
	authenticated := !enabled || s.isAuthenticated(r)
	writeJSON(w, http.StatusOK, authStatusResponse{
		AuthEnabled:        enabled,
		Authenticated:      authenticated,
		InsecureLANWarning: s.cfg.InsecureLANWarning(),
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AuthEnabled() {
		writeJSON(w, http.StatusOK, authStatusResponse{
			AuthEnabled:        false,
			Authenticated:      true,
			InsecureLANWarning: s.cfg.InsecureLANWarning(),
		})
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "請求格式錯誤")
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusUnauthorized, "密碼錯誤")
		return
	}

	hash := strings.TrimSpace(s.cfg.Secrets.AdminPasswordHash)
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		writeError(w, http.StatusUnauthorized, "密碼錯誤")
		return
	}

	exp := time.Now().UTC().Add(sessionTTL)
	token, err := s.signSessionToken(exp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "建立工作階段失敗")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  exp,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})

	writeJSON(w, http.StatusOK, authStatusResponse{
		AuthEnabled:        true,
		Authenticated:      true,
		InsecureLANWarning: s.cfg.InsecureLANWarning(),
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})

	writeJSON(w, http.StatusOK, authStatusResponse{
		AuthEnabled:        s.cfg.AuthEnabled(),
		Authenticated:      !s.cfg.AuthEnabled(),
		InsecureLANWarning: s.cfg.InsecureLANWarning(),
	})
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.AuthEnabled() {
			next.ServeHTTP(w, r)
			return
		}
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/api/auth/") {
			if !s.isAuthenticated(r) {
				writeError(w, http.StatusUnauthorized, "尚未登入或工作階段已過期")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return s.verifySessionToken(c.Value, time.Now().UTC())
}

func (s *Server) signSessionToken(expiresAt time.Time) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	payload := strconv.FormatInt(expiresAt.Unix(), 10) + "." + hex.EncodeToString(nonce)
	sig := computeHMAC(payload, []byte(s.cfg.Secrets.SessionSecret))
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (s *Server) verifySessionToken(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	expStr, nonce, sigB64 := parts[0], parts[1], parts[2]
	if expStr == "" || nonce == "" || sigB64 == "" {
		return false
	}
	payload := expStr + "." + nonce
	gotSig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	wantSig := computeHMAC(payload, []byte(s.cfg.Secrets.SessionSecret))
	if !hmac.Equal(gotSig, wantSig) {
		return false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return false
	}
	return now.Unix() < expUnix
}

func computeHMAC(payload string, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}
