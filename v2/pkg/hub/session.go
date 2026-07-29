package hub

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// SECURITY (F4): the hub session cookie (hive_hub_user) is HMAC-signed.
// Previously it carried the raw GitHub login with no integrity protection, so
// `Cookie: hive_hub_user=<admin>` authenticated as anyone — including the
// hardcoded hub admin. The cookie now carries
//
//	base64url(payload) "." base64url(HMAC-SHA256(payload))
//
// following the same pattern as the SSO handoff (sso.go), and every read
// verifies the signature with a constant-time comparison BEFORE trusting any
// payload bytes. Legacy unsigned cookies are HARD-REJECTED (no
// accept-and-rotate): hub sessions are short-lived (cookieMaxAgeDays) and
// re-login is a single OAuth round-trip, so there is no compatibility case
// worth keeping an unsigned code path for.
//
// Signing key: when HIVE_HUB_SESSION_KEY is set, its SHA-256 is the signing
// key. The per-spoke Node proxy verifies the same cookie at its /terminal
// gate with the same derivation (see v2/proxy/server.js), so on hosted hives
// the hub and the spoke proxy MUST be configured with the same
// HIVE_HUB_SESSION_KEY value. When the env var is unset the hub falls back to
// the existing SaaS HMAC key (loadOrCreateHMACKey, the key that encrypts
// OAuth tokens at rest); in that mode the proxy has no way to verify cookies
// and fails closed on hosted-terminal access.

const (
	// hubSessionCookieName is the browser session cookie set after OAuth login.
	hubSessionCookieName = "hive_hub_user"

	// hubSessionVersion namespaces the signed payload so a verifier never
	// accepts a foreign/legacy shape.
	hubSessionVersion = "hive-hub-session-v1"
)

// hubSessionClaims is the signed payload of a hub session cookie.
type hubSessionClaims struct {
	Version  string `json:"v"`
	Username string `json:"u"`
	Expiry   int64  `json:"exp"`
}

// hubSessionSigningKey resolves the cookie signing key: SHA-256 of
// HIVE_HUB_SESSION_KEY when set (shared with the spoke proxy), otherwise the
// SaaS HMAC key from disk.
func hubSessionSigningKey() ([]byte, error) {
	if k := os.Getenv("HIVE_HUB_SESSION_KEY"); k != "" {
		sum := sha256.Sum256([]byte(k))
		return sum[:], nil
	}
	return loadOrCreateHMACKey()
}

// hubSessionSign returns the URL-safe base64 HMAC-SHA256 of body under key.
func hubSessionSign(key []byte, body string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return ssoB64.EncodeToString(mac.Sum(nil))
}

// mintHubSessionCookie creates a signed session cookie value for username,
// valid for cookieMaxAgeDays. `now` is passed in so tests are deterministic.
func mintHubSessionCookie(username string, now time.Time) (string, error) {
	if username == "" {
		return "", fmt.Errorf("hub session: empty username")
	}
	key, err := hubSessionSigningKey()
	if err != nil {
		return "", fmt.Errorf("hub session: signing key: %w", err)
	}
	payload, err := json.Marshal(hubSessionClaims{
		Version:  hubSessionVersion,
		Username: username,
		Expiry:   now.Add(cookieMaxAgeDays * 24 * time.Hour).Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("hub session: marshal claims: %w", err)
	}
	body := ssoB64.EncodeToString(payload)
	return body + "." + hubSessionSign(key, body), nil
}

// verifyHubSessionCookie validates a session cookie value and returns the
// carried username. It fails closed on any mismatch: malformed value, bad
// signature, wrong version, empty username, or expiry.
func verifyHubSessionCookie(value string, now time.Time) (string, error) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("hub session: malformed cookie")
	}
	body, sig := parts[0], parts[1]

	key, err := hubSessionSigningKey()
	if err != nil {
		return "", fmt.Errorf("hub session: signing key: %w", err)
	}

	// Constant-time signature check BEFORE trusting any payload bytes.
	supplied, err := ssoB64.DecodeString(sig)
	if err != nil {
		return "", fmt.Errorf("hub session: bad signature")
	}
	expected, err := ssoB64.DecodeString(hubSessionSign(key, body))
	if err != nil {
		return "", fmt.Errorf("hub session: bad signature")
	}
	if !hmac.Equal(supplied, expected) {
		return "", fmt.Errorf("hub session: bad signature")
	}

	raw, err := ssoB64.DecodeString(body)
	if err != nil {
		return "", fmt.Errorf("hub session: undecodable payload")
	}
	var claims hubSessionClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", fmt.Errorf("hub session: unparseable claims")
	}
	if claims.Version != hubSessionVersion {
		return "", fmt.Errorf("hub session: unexpected version")
	}
	if claims.Username == "" {
		return "", fmt.Errorf("hub session: empty username")
	}
	if now.Unix() > claims.Expiry {
		return "", fmt.Errorf("hub session: expired")
	}
	return claims.Username, nil
}

// sessionUserFromRequest extracts and verifies the hub session cookie from
// the request, returning the authenticated username ("" if absent/invalid).
func sessionUserFromRequest(r *http.Request) string {
	cookie, err := r.Cookie(hubSessionCookieName)
	if err != nil || cookie.Value == "" {
		return ""
	}
	username, err := verifyHubSessionCookie(cookie.Value, time.Now())
	if err != nil {
		return ""
	}
	return username
}
