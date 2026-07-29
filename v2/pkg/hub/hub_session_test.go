package hub

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ============================================================
// F4 — hub trust fabric: signed session cookie, version endpoint
// secrecy, per-spoke heartbeat credentials, branchToTag allowlist.
// ============================================================

// sessionCookieForTest builds the hive_hub_user cookie for tests: properly
// signed when a signing key is available (helperSetupTempDirs redirects the
// key path, or HIVE_HUB_SESSION_KEY is set), and the raw username otherwise
// — which getAuthUser rejects, preserving the tolerated-401 expectations of
// tests that run without SaaS temp dirs.
func sessionCookieForTest(username string) *http.Cookie {
	v, err := mintHubSessionCookie(username, time.Now())
	if err != nil {
		v = username
	}
	return &http.Cookie{Name: hubSessionCookieName, Value: v}
}

// testSessionKey is the HIVE_HUB_SESSION_KEY value used by cookie tests so
// signing/verification never touches the filesystem.
const testSessionKey = "test-hub-session-key"

// addSignedHubCookie mints a valid signed session cookie for username and
// attaches it to req, mirroring what handleOAuthCallback sets after login.
func addSignedHubCookie(t *testing.T, req *http.Request, username string) {
	t.Helper()
	t.Setenv("HIVE_HUB_SESSION_KEY", testSessionKey)
	v, err := mintHubSessionCookie(username, time.Now())
	if err != nil {
		t.Fatalf("mintHubSessionCookie: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: hubSessionCookieName, Value: v})
}

// A forged, unsigned `Cookie: hive_hub_user=<login>` (the pre-F4 attack)
// must not authenticate — even for an existing user, even for the admin.
func TestForgedUnsignedCookieRejected(t *testing.T) {
	cleanup := helperSetupTempDirs(t)
	defer cleanup()
	t.Setenv("HIVE_HUB_SESSION_KEY", testSessionKey)
	ensureSaaSUser(hubAdminUsername)

	s := &HubServer{logger: slog.Default()}
	req := httptest.NewRequest("GET", "/api/saas/my-hives", nil)
	req.AddCookie(&http.Cookie{Name: hubSessionCookieName, Value: hubAdminUsername})

	if got := s.getAuthUser(req); got != "" {
		t.Errorf("forged unsigned cookie authenticated as %q, want rejection", got)
	}
}

// A validly signed cookie for an existing SaaS user authenticates.
func TestValidSignedCookieAccepted(t *testing.T) {
	cleanup := helperSetupTempDirs(t)
	defer cleanup()
	ensureSaaSUser("alice")

	req := httptest.NewRequest("GET", "/api/saas/my-hives", nil)
	addSignedHubCookie(t, req, "alice")

	s := &HubServer{logger: slog.Default()}
	if got := s.getAuthUser(req); got != "alice" {
		t.Errorf("getAuthUser = %q, want %q", got, "alice")
	}
}

// Any tampering — edited payload with the original signature, or a mangled
// signature — must be rejected by the constant-time HMAC check.
func TestTamperedCookieRejected(t *testing.T) {
	cleanup := helperSetupTempDirs(t)
	defer cleanup()
	t.Setenv("HIVE_HUB_SESSION_KEY", testSessionKey)

	good, err := mintHubSessionCookie("alice", time.Now())
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	parts := strings.SplitN(good, ".", 2)

	// Tampered payload: re-encode claims for a different user under the
	// ORIGINAL signature.
	raw, _ := ssoB64.DecodeString(parts[0])
	var claims hubSessionClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	claims.Username = hubAdminUsername
	forgedRaw, _ := json.Marshal(claims)
	tamperedPayload := ssoB64.EncodeToString(forgedRaw) + "." + parts[1]
	if _, err := verifyHubSessionCookie(tamperedPayload, time.Now()); err == nil {
		t.Error("tampered payload with original signature must be rejected")
	}

	// Tampered signature: flip one character of the MAC.
	sig := parts[1]
	flipped := sig[:len(sig)-2] + "AA"
	if flipped == sig {
		flipped = sig[:len(sig)-2] + "BB"
	}
	tamperedSig := parts[0] + "." + flipped
	if _, err := verifyHubSessionCookie(tamperedSig, time.Now()); err == nil {
		t.Error("tampered signature must be rejected")
	}

	// Expired cookie must be rejected.
	expired, err := mintHubSessionCookie("alice", time.Now().Add(-2*cookieMaxAgeDays*24*time.Hour))
	if err != nil {
		t.Fatalf("mint expired: %v", err)
	}
	if _, err := verifyHubSessionCookie(expired, time.Now()); err == nil {
		t.Error("expired cookie must be rejected")
	}
}

// The version endpoint must never contain hub_secret — not even for a
// signed-in admin (F4 link 3 of the chain).
func TestHubVersionNeverDisclosesHubSecret(t *testing.T) {
	t.Setenv("HIVE_HUB_SECRET", "super-secret-value")
	srv := NewHubServer(0, slog.Default(), "hash123", "v2")
	if srv.hubSecret != "super-secret-value" {
		t.Fatalf("hubSecret = %q, want env value", srv.hubSecret)
	}

	req := httptest.NewRequest("GET", "/api/hub/version", nil)
	addSignedHubCookie(t, req, hubAdminUsername)
	w := httptest.NewRecorder()
	srv.handleHubVersion(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "hub_secret") {
		t.Error("version response must not contain a hub_secret field")
	}
	if strings.Contains(body, "super-secret-value") {
		t.Error("version response must not contain the hub_secret VALUE")
	}
	if !strings.Contains(body, "hash123") {
		t.Error("version response should still contain git_hash")
	}
}

// A heartbeat authenticated with the bootstrap hub_secret alone must NOT be
// able to drain GitHub App key material; the same delivery succeeds once the
// spoke presents its per-spoke token (issued at bootstrap).
func TestHeartbeatHubSecretCannotDrainKeyMaterial(t *testing.T) {
	cleanup := helperSetupTempDirs(t)
	defer cleanup()

	s := newHeartbeatHub()
	s.hubSecret = "top-secret"
	hiveID := "kellyaa"
	s.storePendingGitHubAppConfig(hiveID, &HeartbeatGitHubAppConfig{
		AppID: 1, InstallationID: 2, PrivateKey: "pk-secret",
	})

	// Beat 1: bootstrap hub_secret auth. Accepted, but key material is
	// withheld and a per-spoke token is issued instead.
	req := httptest.NewRequest(http.MethodPost, "/api/heartbeat",
		strings.NewReader(`{"hive_id":"`+hiveID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec := httptest.NewRecorder()
	s.handleHeartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap heartbeat status = %d (body=%s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "pk-secret") || strings.Contains(body, "github_app_config") {
		t.Errorf("hub_secret-only heartbeat must not receive key material, got %s", body)
	}
	if !s.hasPendingGitHubAppConfig(hiveID) {
		t.Error("withheld config must remain queued (not drained)")
	}
	var resp HeartbeatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode heartbeat response: %v", err)
	}
	if resp.SpokeToken == "" {
		t.Fatal("bootstrap heartbeat should be issued a per-spoke token")
	}

	// Beat 2 (attacker replay): hub_secret again — still no key material,
	// and the token is NOT re-disclosed.
	req = httptest.NewRequest(http.MethodPost, "/api/heartbeat",
		strings.NewReader(`{"hive_id":"`+hiveID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	s.handleHeartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("second bootstrap heartbeat status = %d", rec.Code)
	}
	var resp2 HeartbeatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp2.SpokeToken != "" {
		t.Error("per-spoke token must be disclosed exactly once (at issuance)")
	}
	if strings.Contains(rec.Body.String(), "pk-secret") {
		t.Error("hub_secret-only heartbeat must never receive key material")
	}

	// Beat 3: the legitimate spoke presents its per-spoke token — the queued
	// config is delivered and drained.
	req = httptest.NewRequest(http.MethodPost, "/api/heartbeat",
		strings.NewReader(`{"hive_id":"`+hiveID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+resp.SpokeToken)
	rec = httptest.NewRecorder()
	s.handleHeartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token heartbeat status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "pk-secret") {
		t.Errorf("per-spoke-token heartbeat should receive the queued config, got %s", rec.Body.String())
	}
	if s.hasPendingGitHubAppConfig(hiveID) {
		t.Error("config should be drained after token-authenticated delivery")
	}

	// A wrong per-spoke token is rejected outright.
	req = httptest.NewRequest(http.MethodPost, "/api/heartbeat",
		strings.NewReader(`{"hive_id":"`+hiveID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer not-the-token")
	rec = httptest.NewRecorder()
	s.handleHeartbeat(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("bad token status = %d, want 401", rec.Code)
	}
}

// branchToTag must collapse anything outside [A-Za-z0-9._-] (v3 §3.4).
func TestBranchToTagAllowlist(t *testing.T) {
	cases := map[string]string{
		"v2":                     "v2",
		"feat/x":                 "feat-x",
		"feat/foo_bar-1.2":       "feat-foo_bar-1.2",
		"evil:tag":               "evil-tag",
		"a$b;c":                  "a-b-c",
		"$(rm -rf)":              "-rm--rf-",
		"spaces are bad":         "spaces-are-bad",
		"..":                     "..",
		"UPPERlower123._-mix/ok": "UPPERlower123._-mix-ok",
	}
	for in, want := range cases {
		if got := branchToTag(in); got != want {
			t.Errorf("branchToTag(%q) = %q, want %q", in, got, want)
		}
	}
}
