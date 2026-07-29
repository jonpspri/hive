package dashboard

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// F2 regression tests: the internal API on :3002 must NOT trust self-declared
// X-Hive-User/X-Hive-Role identity headers unless the request ALSO proves
// knowledge of the shared proxy secret via X-Hive-Proxy-Auth. :3002 is
// reachable without the proxy (k8s Service cluster-wide, compose docker
// network), so unproven headers are attacker-controlled.

// newProxyAuthServer builds a non-direct-route server (no allowlist) with a
// shared auth token and a configured proxy secret — the default self-hosted
// shape that was vulnerable to F2.
func newProxyAuthServer(t *testing.T) *Server {
	t.Helper()
	s := newFullServer(t)
	s.authToken = "shared-secret-token"
	s.proxySecret = "test-proxy-secret"
	return s
}

func TestProxyAuth_ForgedIdentityHeadersWithoutSecretRejected(t *testing.T) {
	s := newProxyAuthServer(t)
	handler := s.authenticate(recordingHandler(nil, nil))
	req := httptest.NewRequest("GET", "/api/config", nil)
	req.Header.Set("X-Hive-User", "attacker")
	req.Header.Set("X-Hive-Role", "owner")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("forged identity headers without proxy proof must be rejected, got %d", w.Code)
	}
}

func TestProxyAuth_ForgedIdentityHeadersWithWrongSecretRejected(t *testing.T) {
	s := newProxyAuthServer(t)
	handler := s.authenticate(recordingHandler(nil, nil))
	req := httptest.NewRequest("GET", "/api/config", nil)
	req.Header.Set("X-Hive-User", "attacker")
	req.Header.Set("X-Hive-Role", "owner")
	req.Header.Set(proxyAuthHeader, "guessed-secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("identity headers with wrong proxy proof must be rejected, got %d", w.Code)
	}
}

func TestProxyAuth_IdentityHeadersWithCorrectSecretTrusted(t *testing.T) {
	s := newProxyAuthServer(t)
	var sawUser, sawRole string
	handler := s.authenticate(recordingHandler(&sawUser, &sawRole))
	req := httptest.NewRequest("GET", "/api/config", nil)
	req.Header.Set("X-Hive-User", "clubanderson")
	req.Header.Set("X-Hive-Role", "owner")
	req.Header.Set(proxyAuthHeader, "test-proxy-secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("identity headers with correct proxy proof must be trusted, got %d", w.Code)
	}
	if sawUser != "clubanderson" || sawRole != "owner" {
		t.Fatalf("trusted identity must reach the handler intact, got user=%q role=%q", sawUser, sawRole)
	}
}

func TestProxyAuth_NoSecretConfiguredFailsClosed(t *testing.T) {
	// No secret configured (unresolvable env/file): there is NO trusted
	// header path at all. The non-empty guard on s.proxySecret is
	// load-bearing — subtle.ConstantTimeCompare("","") is TRUE, so an absent
	// proof header would otherwise authenticate.
	s := newFullServer(t)
	s.authToken = "shared-secret-token"
	s.proxySecret = ""
	handler := s.authenticate(recordingHandler(nil, nil))
	req := httptest.NewRequest("GET", "/api/config", nil)
	req.Header.Set("X-Hive-User", "attacker")
	req.Header.Set("X-Hive-Role", "owner")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("identity headers must never be trusted when no proxy secret is configured, got %d", w.Code)
	}
}

func TestProxyAuth_MissingIdentityHeadersUnchanged(t *testing.T) {
	// Existing unauthenticated behavior is unchanged: no identity headers, no
	// session, no token → 401 (proof header alone grants nothing).
	s := newProxyAuthServer(t)
	handler := s.authenticate(recordingHandler(nil, nil))

	req := httptest.NewRequest("GET", "/api/config", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("request with no credentials must stay unauthorized, got %d", w.Code)
	}

	req = httptest.NewRequest("GET", "/api/config", nil)
	req.Header.Set(proxyAuthHeader, "test-proxy-secret")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("proxy proof without identity headers must not authenticate, got %d", w.Code)
	}
}

func TestProxyAuth_OnlyOneIdentityHeaderRejected(t *testing.T) {
	// Requiring BOTH identity headers prevents trivial bypass via a single
	// forged header — the proof requirement must not weaken that.
	s := newProxyAuthServer(t)
	handler := s.authenticate(recordingHandler(nil, nil))
	req := httptest.NewRequest("GET", "/api/config", nil)
	req.Header.Set("X-Hive-Role", "owner")
	req.Header.Set(proxyAuthHeader, "test-proxy-secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("single identity header + proof must be rejected, got %d", w.Code)
	}
}

// --- loadProxySecret ---

func TestLoadProxySecret_EnvWins(t *testing.T) {
	t.Setenv("HIVE_INTERNAL_SECRET", "env-secret")
	t.Setenv("HIVE_INTERNAL_SECRET_FILE", filepath.Join(t.TempDir(), "secret"))
	if got := loadProxySecret(testLogger()); got != "env-secret" {
		t.Fatalf("env var must take precedence, got %q", got)
	}
}

func TestLoadProxySecret_GeneratesAndPersistsRootOnly(t *testing.T) {
	t.Setenv("HIVE_INTERNAL_SECRET", "")
	path := filepath.Join(t.TempDir(), "secret")
	t.Setenv("HIVE_INTERNAL_SECRET_FILE", path)

	first := loadProxySecret(testLogger())
	if first == "" {
		t.Fatal("must generate a secret when none exists")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("generated secret must be persisted: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("secret file must be root-only (0600), got %o", perm)
	}
	if got := loadProxySecret(testLogger()); got != first {
		t.Fatalf("second load must reuse the persisted secret, got %q want %q", got, first)
	}
}

func TestLoadProxySecret_ReadsExistingFile(t *testing.T) {
	t.Setenv("HIVE_INTERNAL_SECRET", "")
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HIVE_INTERNAL_SECRET_FILE", path)
	if got := loadProxySecret(testLogger()); got != "file-secret" {
		t.Fatalf("must read the persisted secret (trimmed), got %q", got)
	}
}

func TestLoadProxySecret_UnresolvableFailsClosed(t *testing.T) {
	t.Setenv("HIVE_INTERNAL_SECRET", "")
	// Parent directory does not exist and must NOT be created: no /data
	// volume means no shared secret, and identity-header trust must disable.
	t.Setenv("HIVE_INTERNAL_SECRET_FILE", filepath.Join(t.TempDir(), "missing-dir", "secret"))
	if got := loadProxySecret(testLogger()); got != "" {
		t.Fatalf("unresolvable secret must fail closed (\"\"), got %q", got)
	}
}
