package hub

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Per-spoke heartbeat credentials (F4).
//
// Trust model: HIVE_HUB_SECRET (hub_secret) is a BOOTSTRAP/REGISTRATION
// secret only. A spoke's first heartbeat authenticates with it, and the hub
// issues a per-spoke token in that heartbeat's response (returned exactly
// once, at issuance). The spoke persists the token and uses it for all
// subsequent heartbeats; the hub stores ONLY the token's SHA-256, so a hub
// data leak does not disclose usable credentials. Key material (the GitHub
// App private key delivered via the heartbeat response) is gated on the
// per-spoke token — a request authenticated with hub_secret alone can
// register and beat, but can never drain keys. Operators can disable the
// bootstrap path entirely by leaving hub_secret unset, in which case only
// per-spoke tokens authenticate heartbeats.

// spokeTokensPath is a var (not const) so tests can point it at a temp dir.
var spokeTokensPath = "/data/saas/spoke_tokens.json"

var spokeTokensMu sync.Mutex

// loadSpokeTokens reads the hiveID → token-SHA256 (hex) map from disk. A
// missing or corrupt file yields an empty map (fail closed: no tokens
// validate until re-issued).
func loadSpokeTokens() map[string]string {
	m := map[string]string{}
	data, err := os.ReadFile(spokeTokensPath)
	if err != nil {
		return m
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return map[string]string{}
	}
	return m
}

func saveSpokeTokens(m map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(spokeTokensPath), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(spokeTokensPath, data, 0o600)
}

// hashSpokeToken returns the hex SHA-256 of a plaintext token. Only this
// digest is ever stored or compared.
func hashSpokeToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// hasSpokeToken reports whether hiveID already has an issued token.
func hasSpokeToken(hiveID string) bool {
	spokeTokensMu.Lock()
	defer spokeTokensMu.Unlock()
	_, ok := loadSpokeTokens()[hiveID]
	return ok
}

// issueSpokeToken generates a new random token for hiveID, stores its hash,
// and returns the plaintext exactly once (for delivery in the heartbeat
// response that this issuance rides on).
func issueSpokeToken(hiveID string) (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	spokeTokensMu.Lock()
	defer spokeTokensMu.Unlock()
	m := loadSpokeTokens()
	m[hiveID] = hashSpokeToken(token)
	if err := saveSpokeTokens(m); err != nil {
		return "", fmt.Errorf("save spoke tokens: %w", err)
	}
	return token, nil
}

// validateSpokeToken checks a presented Bearer token against the stored
// SHA-256 for hiveID using a constant-time comparison.
func validateSpokeToken(hiveID, token string) bool {
	if hiveID == "" || token == "" {
		return false
	}
	spokeTokensMu.Lock()
	defer spokeTokensMu.Unlock()
	stored, ok := loadSpokeTokens()[hiveID]
	if !ok {
		return false
	}
	return hmac.Equal([]byte(stored), []byte(hashSpokeToken(token)))
}
