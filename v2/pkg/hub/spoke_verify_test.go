package hub

import (
	"io"
	"log/slog"
	"testing"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func spokePolicy() HubTrustPolicy {
	return HubTrustPolicy{
		UpgradePolicy: UpgradePolicyAllowMinor,
		ImagePrefix:   DefaultHubImagePrefix,
		CurrentRef:    "v2",
	}
}

func TestVerifyHubInstruction_UpgradeSHA(t *testing.T) {
	p := spokePolicy()
	cases := []struct {
		name    string
		policy  HubTrustPolicy
		sha     string
		wantErr bool
	}{
		{"accept short sha", p, "8ef94e3", false},
		{"accept full sha", p, "8ef94e33abcdef0123456789abcdef01234567", false},
		{"reject empty", p, "", true},
		{"reject non-hex", p, "v2-latest", true},
		{"reject injection", p, "8ef94e3\"; rm -rf /", true},
		{"reject too short", p, "abc123", true},
		{"pin rejects valid sha", HubTrustPolicy{UpgradePolicy: UpgradePolicyPin, CurrentRef: "v2"}, "8ef94e3", true},
		{"allow_patch accepts sha (same-tag re-pull)", HubTrustPolicy{UpgradePolicy: UpgradePolicyAllowPatch, CurrentRef: "v2.1"}, "8ef94e3", false},
		{"unknown policy fails closed", HubTrustPolicy{UpgradePolicy: "yolo", CurrentRef: "v2"}, "8ef94e3", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyHubInstruction(testLogger(), tc.policy, HubInstruction{Kind: InstructionUpgradeSHA, SHA: tc.sha})
			if (err != nil) != tc.wantErr {
				t.Errorf("sha %q policy %q: err=%v, wantErr=%v", tc.sha, tc.policy.UpgradePolicy, err, tc.wantErr)
			}
		})
	}
}

func TestVerifyHubInstruction_SwitchTag(t *testing.T) {
	p := spokePolicy()
	cases := []struct {
		name    string
		policy  HubTrustPolicy
		tag     string
		wantErr bool
	}{
		// The normal upgrade path must pass default policy.
		{"accept standard semver tag", p, "v2.1.3", false},
		{"accept same-line moving tag", p, "v2-latest", false},
		{"accept bare major tag", p, "v2", false},
		{"reject other major line", p, "v3.0.0", true},
		{"reject non-version tag", p, "main", true},
		{"reject arbitrary branch tag", p, "evil-backdoor", true},
		{"reject repo redirect via slash", p, "v2/x", true},
		{"reject digest injection", p, "v2@sha256:deadbeef", true},
		{"reject colon injection", p, "v2:evil", true},
		{"reject empty", p, "", true},
		{"reject leading dash", p, "-v2", true},
		// allow_patch
		{"allow_patch accepts same minor", HubTrustPolicy{UpgradePolicy: UpgradePolicyAllowPatch, CurrentRef: "v2.1"}, "v2.1.9", false},
		{"allow_patch rejects other minor", HubTrustPolicy{UpgradePolicy: UpgradePolicyAllowPatch, CurrentRef: "v2.1"}, "v2.2.0", true},
		{"allow_patch fails closed when current minor unknown", HubTrustPolicy{UpgradePolicy: UpgradePolicyAllowPatch, CurrentRef: "v2"}, "v2.1.0", true},
		// pin
		{"pin rejects valid tag", HubTrustPolicy{UpgradePolicy: UpgradePolicyPin, CurrentRef: "v2"}, "v2.1.3", true},
		// unknown current line (dev build): version-pattern tags still pass,
		// arbitrary names rejected.
		{"unknown current accepts version tag", HubTrustPolicy{UpgradePolicy: UpgradePolicyAllowMinor, CurrentRef: "unknown"}, "v9.9.9", false},
		{"unknown current rejects non-version tag", HubTrustPolicy{UpgradePolicy: UpgradePolicyAllowMinor, CurrentRef: "unknown"}, "evil", true},
		// unknown policy fails closed
		{"unknown policy fails closed", HubTrustPolicy{UpgradePolicy: "yolo", CurrentRef: "v2"}, "v2.1.3", true},
		// empty policy normalizes to allow_minor
		{"empty policy defaults to allow_minor", HubTrustPolicy{CurrentRef: "v2"}, "v2.1.3", false},
		{"empty policy defaults reject off-line", HubTrustPolicy{CurrentRef: "v2"}, "v3.0.0", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyHubInstruction(testLogger(), tc.policy, HubInstruction{Kind: InstructionSwitchTag, Tag: tc.tag})
			if (err != nil) != tc.wantErr {
				t.Errorf("tag %q policy %+v: err=%v, wantErr=%v", tc.tag, tc.policy, err, tc.wantErr)
			}
		})
	}
}

func TestVerifyHubInstruction_GitHubAppConfig(t *testing.T) {
	optIn := spokePolicy()
	optIn.AcceptKeyMaterial = true
	valid := &HeartbeatGitHubAppConfig{AppID: 123, InstallationID: 456, PrivateKey: "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"}

	cases := []struct {
		name    string
		policy  HubTrustPolicy
		cfg     *HeartbeatGitHubAppConfig
		wantErr bool
	}{
		{"default off rejects valid config", spokePolicy(), valid, true},
		{"opt-in accepts valid config", optIn, valid, false},
		{"opt-in accepts config without key", optIn, &HeartbeatGitHubAppConfig{AppID: 1, InstallationID: 2}, false},
		{"opt-in rejects nil", optIn, nil, true},
		{"opt-in rejects zero app id", optIn, &HeartbeatGitHubAppConfig{AppID: 0, InstallationID: 2}, true},
		{"opt-in rejects zero installation id", optIn, &HeartbeatGitHubAppConfig{AppID: 1, InstallationID: 0}, true},
		{"opt-in rejects non-PEM key", optIn, &HeartbeatGitHubAppConfig{AppID: 1, InstallationID: 2, PrivateKey: "not-a-key"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyHubInstruction(testLogger(), tc.policy, HubInstruction{Kind: InstructionGitHubAppConfig, GitHubApp: tc.cfg})
			if (err != nil) != tc.wantErr {
				t.Errorf("err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyHubInstruction_AuthorizedUsers(t *testing.T) {
	p := spokePolicy()
	cases := []struct {
		name    string
		users   []string
		wantErr bool
	}{
		{"accept simple list", []string{"alice", "bob"}, false},
		{"accept roles", []string{"alice:owner", "bob:read"}, false},
		{"accept empty list (authoritative clear)", []string{}, false},
		{"accept hyphenated login", []string{"octo-cat"}, false},
		{"reject bad username", []string{"alice", "not a user!"}, true},
		{"reject unknown role", []string{"alice:admin"}, true},
		{"reject double colon", []string{"alice:read:extra"}, true},
		{"reject empty entry", []string{""}, true},
		{"reject oversized list", make([]string, maxAuthorizedUsers+1), true},
	}
	// Fill the oversized list with valid entries so only the length trips it.
	oversized := cases[len(cases)-1].users
	for i := range oversized {
		oversized[i] = "user"
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyHubInstruction(testLogger(), p, HubInstruction{Kind: InstructionAuthorizedUsers, AuthorizedUsers: tc.users})
			if (err != nil) != tc.wantErr {
				t.Errorf("users %v: err=%v, wantErr=%v", tc.users[:min(len(tc.users), 3)], err, tc.wantErr)
			}
		})
	}
}

func TestVerifyHubInstruction_Gateway(t *testing.T) {
	p := spokePolicy()
	valid := &HeartbeatGatewayConfig{
		Name:         "openrouter",
		Kind:         "openrouter",
		Endpoint:     "https://openrouter.ai/api/v1",
		DefaultModel: "openai/gpt-4o",
		Key:          "sk-or-xxx",
	}
	cases := []struct {
		name    string
		gw      *HeartbeatGatewayConfig
		wantErr bool
	}{
		{"accept valid gateway", valid, false},
		{"accept no default model", &HeartbeatGatewayConfig{Name: "openrouter", Kind: "openrouter", Endpoint: "https://openrouter.ai", Key: "k"}, false},
		{"reject nil", nil, true},
		{"reject http endpoint", &HeartbeatGatewayConfig{Name: "openrouter", Kind: "openrouter", Endpoint: "http://openrouter.ai", Key: "k"}, true},
		{"reject bad endpoint", &HeartbeatGatewayConfig{Name: "openrouter", Kind: "openrouter", Endpoint: "not a url", Key: "k"}, true},
		{"reject bad name", &HeartbeatGatewayConfig{Name: "OPEN Router!", Kind: "openrouter", Endpoint: "https://x.ai", Key: "k"}, true},
		{"reject bad kind", &HeartbeatGatewayConfig{Name: "openrouter", Kind: "", Endpoint: "https://x.ai", Key: "k"}, true},
		{"reject missing key", &HeartbeatGatewayConfig{Name: "openrouter", Kind: "openrouter", Endpoint: "https://x.ai"}, true},
		{"reject weird model", &HeartbeatGatewayConfig{Name: "openrouter", Kind: "openrouter", Endpoint: "https://x.ai", DefaultModel: "gpt; rm -rf /", Key: "k"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyHubInstruction(testLogger(), p, HubInstruction{Kind: InstructionGateway, Gateway: tc.gw})
			if (err != nil) != tc.wantErr {
				t.Errorf("err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyHubInstruction_UnknownKindFailsClosed(t *testing.T) {
	if err := VerifyHubInstruction(testLogger(), spokePolicy(), HubInstruction{Kind: "nonsense"}); err == nil {
		t.Error("unknown instruction kind must be rejected")
	}
}
