package hub

// spoke_verify.go — spoke-side verification of hub-issued instructions (F12).
//
// The hub↔spoke trust model is TLS plus one static bearer secret. The hub
// checks that an upgrade tag EXISTS on GHCR before offering it, but the spoke
// previously performed no independent verification of heartbeat-response
// instructions (UpgradeTo / SwitchToTag / GitHubAppConfig / AuthorizedUsers /
// PendingGateway) before acting on them. A compromised hub could therefore
// roll every registered spoke to any existing GHCR tag or push key material
// unsolicited.
//
// This file is the spoke's defense in depth: the spoke trusts the hub for
// coordination, NOT for code provenance. Every class of hub instruction
// funnels through VerifyHubInstruction before the spoke acts on it. Policy
// comes from hive.yaml (hub.upgrade_policy, hub.upgrade_image_prefix,
// hub.accept_github_app_config); defaults fail safe.

import (
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
)

// Hub upgrade policies (hub.upgrade_policy in hive.yaml).
const (
	// UpgradePolicyAllowMinor (default) accepts only tags on the same major
	// version line as the running build (e.g. a v2 build takes v2.1.3 or
	// v2-latest, never v3-anything or a non-version tag).
	UpgradePolicyAllowMinor = "allow_minor"
	// UpgradePolicyAllowPatch accepts only tags on the same major.minor line.
	UpgradePolicyAllowPatch = "allow_patch"
	// UpgradePolicyPin refuses every hub-issued image change.
	UpgradePolicyPin = "pin"
)

// DefaultHubImagePrefix is the only image repository a spoke will patch its
// own deployment to by default (hub.upgrade_image_prefix in hive.yaml).
const DefaultHubImagePrefix = "ghcr.io/kubestellar/hive"

// maxAuthorizedUsers bounds the hub-delivered access list; anything larger is
// treated as malformed rather than reconciled.
const maxAuthorizedUsers = 256

var (
	// shaPattern accepts the short/long hex SHAs UpgradeTo carries.
	shaPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
	// dockerTagPattern is the docker tag grammar. It excludes "/", "@", ":"
	// and whitespace, so a tag can never redirect the image reference to a
	// different repository or a digest of the attacker's choosing.
	dockerTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	// versionLineRe extracts the leading numeric (optionally minor) version
	// line from a ref or tag: "v2" → 2; "v2.1.3" → 2.1; "v2-latest" → 2.
	versionLineRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?`)
	// githubLoginPattern is the GitHub username grammar (1-39 chars,
	// alnum or single interior hyphens).
	githubLoginPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	// gatewayNamePattern bounds gateway/kind identifiers delivered by the hub.
	gatewayNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// modelNamePattern bounds an optional default-model identifier.
	modelNamePattern = regexp.MustCompile(`^[\w./:+-]{1,128}$`)
)

// HubInstructionKind identifies a class of instruction the hub can deliver in
// a heartbeat response.
type HubInstructionKind string

const (
	InstructionUpgradeSHA      HubInstructionKind = "upgrade_to"
	InstructionSwitchTag       HubInstructionKind = "switch_to_tag"
	InstructionGitHubAppConfig HubInstructionKind = "github_app_config"
	InstructionAuthorizedUsers HubInstructionKind = "authorized_users"
	InstructionGateway         HubInstructionKind = "pending_gateway"
)

// HubInstruction is one hub-issued instruction awaiting spoke-side
// verification. Exactly the field matching Kind is consulted.
type HubInstruction struct {
	Kind HubInstructionKind
	// SHA is the UpgradeTo target (InstructionUpgradeSHA).
	SHA string
	// Tag is the SwitchToTag image tag (InstructionSwitchTag).
	Tag string
	// GitHubApp is the delivered GitHub App config (InstructionGitHubAppConfig).
	GitHubApp *HeartbeatGitHubAppConfig
	// AuthorizedUsers is the delivered access list (InstructionAuthorizedUsers).
	AuthorizedUsers []string
	// Gateway is the delivered model gateway (InstructionGateway).
	Gateway *HeartbeatGatewayConfig
}

// HubTrustPolicy is the spoke's local policy for hub-issued instructions.
type HubTrustPolicy struct {
	// UpgradePolicy is one of UpgradePolicyAllowMinor / AllowPatch / Pin.
	// Empty normalizes to allow_minor; an unrecognized value fails closed
	// (all image changes rejected).
	UpgradePolicy string
	// ImagePrefix is the only image repository the spoke will run. The
	// SwitchToTag handler builds the image reference as ImagePrefix:tag, so
	// verification guarantees the tag grammar cannot escape that repository.
	ImagePrefix string
	// CurrentRef is the spoke's current version line (typically the git
	// branch the binary was built from, e.g. "v2"). Used to enforce the
	// same-major/same-minor constraint.
	CurrentRef string
	// AcceptKeyMaterial opts in to hub-delivered GitHub App credentials.
	// Default false: unsolicited key material is rejected.
	AcceptKeyMaterial bool
}

// normalize fills safe defaults.
func (p HubTrustPolicy) normalize() HubTrustPolicy {
	if p.UpgradePolicy == "" {
		p.UpgradePolicy = UpgradePolicyAllowMinor
	}
	if p.ImagePrefix == "" {
		p.ImagePrefix = DefaultHubImagePrefix
	}
	return p
}

// VerifyHubInstruction is the single choke point every hub-issued instruction
// funnels through before the spoke acts on it. It returns nil to accept, or a
// descriptive error to reject. Rejections are logged at Warn (audible);
// acceptances at Debug (heartbeats repeat instructions every beat, so accept
// logging would be noise — the applying code logs material changes itself).
func VerifyHubInstruction(logger *slog.Logger, policy HubTrustPolicy, in HubInstruction) error {
	p := policy.normalize()
	var err error
	switch in.Kind {
	case InstructionUpgradeSHA:
		err = p.verifyUpgradeSHA(in.SHA)
	case InstructionSwitchTag:
		err = p.verifySwitchTag(in.Tag)
	case InstructionGitHubAppConfig:
		err = p.verifyGitHubAppConfig(in.GitHubApp)
	case InstructionAuthorizedUsers:
		err = p.verifyAuthorizedUsers(in.AuthorizedUsers)
	case InstructionGateway:
		err = p.verifyGateway(in.Gateway)
	default:
		err = fmt.Errorf("unknown instruction kind %q", in.Kind)
	}
	if err != nil {
		logger.Warn("hub instruction REJECTED by spoke policy (F12)",
			"kind", in.Kind, "reason", err.Error())
		return err
	}
	logger.Debug("hub instruction accepted by spoke policy", "kind", in.Kind)
	return nil
}

// verifyUpgradeSHA validates an UpgradeTo instruction. A SHA upgrade re-pulls
// the spoke's CURRENT deployment tag (an operator-chosen line) and restarts,
// so it stays on the same image line; pin refuses even that.
func (p HubTrustPolicy) verifyUpgradeSHA(sha string) error {
	if p.UpgradePolicy == UpgradePolicyPin {
		return fmt.Errorf("upgrade_policy=pin refuses hub-issued upgrades (target %q)", sha)
	}
	if p.UpgradePolicy != UpgradePolicyAllowMinor && p.UpgradePolicy != UpgradePolicyAllowPatch {
		return fmt.Errorf("unrecognized upgrade_policy %q fails closed", p.UpgradePolicy)
	}
	if !shaPattern.MatchString(sha) {
		return fmt.Errorf("upgrade target %q is not a 7-40 char hex SHA", sha)
	}
	return nil
}

// verifySwitchTag validates a SwitchToTag instruction against the tag grammar
// and the configured version-line policy.
func (p HubTrustPolicy) verifySwitchTag(tag string) error {
	if p.UpgradePolicy == UpgradePolicyPin {
		return fmt.Errorf("upgrade_policy=pin refuses hub-issued image switch (tag %q)", tag)
	}
	if p.UpgradePolicy != UpgradePolicyAllowMinor && p.UpgradePolicy != UpgradePolicyAllowPatch {
		return fmt.Errorf("unrecognized upgrade_policy %q fails closed", p.UpgradePolicy)
	}
	if !dockerTagPattern.MatchString(tag) {
		return fmt.Errorf("tag %q is not a valid docker tag (cannot safely extend %s:)", tag, p.ImagePrefix)
	}
	curMaj, curMin, curOK := parseVersionLine(p.CurrentRef)
	tgtMaj, tgtMin, tgtOK := parseVersionLine(tag)
	switch p.UpgradePolicy {
	case UpgradePolicyAllowMinor:
		if curOK {
			if !tgtOK || tgtMaj != curMaj {
				return fmt.Errorf("tag %q is off the running major line %q (policy allow_minor)", tag, p.CurrentRef)
			}
			return nil
		}
		// Running line is unparseable (dev build) — still require the target
		// to be a version-pattern tag so arbitrary names ("evil", "main") are
		// refused.
		if !tgtOK {
			return fmt.Errorf("tag %q is not a version-pattern tag and the running line %q is unknown (policy allow_minor)", tag, p.CurrentRef)
		}
		return nil
	case UpgradePolicyAllowPatch:
		if !curOK || curMin == "" {
			return fmt.Errorf("running line %q has no major.minor to pin against (policy allow_patch fails closed)", p.CurrentRef)
		}
		if !tgtOK || tgtMaj != curMaj || tgtMin != curMin {
			return fmt.Errorf("tag %q is off the running minor line %q (policy allow_patch)", tag, p.CurrentRef)
		}
		return nil
	}
	return fmt.Errorf("unrecognized upgrade_policy %q fails closed", p.UpgradePolicy)
}

// verifyGitHubAppConfig gates hub-delivered GitHub App credentials behind the
// spoke's explicit opt-in and a schema sanity check.
func (p HubTrustPolicy) verifyGitHubAppConfig(cfg *HeartbeatGitHubAppConfig) error {
	if !p.AcceptKeyMaterial {
		return fmt.Errorf("hub delivered GitHub App key material but accept_github_app_config is not set (default off)")
	}
	if cfg == nil {
		return fmt.Errorf("nil github app config")
	}
	if cfg.AppID <= 0 || cfg.InstallationID <= 0 {
		return fmt.Errorf("github app config has non-positive app_id (%d) or installation_id (%d)", cfg.AppID, cfg.InstallationID)
	}
	if cfg.PrivateKey != "" &&
		!(strings.Contains(cfg.PrivateKey, "-----BEGIN") && strings.Contains(cfg.PrivateKey, "PRIVATE KEY-----")) {
		return fmt.Errorf("delivered private key is not a PEM private-key block")
	}
	return nil
}

// verifyAuthorizedUsers sanity-checks the hub's authoritative access list:
// bounded length, and every entry must be "username" or "username:role" with
// a GitHub-grammar username and a known role. A single bad entry rejects the
// whole update (fail closed rather than partially reconcile).
func (p HubTrustPolicy) verifyAuthorizedUsers(users []string) error {
	if len(users) > maxAuthorizedUsers {
		return fmt.Errorf("authorized users list has %d entries (max %d)", len(users), maxAuthorizedUsers)
	}
	for _, entry := range users {
		name, role, hasRole := strings.Cut(entry, ":")
		if hasRole && strings.Contains(role, ":") {
			return fmt.Errorf("authorized users entry %q has more than one ':'", entry)
		}
		if !githubLoginPattern.MatchString(name) {
			return fmt.Errorf("authorized users entry %q is not a valid GitHub username", entry)
		}
		if hasRole && role != "owner" && role != "read" {
			return fmt.Errorf("authorized users entry %q has unknown role %q", entry, role)
		}
	}
	return nil
}

// verifyGateway sanity-checks a hub-delivered model gateway: identifier
// grammar, an https endpoint, and a non-empty key.
func (p HubTrustPolicy) verifyGateway(gw *HeartbeatGatewayConfig) error {
	if gw == nil {
		return fmt.Errorf("nil gateway config")
	}
	if !gatewayNamePattern.MatchString(gw.Name) {
		return fmt.Errorf("gateway name %q is not a valid identifier", gw.Name)
	}
	if !gatewayNamePattern.MatchString(gw.Kind) {
		return fmt.Errorf("gateway kind %q is not a valid identifier", gw.Kind)
	}
	u, err := url.Parse(gw.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("gateway endpoint %q is not a valid https URL", gw.Endpoint)
	}
	if gw.DefaultModel != "" && !modelNamePattern.MatchString(gw.DefaultModel) {
		return fmt.Errorf("gateway default model %q has unexpected characters", gw.DefaultModel)
	}
	if gw.Key == "" {
		return fmt.Errorf("gateway %q delivered without a key", gw.Name)
	}
	return nil
}

// parseVersionLine extracts the leading numeric major (and optional minor)
// line from a ref or tag: "v2" → ("2","",true), "v2.1.3" → ("2","1",true),
// "v2-latest" → ("2","",true), "main"/"unknown" → ("","",false).
func parseVersionLine(ref string) (major, minor string, ok bool) {
	m := versionLineRe.FindStringSubmatch(ref)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}
