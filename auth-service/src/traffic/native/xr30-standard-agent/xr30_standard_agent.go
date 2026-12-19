// Fixed single-purpose native Go XR30 Standard Persistent Sample Agent (Go standard library ONLY).
//
// Cross-compile for Kwrt Linux arm64 (zero external dependencies; no Node required on XR30):
//   GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
//     -o xr30-standard-agent xr30_standard_agent.go
//
// Modes:
//   -mode claim-pop     Authenticated claim + 3-WG X25519/HKDF/HMAC PoP preflight receipt (keys stay local 0600).
//   -mode sync-apply    Authenticated pull of verified 7-file core + order-bound standard supplement,
//                       ownership-aware atomic apply with crash journal & prior-generation backup (files + symlinks),
//                       single guarded boot owner (nsp-xr30-standard; zero per-service S* bypass links),
//                       real OpenWrt rc.common execution & explicit auto=0 interface bring-up in data-chain order,
//                       and staged-ack + standard-ack.
//   -mode boot-recover  Offline OpenWrt procd guarded boot recovery strictly from on-device persisted state +
//                       local 0600 secrets (ZERO dependency on Mac host, Auth server, or short-lived pairing token).
//   -mode rollback      Exact owned-only rollback requiring matching orderBindingCommitment and intact file digests.
//
// Non-negotiable safety invariants:
// - NEVER touches, installs, stops, restarts, or widens /etc/tailscale, /etc/init.d/tailscale,
//   /etc/config/tailscale, /usr/share/nftables.d/chain-pre/{input,forward}/01-ts-xr30.nft,
//   existing nginx/uwsgi/dropbear, or wholesale /etc/config/{network,wireless,dhcp,firewall,passwall2}.
// - NEVER executes OpenWrt rc.common scripts via `/bin/sh /etc/init.d/<svc> ...` (which bypasses shebang);
//   always validates script form + executable bit and invokes the real rc entrypoint.
// - NEVER creates per-service /etc/rc.d/S* symlinks that bypass the top-level same-generation guard;
//   uses ONE guarded boot owner (/etc/init.d/nsp-xr30-standard -> S94nsp-xr30-standard).
// - NEVER modifies main default route, WAN/LAN interfaces, or PassWall2 @global[0] (PassWall2 stays inert/pending).
// - NEVER enables alert or recorder without explicit persisted authorization state (default OFF).
// - NEVER claims physical hardware reboot verification from a local test call, simulated ACK, or compiled binary.
// - NEVER promotes formal order activation or 2X billing; independent 6-route proof remains separate.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	coreBundleKind          = "xr30_staged_delivery_bundle_v1"
	coreStageManifestKind   = "xr30_staged_native_configs_v1"
	coreStageManifestPath   = "stage-manifest.json"
	stdBundleKind           = "xr30_standard_supplement_bundle_v1"
	stdSupplementKind       = "xr30_reusable_master_supplement_v1"
	stdSupplementManifest   = "master-supplement/supplement-manifest.json"
	expectedPoPAlg          = "x25519-hkdf-sha256-hmac-sha256"
	workerKeyPoPDomain      = "nsp-xr30-worker-key-pop-v1"
	workerPrivKeyFilename   = "worker_x25519.key"
	stateDirRel             = ".nsp-standard-state"
	lockFilename            = ".lock"
	activeGenFilename       = "active-generation.json"
	prevGenFilename         = "previous-generation.json"
	bootManifestFilename    = "boot-manifest.json"
	txnJournalFilename      = ".txn-journal.json"
	prevBackupDirname       = ".prev-backup"
	alertAuthFilename       = "alert.authorized"
	recorderAuthFilename    = "recorder.authorized"
	wlanAuthFilename        = "wlan.authorized"
	passwall2AuthFilename   = "passwall2.authorized"
	alertAuthExactLine      = "NSP_ALERT_AUTHORIZED=1"
	recorderAuthExactLine   = "NSP_RECORDER_AUTHORIZED=1"
	wlanAuthExactLine       = "NSP_WLAN_AUTHORIZED=1"
	passwall2AuthExactLine  = "NSP_PASSWALL2_GLOBAL_AUTHORIZED=1"
	defaultSecretsRelDir    = "etc/nsp-secrets"
	bootOwnerServiceName    = "nsp-xr30-standard"
	bootOwnerInitPath       = "/etc/init.d/nsp-xr30-standard"
	bootOwnerMarker         = "# NSP_OWNED_BOOT_OWNER=xr30-standard-v1"
	bootOwnerStartSymlink   = "/etc/rc.d/S94nsp-xr30-standard"
	bootOwnerStopSymlink    = "/etc/rc.d/K12nsp-xr30-standard"
	bootOwnerSymlinkTarget  = "../init.d/nsp-xr30-standard"
	wgRoamRuntimeRelDir     = "var/run/nsp-wg-roam"
	wgRoamRuntimeLeafName   = "nsp-wg-roam"
	wgRoamLockFilename      = "wg-roam-ctl.lock"
)

// Immutable non-UCI management, Tailscale, LuCI, and firewall include sentinel paths.
// Forbidden for file-bundle overwrite AND verified for exact byte SHA-256 preservation.
var immutableProtectedPaths = []string{
	"/etc/tailscale",
	"/etc/tailscale/tailscaled.state",
	"/etc/init.d/tailscale",
	"/etc/config/tailscale",
	"/usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft",
	"/usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft",
	"/etc/nginx",
	"/etc/uwsgi",
	"/etc/init.d/nginx",
	"/etc/init.d/uwsgi",
	"/etc/init.d/dropbear",
	"/etc/dropbear",
}

// Scoped UCI packages: forbidden for whole-file bundle overwrite, verified via
// canonical committed non-owned section semantics and relative order (NEVER whole-file byte SHA).
var scopedProtectedUciPackages = []string{
	"network",
	"wireless",
	"dhcp",
	"firewall",
	"passwall2",
}

// Combined list of ALL paths forbidden for direct file-bundle overwrite (assertNotProtectedTarget).
var protectedManagementPaths = []string{
	"/etc/tailscale",
	"/etc/tailscale/tailscaled.state",
	"/etc/init.d/tailscale",
	"/etc/config/tailscale",
	"/usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft",
	"/usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft",
	"/etc/nginx",
	"/etc/uwsgi",
	"/etc/init.d/nginx",
	"/etc/init.d/uwsgi",
	"/etc/init.d/dropbear",
	"/etc/dropbear",
	"/etc/config/network",
	"/etc/config/wireless",
	"/etc/config/dhcp",
	"/etc/config/firewall",
	"/etc/config/passwall2",
}

type uciSectionRule struct {
	Package      string
	Name         string
	ExpectedType string
}

type uciScriptOwnershipSpec struct {
	ScopePrefix string
	Sections    map[string]uciSectionRule // "<pkg>.<name>" -> exact expected ownership
}

// Compiled-in exact named UCI section allowlist per verified 5.1/5.2/5.8 reconcile script.
// NEVER authorizes generic nsp_ prefixes or section/marker names without an exact verified owner scope.
var knownUciSectionsByScript = map[string]uciScriptOwnershipSpec{
	"/usr/local/bin/nsp-reconcile-wg-interfaces.sh": {
		ScopePrefix: "nsp51-",
		Sections: map[string]uciSectionRule{
			"network.wg0":                     {Package: "network", Name: "wg0", ExpectedType: "interface"},
			"network.nsp_peer_wg0":            {Package: "network", Name: "nsp_peer_wg0", ExpectedType: "wireguard_wg0"},
			"network.wg_probe":                {Package: "network", Name: "wg_probe", ExpectedType: "interface"},
			"network.nsp_peer_wg_probe":       {Package: "network", Name: "nsp_peer_wg_probe", ExpectedType: "wireguard_wg_probe"},
			"network.wg1":                     {Package: "network", Name: "wg1", ExpectedType: "interface"},
			"network.nsp_peer_wg1":            {Package: "network", Name: "nsp_peer_wg1", ExpectedType: "wireguard_wg1"},
			"network.nsp_rule_e1_t101":        {Package: "network", Name: "nsp_rule_e1_t101", ExpectedType: "rule"},
			"network.nsp_rule_e2_t102":        {Package: "network", Name: "nsp_rule_e2_t102", ExpectedType: "rule"},
			"network.nsp_rule_live_dns_t100":  {Package: "network", Name: "nsp_rule_live_dns_t100", ExpectedType: "rule"},
			"network.nsp_rule_live_src_t100":  {Package: "network", Name: "nsp_rule_live_src_t100", ExpectedType: "rule"},
			"network.nsp_live_blackhole_t100": {Package: "network", Name: "nsp_live_blackhole_t100", ExpectedType: "route"},
		},
	},
	"/usr/local/bin/nsp-reconcile-br-live.sh": {
		ScopePrefix: "nsp52-",
		Sections: map[string]uciSectionRule{
			"network.nsp_br_live":                  {Package: "network", Name: "nsp_br_live", ExpectedType: "device"},
			"network.lan_live":                     {Package: "network", Name: "lan_live", ExpectedType: "interface"},
			"dhcp.lan_live":                        {Package: "dhcp", Name: "lan_live", ExpectedType: "dhcp"},
			"wireless.nsp_live_5g":                 {Package: "wireless", Name: "nsp_live_5g", ExpectedType: "wifi-iface"},
			"wireless.nsp_daily_5g":                {Package: "wireless", Name: "nsp_daily_5g", ExpectedType: "wifi-iface"},
			"firewall.nsp_zone_lan_live":           {Package: "firewall", Name: "nsp_zone_lan_live", ExpectedType: "zone"},
			"firewall.nsp_zone_live_wg":            {Package: "firewall", Name: "nsp_zone_live_wg", ExpectedType: "zone"},
			"firewall.nsp_fwd_live_to_wg":          {Package: "firewall", Name: "nsp_fwd_live_to_wg", ExpectedType: "forwarding"},
			"firewall.nsp_rule_live_dhcp67":        {Package: "firewall", Name: "nsp_rule_live_dhcp67", ExpectedType: "rule"},
			"firewall.nsp_redirect_live_dns53":     {Package: "firewall", Name: "nsp_redirect_live_dns53", ExpectedType: "redirect"},
			"firewall.nsp_rule_live_reject_dot853": {Package: "firewall", Name: "nsp_rule_live_reject_dot853", ExpectedType: "rule"},
			"firewall.nsp_rule_live_reject_ipv6":   {Package: "firewall", Name: "nsp_rule_live_reject_ipv6", ExpectedType: "rule"},
		},
	},
	"/usr/local/bin/nsp-reconcile-passwall2-daily.sh": {
		ScopePrefix: "nsp58-",
		Sections: map[string]uciSectionRule{
			"passwall2.nsp_app_e1_r2":               {Package: "passwall2", Name: "nsp_app_e1_r2", ExpectedType: "nodes"},
			"passwall2.nsp_app_e1_r1":               {Package: "passwall2", Name: "nsp_app_e1_r1", ExpectedType: "nodes"},
			"passwall2.nsp_pw_ha":                   {Package: "passwall2", Name: "nsp_pw_ha", ExpectedType: "nodes"},
			"passwall2.nsp_shunt_live_relay_direct": {Package: "passwall2", Name: "nsp_shunt_live_relay_direct", ExpectedType: "shunt_rules"},
			"passwall2.nsp_shunt_private_direct":    {Package: "passwall2", Name: "nsp_shunt_private_direct", ExpectedType: "shunt_rules"},
			"passwall2.nsp_shunt_china_direct":      {Package: "passwall2", Name: "nsp_shunt_china_direct", ExpectedType: "shunt_rules"},
			"passwall2.nsp_shunt_no_apple_relay":    {Package: "passwall2", Name: "nsp_shunt_no_apple_relay", ExpectedType: "shunt_rules"},
			"passwall2.nsp_pw_shunt":                {Package: "passwall2", Name: "nsp_pw_shunt", ExpectedType: "nodes"},
			"passwall2.nsp_acl_live_bypass":         {Package: "passwall2", Name: "nsp_acl_live_bypass", ExpectedType: "acl_rule"},
			"passwall2.nsp_acl_live_src":            {Package: "passwall2", Name: "nsp_acl_live_src", ExpectedType: "acl_rule"},
		},
	},
}

var forbiddenNonOpenWrtRoots = []string{
	"/etc", "/usr", "/lib", "/sbin", "/bin", "/rom", "/overlay", "/proc", "/sys", "/dev",
}

// Compiled-in fixed allowlist of 7-file core relative paths -> target paths (no arbitrary paths!).
var coreTargetByRelPath = map[string]string{
	"xray-live/live-tunnel.json":  "/etc/xray-live/live-tunnel.json",
	"init.d/sing-box-live":        "/etc/init.d/sing-box-live",
	"bin/wg-roam-ctl.sh":          "/usr/local/bin/wg-roam-ctl.sh",
	"bin/wg-roam.sh":              "/usr/local/bin/wg-roam.sh",
	"init.d/wg-roam":              "/etc/init.d/wg-roam",
	"wireguard/peers-public.json": "/etc/nsp-master/wireguard-peers-public.json",
}

// Compiled-in fixed allowlist of standard supplement relative paths -> intended target paths.
var supplementTargetByRelPath = map[string]string{
	"master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh":       "/usr/local/bin/nsp-reconcile-wg-interfaces.sh",
	"master-supplement/5.2-live-wlan/reconcile-br-live.sh":             "/usr/local/bin/nsp-reconcile-br-live.sh",
	"master-supplement/5.6-cake/95-wg-roam":                            "/etc/hotplug.d/iface/95-wg-roam",
	"master-supplement/5.6-cake/cake-owned-ctl.sh":                     "/usr/local/bin/nsp-cake-owned-ctl.sh",
	"master-supplement/5.7-alert/wg-roam-alert.sh":                     "/usr/bin/wg-roam-alert.sh",
	"master-supplement/5.7-alert/init.d-wg-roam-alert":                 "/etc/init.d/wg-roam-alert",
	"master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh":     "/usr/local/bin/nsp-reconcile-passwall2-daily.sh",
	"master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh":   "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
	"master-supplement/5.9-sysctl-oom/99-nsp-live-rmem.conf":           "/etc/sysctl.d/99-nsp-live-rmem.conf",
	"master-supplement/5.9-sysctl-oom/live-oom-protect.sh":             "/usr/bin/live-oom-protect.sh",
	"master-supplement/5.10-observability/observability-contract.json": "/etc/nsp-master/observability-contract.json",
	"master-supplement/5.10-observability/live-rec-report":             "/usr/bin/live-rec-report",
	"master-supplement/5.10-observability/live-check.sh":               "/usr/bin/live-check.sh",
	"master-supplement/5.10-observability/live-rec.sh":                 "/usr/bin/live-rec.sh",
	"master-supplement/5.10-observability/init.d-live-rec":             "/etc/init.d/live-rec",
	"master-supplement/5.10-observability/xr30-idle-speedtest.sh":      "/etc/nsp-speedtest/xr30-idle-speedtest.sh",
	"master-supplement/5.10-observability/xr30-live-rec-readonly.sh":   "/etc/nsp-speedtest/xr30-live-rec-readonly.sh",
	"master-supplement/5.10-observability/worker-config.json":          "/etc/nsp-speedtest/worker.json",
	stdSupplementManifest:                                              "/etc/nsp-master/supplement-manifest.json",
}

// Compiled-in fixed allowlist of owned OpenWrt procd per-service names (NEVER tailscale/nginx/uwsgi/dropbear/passwall2).
// Note: these MUST NOT have per-service /etc/rc.d/S* boot links; they are started ONLY by guarded boot owner nsp-xr30-standard.
var allowedOwnedServiceNames = map[string]bool{
	"sing-box-live": true,
	"wg-roam":       true,
	"wg-roam-alert": true,
	"live-rec":      true,
}

// Compiled-in fixed allowlist of owned auto=0 OpenWrt interfaces explicitly brought up/down.
// NEVER touches wan, lan, tailscale0, or main default route.
var allowedOwnedInterfaces = map[string]bool{
	"wg0":      true,
	"wg_probe": true,
	"wg1":      true,
	"lan_live": true,
}

func hasOwnedTarget(owned map[string]ownedFileMeta, target string) bool {
	for _, meta := range owned {
		if meta.IntendedTargetPath == target {
			return true
		}
	}
	return false
}

var (
	hex64Re            = regexp.MustCompile(`^[a-f0-9]{64}$`)
	uuidRe             = regexp.MustCompile(`(?i)^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	placeholderRe      = regexp.MustCompile(`@@[A-Z0-9_]+@@|<[A-Z0-9_]+>`)
	privateKeyRe       = regexp.MustCompile(`(?i)PrivateKey\s*=|"privateKey"|"devicePrivateKey"|BEGIN [A-Z ]*PRIVATE KEY|tskey-|--authkey|TAILSCALE_AUTHKEY`)
	ownerScopeAssignRe = regexp.MustCompile(`(?m)^OWNER_SCOPE="(nsp(?:51|52|58)-[a-f0-9]{32})"$`)
	uciSetSectionRe    = regexp.MustCompile(`(?m)^\s*reconcile_uci\s+set\s+([a-z0-9_]+)\.([a-zA-Z0-9_]+)=([a-zA-Z0-9_-]+)\s*$`)
	uciSetManagedRe    = regexp.MustCompile(`(?m)^\s*reconcile_uci\s+set\s+([a-z0-9_]+)\.([a-zA-Z0-9_]+)\.nsp_managed='1'\s*$`)
	uciSetScopeRe      = regexp.MustCompile(`(?m)^\s*reconcile_uci\s+set\s+([a-z0-9_]+)\.([a-zA-Z0-9_]+)\.nsp_owner_scope='(nsp(?:51|52|58)-[a-f0-9]{32})'\s*$`)
	cakeBwAssignRe     = regexp.MustCompile(`(?m)^BW="([1-9][0-9]{0,3}(?:kbit|mbit|gbit))"$`)
	cakeDevLoopRe      = regexp.MustCompile(`(?m)^for dev in wg0 wg1; do$`)
	cakeReplaceTplRe   = regexp.MustCompile(`root cake bandwidth "\$BW" rtt 200ms diffserv4 nat`)
	cakeBwTokenRe      = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)(bit|kbit|mbit|gbit)$`)
	cakeRttTokenRe     = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)ms$`)
	cakeQdiscNameRe    = regexp.MustCompile(`^[a-z0-9_]+$`)
)

// Compiled-in fixed §5.6 CAKE target interfaces ONLY (NEVER wg_probe, wan, lan, br-live, or tailscale0).
var allowedCakeBootInterfaces = []string{"wg0", "wg1"}

// ---- Shared Crypto & Strict Filesystem Helpers ----

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func hkdfSHA256Len32(ikm, salt, info []byte) []byte {
	prk := hmacSHA256(salt, ikm)
	t1 := make([]byte, len(info)+1)
	copy(t1, info)
	t1[len(info)] = 0x01
	return hmacSHA256(prk, t1)
}

func decodeCanonicalKey32(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if len(trimmed) != 44 || trimmed[43] != '=' {
		return nil, errors.New("invalid_wg_key_length")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != trimmed {
		return nil, errors.New("invalid_wg_key_base64")
	}
	var zero [32]byte
	if bytes.Equal(raw, zero[:]) {
		return nil, errors.New("zero_wg_key_rejected")
	}
	return raw, nil
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func assertNotProtectedTarget(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return "", errors.New("target_path_invalid")
	}
	norm := path.Clean(p)
	if norm != p {
		return "", errors.New("target_path_invalid")
	}
	for _, prot := range protectedManagementPaths {
		if norm == prot || strings.HasPrefix(norm, prot+"/") || strings.HasPrefix(prot, norm+"/") {
			return "", errors.New("protected_tailscale_or_management_path_forbidden")
		}
	}
	return norm, nil
}

func assertTargetRoot(targetRoot string, allowOpenWrtRoot bool) (string, bool, error) {
	if !filepath.IsAbs(targetRoot) || strings.Contains(targetRoot, "..") {
		return "", false, errors.New("target_root_untrusted")
	}
	cleaned := filepath.Clean(targetRoot)
	if cleaned == "/" {
		if !allowOpenWrtRoot || runtime.GOOS != "linux" {
			return "", false, errors.New("active_system_root_forbidden")
		}
		if _, err := os.Stat("/etc/openwrt_release"); err != nil {
			return "", false, errors.New("openwrt_release_required_for_live_root")
		}
		return "/", true, nil
	}
	for _, f := range forbiddenNonOpenWrtRoots {
		if cleaned == f || strings.HasPrefix(cleaned, f+"/") {
			return "", false, errors.New("active_system_root_forbidden")
		}
	}
	st, err := os.Lstat(cleaned)
	if err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || (st.Mode().Perm()&0o077) != 0 {
		return "", false, errors.New("target_root_untrusted")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return "", false, errors.New("target_root_untrusted")
	}
	realPath, err := filepath.EvalSymlinks(cleaned)
	if err != nil || realPath != cleaned {
		return "", false, errors.New("target_root_untrusted")
	}
	return realPath, false, nil
}

func readStrictRegularFile(fullPath string, require0600 bool) ([]byte, error) {
	st, err := os.Lstat(fullPath)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || (st.Mode()&os.ModeSymlink) != 0 {
		return nil, errors.New("foreign_or_symlink_file_collision")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if sys.Nlink != 1 || int(sys.Uid) != os.Getuid() {
			return nil, errors.New("foreign_or_symlink_file_collision")
		}
	}
	if require0600 && st.Mode().Perm() != 0o600 {
		return nil, errors.New("secret_file_mode_untrusted")
	}
	f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 4*1024*1024))
}

func assertExecutableRegularFile(fullPath string) ([]byte, error) {
	st, err := os.Lstat(fullPath)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || (st.Mode()&os.ModeSymlink) != 0 {
		return nil, errors.New("script_not_regular_file")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if sys.Nlink != 1 || int(sys.Uid) != os.Getuid() {
			return nil, errors.New("script_ownership_untrusted")
		}
	}
	if (st.Mode().Perm() & 0o100) == 0 {
		return nil, errors.New("script_not_executable")
	}
	f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 4*1024*1024))
}

// Inspects original OpenWrt rc.common script form AND executable permission before any rc invocation.
func validateRcCommonScript(fullPath string, requireBootOwnerMarker bool) error {
	raw, err := assertExecutableRegularFile(fullPath)
	if err != nil {
		return err
	}
	text := string(raw)
	if !strings.HasPrefix(text, "#!/bin/sh /etc/rc.common\n") ||
		!strings.Contains(text, "USE_PROCD=1") ||
		!strings.Contains(text, "START=") ||
		!strings.Contains(text, "start_service()") {
		return errors.New("rc_common_script_form_invalid")
	}
	if requireBootOwnerMarker && !strings.Contains(text, bootOwnerMarker) {
		return errors.New("boot_owner_marker_missing")
	}
	return nil
}

func readStrictTokenFile(tokenPath string) (string, error) {
	if !filepath.IsAbs(tokenPath) || strings.Contains(tokenPath, "..") {
		return "", errors.New("token_file_untrusted")
	}
	raw, err := readStrictRegularFile(tokenPath, true)
	if err != nil {
		return "", errors.New("token_file_untrusted")
	}
	tok := string(raw)
	if !hex64Re.MatchString(tok) {
		return "", errors.New("token_format_invalid")
	}
	return tok, nil
}

func ensureDirNoSymlink(root, relDir string, liveOpenWrtRoot bool) (string, error) {
	if relDir == "" || relDir == "." {
		return root, nil
	}
	cur := root
	for _, part := range strings.Split(relDir, "/") {
		if part == "" {
			continue
		}
		if part == "." || part == ".." || strings.Contains(part, `\`) {
			return "", errors.New("path_segment_invalid")
		}
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			perm := os.FileMode(0o700)
			if liveOpenWrtRoot && (cur == "/etc" || cur == "/etc/rc.d" || cur == "/usr" || cur == "/usr/bin" || cur == "/usr/local" || cur == "/usr/local/bin") {
				perm = 0o755
			}
			if err := os.Mkdir(cur, perm); err != nil {
				return "", err
			}
			st, err = os.Lstat(cur)
		}
		if err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 {
			return "", errors.New("foreign_or_symlink_dir_collision")
		}
		if !liveOpenWrtRoot {
			if (st.Mode().Perm() & 0o077) != 0 {
				return "", errors.New("foreign_or_symlink_dir_collision")
			}
			if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
				return "", errors.New("foreign_or_symlink_dir_collision")
			}
		}
	}
	return cur, nil
}

func writeFsyncedFile(targetPath string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmpPath := filepath.Join(dir, fmt.Sprintf(".nsp-std.%d.%d.tmp", os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ---- Pinned HTTPS TLS 1.3 Client (Exact Pattern from Vetted xr30-staged-consumer.go) ----

func buildHTTPClient(authURL, connectIP, caCertPath, leafPin string, allowLoopbackHTTP, allowPublicWebPKI bool) (*http.Client, error) {
	u, err := url.Parse(authURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("auth_url_invalid")
	}
	if u.Scheme == "http" {
		if !allowLoopbackHTTP || u.Hostname() != "127.0.0.1" {
			return nil, errors.New("https_required")
		}
		return &http.Client{
			Timeout:   60 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}, nil
	}
	if u.Scheme != "https" {
		return nil, errors.New("https_required")
	}
	var pool *x509.CertPool
	if caCertPath != "" {
		caBytes, err := readStrictRegularFile(caCertPath, false)
		if err != nil {
			return nil, errors.New("ca_cert_unreadable")
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, errors.New("ca_cert_invalid")
		}
	} else if !allowPublicWebPKI {
		return nil, errors.New("pinned_ca_and_spki_required")
	}
	if !allowPublicWebPKI && !strings.HasPrefix(leafPin, "sha256//") {
		return nil, errors.New("pinned_ca_and_spki_required")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: u.Hostname(),
		RootCAs:    pool,
	}
	if strings.HasPrefix(leafPin, "sha256//") {
		tlsCfg.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("tls_chain_unverified")
			}
			leaf := verifiedChains[0][0]
			sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			actualPin := "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
			if actualPin != leafPin {
				return errors.New("tls_spki_pin_mismatch")
			}
			return nil
		}
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   tlsCfg,
	}
	if connectIP != "" {
		ip := net.ParseIP(connectIP).To4()
		if ip == nil || ip.IsUnspecified() {
			return nil, errors.New("connect_ip_invalid")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		fixedAddr := net.JoinHostPort(ip.String(), port)
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", fixedAddr)
		}
	}
	return &http.Client{Timeout: 90 * time.Second, Transport: tr}, nil
}

func postJSON(client *http.Client, endpoint, token string, body any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, respBytes, err
}

func postJSONIdempotentRetry(client *http.Client, endpoint, token string, body any, maxAttempts int) (int, []byte, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastSt int
	var lastRaw []byte
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		lastSt, lastRaw, lastErr = postJSON(client, endpoint, token, body)
		if lastErr == nil && lastSt < 502 {
			return lastSt, lastRaw, nil
		}
		if attempt < maxAttempts {
			time.Sleep(time.Duration(attempt*350) * time.Millisecond)
		}
	}
	return lastSt, lastRaw, lastErr
}

// ---- Wire Types (1-to-1 Match with Auth router-onboarding.ts / router-xr30-standard-sample.ts) ----

type claimResponse struct {
	DeviceID             string          `json:"deviceId"`
	DeliveryID           string          `json:"deliveryId"`
	Generation           int             `json:"generation"`
	ConfigurationVersion string          `json:"configurationVersion"`
	Content              string          `json:"content"`
	Sha256               string          `json:"sha256"`
	Challenge            string          `json:"challenge"`
	LaneChallenges       json.RawMessage `json:"laneChallenges,omitempty"`
	KeyPairingChallenge  *struct {
		Algorithm             string   `json:"algorithm"`
		ServerPublicKey       string   `json:"serverPublicKey"`
		ServerPublicKeySha256 string   `json:"serverPublicKeySha256"`
		Roles                 []string `json:"roles"`
		WorkerKexChallenge    *struct {
			Algorithm             string `json:"algorithm"`
			ServerPublicKey       string `json:"serverPublicKey"`
			ServerPublicKeySha256 string `json:"serverPublicKeySha256"`
		} `json:"workerKexChallenge,omitempty"`
	} `json:"keyPairingChallenge"`
}

type tripleKeys struct {
	E1Business string `json:"e1_business"`
	E1Probe    string `json:"e1_probe"`
	E2Business string `json:"e2_business"`
}

type coreBundleFile struct {
	RelativePath string `json:"relativePath"`
	Mode         string `json:"mode"`
	Syntax       string `json:"syntax"`
	Content      string `json:"content"`
	Sha256       string `json:"sha256"`
}

type coreDeliveryBundle struct {
	Kind                                string           `json:"kind"`
	SchemaVersion                       int              `json:"schemaVersion"`
	DeliveryID                          string           `json:"deliveryId"`
	DeviceID                            string           `json:"deviceId"`
	Generation                          int              `json:"generation"`
	ConfigurationVersion                string           `json:"configurationVersion"`
	MasterSha256                        string           `json:"masterSha256"`
	OverlaySha256                       string           `json:"overlaySha256"`
	StageBundleSha256                   string           `json:"stageBundleSha256"`
	DeliveryNonce                       string           `json:"deliveryNonce"`
	DevicePrivateKeysIncluded           *bool            `json:"devicePrivateKeysIncluded"`
	IndependentSixRequiredForActivation *bool            `json:"independentSixRequiredForActivation"`
	Files                               []coreBundleFile `json:"files"`
}

type stdBundleFile struct {
	Section            string `json:"section"`
	RelativePath       string `json:"relativePath"`
	IntendedTargetPath string `json:"intendedTargetPath"`
	Mode               string `json:"mode"`
	Syntax             string `json:"syntax"`
	Content            string `json:"content"`
	Sha256             string `json:"sha256"`
}

type tenantFeatureAuthorizations struct {
	WlanEnable               bool `json:"wlanEnable"`
	Alert                    bool `json:"alert"`
	Passwall2GlobalSelection bool `json:"passwall2GlobalSelection"`
	Recorder                 bool `json:"recorder"`
}

type localFeatureLandingEvidence struct {
	WlanPskValidated        bool   `json:"wlanPskValidated"`
	WlanAuthFileSha256      string `json:"wlanAuthFileSha256,omitempty"`
	WlanReadbackEnabled     bool   `json:"wlanReadbackEnabled"`
	AlertWebhookValidated   bool   `json:"alertWebhookValidated"`
	AlertAuthFileSha256     string `json:"alertAuthFileSha256,omitempty"`
	AlertServiceStarted     bool   `json:"alertServiceStarted"`
	Passwall2AuthFileSha256 string `json:"passwall2AuthFileSha256,omitempty"`
	Passwall2ReadbackActive bool   `json:"passwall2ReadbackActive"`
	RecorderAuthFileSha256  string `json:"recorderAuthFileSha256,omitempty"`
	RecorderServiceStarted  bool   `json:"recorderServiceStarted"`
}

type stdDeliveryBundle struct {
	Kind                                string                       `json:"kind"`
	SchemaVersion                       int                          `json:"schemaVersion"`
	DeliveryID                          string                       `json:"deliveryId"`
	DeviceID                            string                       `json:"deviceId"`
	Generation                          int                          `json:"generation"`
	ConfigurationVersion                string                       `json:"configurationVersion"`
	MasterSha256                        string                       `json:"masterSha256"`
	StageBundleSha256                   string                       `json:"stageBundleSha256"`
	SupplementBundleSha256              string                       `json:"supplementBundleSha256"`
	OrderBindingCommitment              string                       `json:"orderBindingCommitment"`
	DeliveryNonce                       string                       `json:"deliveryNonce"`
	StagedOnly                          *bool                        `json:"stagedOnly"`
	Activated                           *bool                        `json:"activated"`
	DevicePrivateKeysIncluded           *bool                        `json:"devicePrivateKeysIncluded"`
	IndependentSixRequiredForActivation *bool                        `json:"independentSixRequiredForActivation"`
	TenantFeatureAuthorizations         *tenantFeatureAuthorizations `json:"tenantFeatureAuthorizations,omitempty"`
	Files                               []stdBundleFile              `json:"files"`
}

type localSecretsPresence struct {
	WgKeysPresent       bool `json:"wgKeysPresent"`
	WlanPskPresent      bool `json:"wlanPskPresent"`
	AlertWebhookPresent bool `json:"alertWebhookPresent"`
}

type ownedFileMeta struct {
	IntendedTargetPath string `json:"intendedTargetPath"`
	Mode               string `json:"mode"`
	Sha256             string `json:"sha256"`
}

type activeDurableState struct {
	SchemaVersion               int                      `json:"schemaVersion"`
	DeliveryID                  string                   `json:"deliveryId"`
	DeviceID                    string                   `json:"deviceId"`
	Generation                  int                      `json:"generation"`
	ConfigurationVersion        string                   `json:"configurationVersion"`
	MasterSha256                string                   `json:"masterSha256"`
	StageBundleSha256           string                   `json:"stageBundleSha256"`
	SupplementBundleSha256      string                   `json:"supplementBundleSha256"`
	OrderBindingCommitment      string                   `json:"orderBindingCommitment"`
	BootAutonomousWithoutMac    bool                         `json:"bootAutonomousWithoutMac"`
	BootOwnerService            string                       `json:"bootOwnerService"`
	WlanAuthorized              bool                         `json:"wlanAuthorized"`
	AlertAuthorized             bool                         `json:"alertAuthorized"`
	Passwall2Authorized         bool                         `json:"passwall2Authorized"`
	Passwall2SnapshotDir        string                       `json:"passwall2SnapshotDir,omitempty"`
	RecorderAuthorized          bool                         `json:"recorderAuthorized"`
	LocalFeatureLandingEvidence *localFeatureLandingEvidence `json:"localFeatureLandingEvidence,omitempty"`
	LocalSecretsPresence        localSecretsPresence         `json:"localSecretsPresence"`
	EnabledOwnedServices        []string                 `json:"enabledOwnedServices"`
	OwnedInterfaces             []string                 `json:"ownedInterfaces"`
	OwnedSymlinks               map[string]string        `json:"ownedSymlinks"`
	PendingLocalSecretFunctions []string                 `json:"pendingLocalSecretFunctions"`
	OwnedFiles                  map[string]ownedFileMeta `json:"ownedFiles"`
	AppliedAt                   string                   `json:"appliedAt"`
}

type bootManifestDoc struct {
	SchemaVersion                  int               `json:"schemaVersion"`
	BootAutonomousWithoutMac       bool              `json:"bootAutonomousWithoutMac"`
	BootOwnerService               string            `json:"bootOwnerService"`
	RequiresMacRuntime             bool              `json:"requiresMacRuntime"`
	RequiresShortLivedPairingToken bool              `json:"requiresShortLivedPairingToken"`
	RebootVerifiedByField          bool                         `json:"rebootVerifiedByField"`
	WlanAuthorized                 bool                         `json:"wlanAuthorized"`
	AlertAuthorized                bool                         `json:"alertAuthorized"`
	Passwall2Authorized            bool                         `json:"passwall2Authorized"`
	RecorderAuthorized             bool                         `json:"recorderAuthorized"`
	LocalFeatureLandingEvidence    *localFeatureLandingEvidence `json:"localFeatureLandingEvidence,omitempty"`
	Generation                     int                          `json:"generation"`
	OrderBindingCommitment         string            `json:"orderBindingCommitment"`
	EnabledOwnedServices           []string          `json:"enabledOwnedServices"`
	OwnedInterfaces                []string          `json:"ownedInterfaces"`
	OwnedSymlinks                  map[string]string `json:"ownedSymlinks"`
	ProtectedPathsUntouched        []string          `json:"protectedPathsUntouched"`
	WrittenAt                      string            `json:"writtenAt"`
}

type txnJournalDoc struct {
	State                  string            `json:"state"`
	OrderBindingCommitment string            `json:"orderBindingCommitment"`
	TargetPaths            []string          `json:"targetPaths"`
	OwnedSymlinks          map[string]string `json:"ownedSymlinks"`
	FailureCode            string            `json:"failureCode,omitempty"`
	VerifyError            string            `json:"verifyError,omitempty"`
}

type mappedOwnedFile struct {
	RelPath            string
	IntendedTargetPath string
	Mode               string
	Content            []byte
	Sha256             string
}

type agentConfig struct {
	Mode               string
	AuthURL            string
	ConnectIP          string
	CACertPath         string
	LeafPin            string
	AllowLoopbackHTTP  bool
	AllowPublicWebPKI  bool
	DeliveryID         string
	DeviceID           string
	Generation         int
	ConfigVersion      string
	TokenFile          string
	TargetRoot         string
	SecretsDir         string
	AllowOpenWrtRoot    bool
	ExecuteOwned        bool
	AuthorizeWlanEnable bool
	AuthorizeAlert      bool
	AuthorizePasswall2  bool
	AuthorizeRecorder   bool
	TestActuatorDir     string
	CommandLogFile     string
	ExpectedCommitment string
	InjectFault        string
}

// ---- Mode 1: Claim + 3-WG X25519/HKDF/HMAC PoP ----

func readRolePrivateKey(secretsDir, primaryName, altName string) (*ecdh.PrivateKey, string, error) {
	p := filepath.Join(secretsDir, primaryName)
	raw, err := readStrictRegularFile(p, true)
	if err != nil && altName != "" {
		raw, err = readStrictRegularFile(filepath.Join(secretsDir, altName), true)
	}
	if err != nil {
		return nil, "", fmt.Errorf("read_local_wg_key_%s_failed", primaryName)
	}
	privBytes, err := decodeCanonicalKey32(string(raw))
	if err != nil {
		return nil, "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, "", err
	}
	return priv, base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func computeWorkerKexPoPHex(
	workerPriv *ecdh.PrivateKey,
	workerServerPubB64 string,
	deviceID string,
	deliveryID string,
	generation int,
	configurationVersion string,
	bundleSha256 string,
	challengeSha256 string,
	tripleHash string,
) (string, string, error) {
	if workerPriv == nil {
		return "", "", errors.New("worker_kex_private_key_missing")
	}
	serverPubRaw, err := decodeCanonicalKey32(workerServerPubB64)
	if err != nil {
		return "", "", err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(serverPubRaw)
	if err != nil {
		return "", "", err
	}
	shared, err := workerPriv.ECDH(serverPub)
	var zero32 [32]byte
	if err != nil || len(shared) != 32 || bytes.Equal(shared, zero32[:]) {
		return "", "", errors.New("worker_kex_ecdh_failed")
	}
	salt, err := hex.DecodeString(challengeSha256)
	if err != nil || len(salt) != 32 {
		return "", "", errors.New("challenge_digest_invalid")
	}
	workerPubB64 := base64.StdEncoding.EncodeToString(workerPriv.PublicKey().Bytes())
	popKey := hkdfSHA256Len32(shared, salt, []byte(workerKeyPoPDomain))
	transcript := strings.Join([]string{
		workerKeyPoPDomain,
		deviceID,
		deliveryID,
		strconv.Itoa(generation),
		configurationVersion,
		bundleSha256,
		challengeSha256,
		workerServerPubB64,
		workerPubB64,
		tripleHash,
	}, "\n")
	proofHex := hex.EncodeToString(hmacSHA256(popKey, []byte(transcript)))
	return workerPubB64, proofHex, nil
}

func detectLocalTailscaleIPv4() string {
	iface, err := net.InterfaceByName("tailscale0")
	if err != nil || iface == nil {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		ip4 := ip.To4()
		if ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return ip4.String()
		}
	}
	return ""
}

func runClaimAndPoP(cfg agentConfig) (map[string]any, error) {
	if !uuidRe.MatchString(cfg.DeliveryID) {
		return nil, errors.New("delivery_id_invalid")
	}
	token, err := readStrictTokenFile(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	client, err := buildHTTPClient(cfg.AuthURL, cfg.ConnectIP, cfg.CACertPath, cfg.LeafPin, cfg.AllowLoopbackHTTP, cfg.AllowPublicWebPKI)
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimRight(cfg.AuthURL, "/")
	claimReqBody := map[string]any{}
	if tsIP := detectLocalTailscaleIPv4(); tsIP != "" {
		claimReqBody["tailscaleIp"] = tsIP
	}
	status, rawClaim, err := postJSON(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/claim", token, claimReqBody)
	if err != nil || status != 200 {
		return nil, fmt.Errorf("claim_failed_http_%d", status)
	}
	var claim claimResponse
	if err := json.Unmarshal(rawClaim, &claim); err != nil {
		return nil, errors.New("claim_json_invalid")
	}
	if claim.DeviceID == "" || claim.DeliveryID != cfg.DeliveryID || claim.Generation < 1 ||
		!hex64Re.MatchString(claim.ConfigurationVersion) || claim.Challenge == "" || claim.KeyPairingChallenge == nil {
		return nil, errors.New("claim_missing_required_fields")
	}
	if sha256Hex([]byte(claim.Content)) != claim.Sha256 {
		return nil, errors.New("claim_content_sha256_mismatch")
	}
	kpc := claim.KeyPairingChallenge
	if kpc.Algorithm != expectedPoPAlg || sha256Hex([]byte(kpc.ServerPublicKey)) != kpc.ServerPublicKeySha256 {
		return nil, errors.New("key_pairing_challenge_invalid")
	}
	serverPubRaw, err := decodeCanonicalKey32(kpc.ServerPublicKey)
	if err != nil {
		return nil, err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(serverPubRaw)
	if err != nil {
		return nil, err
	}

	secretsDir := cfg.SecretsDir
	if secretsDir == "" {
		if cfg.TargetRoot == "" {
			return nil, errors.New("secrets_dir_or_target_root_required")
		}
		secretsDir = filepath.Join(cfg.TargetRoot, defaultSecretsRelDir)
	}
	if !filepath.IsAbs(secretsDir) || strings.Contains(secretsDir, "..") {
		return nil, errors.New("secrets_dir_untrusted")
	}
	if st, err := os.Lstat(secretsDir); err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || (st.Mode().Perm()&0o077) != 0 {
		return nil, errors.New("secrets_dir_untrusted")
	}

	roleSpecs := []struct {
		role    string
		primary string
		alt     string
	}{
		{"e1_business", "wg0.key", "e1_business.key"},
		{"e1_probe", "wg_probe.key", "e1_probe.key"},
		{"e2_business", "wg1.key", "e2_business.key"},
	}
	privByRole := make(map[string]*ecdh.PrivateKey, 3)
	pubByRole := make(map[string]string, 3)
	seenPub := make(map[string]bool, 3)
	for _, spec := range roleSpecs {
		priv, pub, err := readRolePrivateKey(secretsDir, spec.primary, spec.alt)
		if err != nil {
			return nil, err
		}
		if seenPub[pub] {
			return nil, errors.New("duplicate_wg_public_key")
		}
		seenPub[pub] = true
		privByRole[spec.role] = priv
		pubByRole[spec.role] = pub
	}

	keysStruct := tripleKeys{
		E1Business: pubByRole["e1_business"],
		E1Probe:    pubByRole["e1_probe"],
		E2Business: pubByRole["e2_business"],
	}
	tripleJSON, err := marshalNoEscape(keysStruct)
	if err != nil {
		return nil, err
	}
	tripleHash := sha256Hex(tripleJSON)
	challengeSha := sha256Hex([]byte(claim.Challenge))
	salt, err := hex.DecodeString(challengeSha)
	if err != nil || len(salt) != 32 {
		return nil, errors.New("challenge_digest_invalid")
	}
	var zero32 [32]byte
	proofs := make(map[string]string, 3)
	for _, role := range []string{"e1_business", "e1_probe", "e2_business"} {
		shared, err := privByRole[role].ECDH(serverPub)
		if err != nil || len(shared) != 32 || bytes.Equal(shared, zero32[:]) {
			return nil, errors.New("wg_ecdh_failed")
		}
		popKey := hkdfSHA256Len32(shared, salt, []byte("nsp-xr30-wg-pop-v1:"+role))
		transcript := strings.Join([]string{
			"nsp-xr30-wg-pop-v1",
			claim.DeviceID,
			claim.DeliveryID,
			strconv.Itoa(claim.Generation),
			claim.ConfigurationVersion,
			claim.Sha256,
			challengeSha,
			role,
			kpc.ServerPublicKey,
			pubByRole[role],
			tripleHash,
		}, "\n")
		proofs[role] = hex.EncodeToString(hmacSHA256(popKey, []byte(transcript)))
	}

	wgKeyPairingPayload := map[string]any{
		"keys": keysStruct,
		"proofs": tripleKeys{
			E1Business: proofs["e1_business"],
			E1Probe:    proofs["e1_probe"],
			E2Business: proofs["e2_business"],
		},
	}
	workerKeyPath := filepath.Join(secretsDir, workerPrivKeyFilename)
	workerKexSubmitted := false
	if _, statErr := os.Lstat(workerKeyPath); statErr == nil {
		if kpc.WorkerKexChallenge == nil {
			return nil, errors.New("worker_kex_challenge_missing")
		}
		if kpc.WorkerKexChallenge.Algorithm != expectedPoPAlg ||
			sha256Hex([]byte(kpc.WorkerKexChallenge.ServerPublicKey)) != kpc.WorkerKexChallenge.ServerPublicKeySha256 {
			return nil, errors.New("worker_kex_challenge_invalid")
		}
		workerPriv, workerPub, err := readRolePrivateKey(secretsDir, workerPrivKeyFilename, "")
		if err != nil {
			return nil, errors.New("read_local_worker_kex_key_failed")
		}
		if seenPub[workerPub] {
			return nil, errors.New("worker_kex_public_key_duplicates_wg")
		}
		_, workerProofHex, err := computeWorkerKexPoPHex(
			workerPriv,
			kpc.WorkerKexChallenge.ServerPublicKey,
			claim.DeviceID,
			claim.DeliveryID,
			claim.Generation,
			claim.ConfigurationVersion,
			claim.Sha256,
			challengeSha,
			tripleHash,
		)
		if err != nil {
			return nil, err
		}
		wgKeyPairingPayload["workerKex"] = map[string]any{
			"publicKey": workerPub,
			"proof":     workerProofHex,
		}
		workerKexSubmitted = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, errors.New("worker_kex_key_stat_failed")
	}

	receiptBody := map[string]any{
		"challenge":            claim.Challenge,
		"deviceId":             claim.DeviceID,
		"generation":           claim.Generation,
		"configurationVersion": claim.ConfigurationVersion,
		"kind":                 "preflight",
		"bundleSha256":         claim.Sha256,
		"wgKeyPairing":         wgKeyPairingPayload,
		"legs":                 []any{},
	}
	recStatus, _, err := postJSON(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/receipt", token, receiptBody)
	if err != nil || recStatus != 200 {
		return nil, fmt.Errorf("receipt_failed_http_%d", recStatus)
	}
	// Persist claim challenge & lane challenges locally (0600) for same-generation trial receipt without re-claiming.
	if cfg.TargetRoot != "" {
		if root, _, rootErr := assertTargetRoot(cfg.TargetRoot, cfg.AllowOpenWrtRoot); rootErr == nil {
			stateDir := filepath.Join(root, ".nsp-standard-state")
			if mkErr := os.MkdirAll(stateDir, 0o700); mkErr == nil {
				_ = os.Chmod(stateDir, 0o700)
				chalDoc := map[string]any{
					"schemaVersion":        1,
					"deliveryId":           claim.DeliveryID,
					"deviceId":             claim.DeviceID,
					"generation":           claim.Generation,
					"configurationVersion": claim.ConfigurationVersion,
					"bundleSha256":         claim.Sha256,
					"challenge":            claim.Challenge,
					"savedAt":              time.Now().UTC().Format(time.RFC3339),
				}
				if len(claim.LaneChallenges) > 0 {
					chalDoc["laneChallenges"] = claim.LaneChallenges
				}
				if rawChal, jErr := json.MarshalIndent(chalDoc, "", "  "); jErr == nil {
					_ = writeFsyncedFile(filepath.Join(stateDir, "claim-trial-challenges.json"), append(rawChal, '\n'), 0o600)
				}
			}
		}
	}
	return map[string]any{
		"ok":                    true,
		"mode":                  "claim-pop",
		"deliveryId":            claim.DeliveryID,
		"deviceId":              claim.DeviceID,
		"generation":            claim.Generation,
		"configurationVersion":  claim.ConfigurationVersion,
		"preflightReported":     true,
		"workerKexPoPSubmitted": workerKexSubmitted,
		"activated":             false,
	}, nil
}

// ---- Bundle Verification Helpers ----

func verifyCoreBundle(raw []byte, deliveryID, deviceID string, generation int, cfgVersion string) (*coreDeliveryBundle, map[string]string, error) {
	var b coreDeliveryBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, errors.New("core_bundle_json_invalid")
	}
	if b.Kind != coreBundleKind || b.SchemaVersion != 1 ||
		b.DeliveryID != deliveryID || b.DeviceID != deviceID ||
		b.Generation != generation || b.ConfigurationVersion != cfgVersion ||
		b.DevicePrivateKeysIncluded == nil || *b.DevicePrivateKeysIncluded ||
		b.IndependentSixRequiredForActivation == nil || !*b.IndependentSixRequiredForActivation ||
		!hex64Re.MatchString(b.MasterSha256) || !hex64Re.MatchString(b.OverlaySha256) ||
		!hex64Re.MatchString(b.StageBundleSha256) || !hex64Re.MatchString(b.DeliveryNonce) ||
		len(b.Files) != len(coreTargetByRelPath)+1 {
		return nil, nil, errors.New("core_bundle_scope_invalid")
	}
	digests := make(map[string]string, len(b.Files))
	seen := make(map[string]bool, len(b.Files))
	for _, f := range b.Files {
		_, isCore := coreTargetByRelPath[f.RelativePath]
		if (!isCore && f.RelativePath != coreStageManifestPath) || seen[f.RelativePath] ||
			(f.Mode != "0600" && f.Mode != "0700") || !hex64Re.MatchString(f.Sha256) ||
			sha256Hex([]byte(f.Content)) != f.Sha256 {
			return nil, nil, errors.New("core_bundle_file_invalid")
		}
		if placeholderRe.MatchString(f.Content) || privateKeyRe.MatchString(f.Content) {
			return nil, nil, errors.New("core_bundle_forbidden_content")
		}
		seen[f.RelativePath] = true
		digests[f.RelativePath] = f.Sha256
	}
	if len(seen) != len(coreTargetByRelPath)+1 {
		return nil, nil, errors.New("core_bundle_incomplete")
	}
	var mRaw string
	for _, f := range b.Files {
		if f.RelativePath == coreStageManifestPath {
			mRaw = f.Content
		}
	}
	var mDoc struct {
		Kind                      string `json:"kind"`
		StagedOnly                *bool  `json:"stagedOnly"`
		Activated                 *bool  `json:"activated"`
		DevicePrivateKeysIncluded *bool  `json:"devicePrivateKeysIncluded"`
		MasterSha256              string `json:"masterSha256"`
		OverlaySha256             string `json:"overlaySha256"`
		StageBundleSha256         string `json:"stageBundleSha256"`
		Scope                     struct {
			DeliveryID           string `json:"deliveryId"`
			DeviceID             string `json:"deviceId"`
			Generation           int    `json:"generation"`
			ConfigurationVersion string `json:"configurationVersion"`
		} `json:"scope"`
		Files []struct {
			RelativePath string `json:"relativePath"`
			Mode         string `json:"mode"`
			Sha256       string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal([]byte(mRaw), &mDoc); err != nil ||
		mDoc.Kind != coreStageManifestKind ||
		mDoc.StagedOnly == nil || !*mDoc.StagedOnly ||
		mDoc.Activated == nil || *mDoc.Activated ||
		mDoc.DevicePrivateKeysIncluded == nil || *mDoc.DevicePrivateKeysIncluded ||
		mDoc.MasterSha256 != b.MasterSha256 ||
		mDoc.OverlaySha256 != b.OverlaySha256 ||
		mDoc.StageBundleSha256 != b.StageBundleSha256 ||
		mDoc.Scope.DeliveryID != deliveryID ||
		mDoc.Scope.DeviceID != deviceID ||
		mDoc.Scope.Generation != generation ||
		mDoc.Scope.ConfigurationVersion != cfgVersion ||
		len(mDoc.Files) != len(coreTargetByRelPath) {
		return nil, nil, errors.New("core_bundle_manifest_mismatch")
	}
	for _, entry := range mDoc.Files {
		if digests[entry.RelativePath] != entry.Sha256 {
			return nil, nil, errors.New("core_bundle_manifest_file_mismatch")
		}
	}
	return &b, digests, nil
}

func verifyStandardBundle(raw []byte, core *coreDeliveryBundle) (*stdDeliveryBundle, map[string]string, error) {
	var b stdDeliveryBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, errors.New("std_bundle_json_invalid")
	}
	if b.Kind != stdBundleKind || b.SchemaVersion != 1 ||
		b.DeliveryID != core.DeliveryID || b.DeviceID != core.DeviceID ||
		b.Generation != core.Generation || b.ConfigurationVersion != core.ConfigurationVersion ||
		b.MasterSha256 != core.MasterSha256 || b.StageBundleSha256 != core.StageBundleSha256 ||
		b.StagedOnly == nil || !*b.StagedOnly || b.Activated == nil || *b.Activated ||
		b.DevicePrivateKeysIncluded == nil || *b.DevicePrivateKeysIncluded ||
		b.IndependentSixRequiredForActivation == nil || !*b.IndependentSixRequiredForActivation ||
		!hex64Re.MatchString(b.SupplementBundleSha256) || !hex64Re.MatchString(b.OrderBindingCommitment) ||
		!hex64Re.MatchString(b.DeliveryNonce) || len(b.Files) < 2 {
		return nil, nil, errors.New("std_bundle_scope_invalid")
	}
	digests := make(map[string]string, len(b.Files))
	contents := make(map[string]string, len(b.Files))
	seen := make(map[string]bool, len(b.Files))
	var manifestRaw string
	for _, f := range b.Files {
		expectedTarget, ok := supplementTargetByRelPath[f.RelativePath]
		if !ok || seen[f.RelativePath] || f.IntendedTargetPath != expectedTarget ||
			(f.Mode != "0600" && f.Mode != "0700") || !hex64Re.MatchString(f.Sha256) ||
			sha256Hex([]byte(f.Content)) != f.Sha256 {
			return nil, nil, errors.New("std_bundle_file_invalid")
		}
		if _, err := assertNotProtectedTarget(f.IntendedTargetPath); err != nil {
			return nil, nil, err
		}
		if placeholderRe.MatchString(f.Content) || privateKeyRe.MatchString(f.Content) {
			return nil, nil, errors.New("std_bundle_forbidden_content")
		}
		seen[f.RelativePath] = true
		digests[f.RelativePath] = f.Sha256
		contents[f.RelativePath] = f.Content
		if f.RelativePath == stdSupplementManifest {
			manifestRaw = f.Content
		}
	}
	if enableContent, hasEnable := contents["master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh"]; hasEnable {
		reconcileContent, hasReconcile := contents["master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh"]
		if !hasReconcile {
			return nil, nil, errors.New("std_bundle_shared_lan_helper_requires_opt_in_58")
		}
		recScopes := ownerScopeAssignRe.FindAllStringSubmatch(reconcileContent, -1)
		enScopes := ownerScopeAssignRe.FindAllStringSubmatch(enableContent, -1)
		if len(recScopes) != 1 || len(enScopes) != 1 ||
			!strings.HasPrefix(recScopes[0][1], "nsp58-") ||
			recScopes[0][1] != enScopes[0][1] {
			return nil, nil, errors.New("std_bundle_shared_lan_helper_scope_mismatch")
		}
		if !strings.Contains(reconcileContent, "reconcile_uci set passwall2.nsp_shunt_private_direct=shunt_rules") ||
			!strings.Contains(reconcileContent, "reconcile_uci set passwall2.nsp_acl_live_src=acl_rule") ||
			!strings.Contains(reconcileContent, "passwall2.nsp_pw_shunt.enable_geoview_ip='0'") {
			return nil, nil, errors.New("std_bundle_shared_lan_helper_requires_opt_in_58")
		}
		if !strings.Contains(enableContent, "NSP_PASSWALL2_SHARED_LAN_ENABLE") ||
			!strings.Contains(enableContent, "passwall2.@global[0].localhost_proxy='0'") ||
			!strings.Contains(enableContent, "passwall2.nsp_pw_shunt.enable_geoview_ip") {
			return nil, nil, errors.New("std_bundle_shared_lan_helper_invalid")
		}
	}
	if manifestRaw == "" {
		return nil, nil, errors.New("std_bundle_manifest_missing")
	}
	var mDoc struct {
		Kind                   string `json:"kind"`
		OrderBindingCommitment string `json:"orderBindingCommitment"`
		SupplementBundleSha256 string `json:"supplementBundleSha256"`
		MasterProvenance       struct {
			MasterSha256 string `json:"masterSha256"`
		} `json:"masterProvenance"`
		Files []struct {
			RelativePath string `json:"relativePath"`
			Sha256       string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal([]byte(manifestRaw), &mDoc); err != nil ||
		mDoc.Kind != stdSupplementKind ||
		mDoc.OrderBindingCommitment != b.OrderBindingCommitment ||
		mDoc.SupplementBundleSha256 != b.SupplementBundleSha256 ||
		mDoc.MasterProvenance.MasterSha256 != b.MasterSha256 ||
		len(mDoc.Files) != len(b.Files)-1 {
		return nil, nil, errors.New("std_bundle_manifest_mismatch")
	}
	for _, entry := range mDoc.Files {
		if digests[entry.RelativePath] != entry.Sha256 {
			return nil, nil, errors.New("std_bundle_manifest_file_mismatch")
		}
	}
	return &b, digests, nil
}

// ---- Local Secret Check, Protected Sentinel Check, Default Route Guard & Real rc.common Actuator ----

func resolveSecretsDir(root, override string) string {
	if override != "" && filepath.IsAbs(override) && !strings.Contains(override, "..") {
		return override
	}
	return filepath.Join(root, defaultSecretsRelDir)
}

func inspectLocalSecrets(root, secretsDirOverride string) localSecretsPresence {
	secBase := resolveSecretsDir(root, secretsDirOverride)
	if st, err := os.Lstat(secBase); err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || (st.Mode().Perm()&0o077) != 0 {
		return localSecretsPresence{}
	}
	check0600 := func(name string) bool {
		raw, err := readStrictRegularFile(filepath.Join(secBase, name), true)
		return err == nil && len(raw) > 0
	}
	wg0 := check0600("wg0.key") || check0600("e1_business.key")
	wgP := check0600("wg_probe.key") || check0600("e1_probe.key")
	wg1 := check0600("wg1.key") || check0600("e2_business.key")
	return localSecretsPresence{
		WgKeysPresent:       wg0 && wgP && wg1,
		WlanPskPresent:      check0600("live-wlan-psk.env"),
		AlertWebhookPresent: check0600("wg-roam-alert.webhook"),
	}
}

func readPersistedAuthFlag(stateDir, filename, exactLine string) bool {
	ok, _ := readPersistedAuthFlagSha256(stateDir, filename, exactLine)
	return ok
}

func readPersistedAuthFlagSha256(stateDir, filename, exactLine string) (bool, string) {
	raw, err := readStrictRegularFile(filepath.Join(stateDir, filename), true)
	if err != nil {
		return false, ""
	}
	if strings.TrimSpace(string(raw)) != exactLine {
		return false, ""
	}
	return true, sha256Hex(raw)
}

var loopbackWebhookRe = regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{3,4}(?:/|$)`)
var tailnetWebhookRe = regexp.MustCompile(`^http://100\.(?:6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2}):[1-9][0-9]{3,4}/`)

func hasWhitespaceOrShellControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == '\'' || c == '"' {
			return true
		}
	}
	return false
}

// Strict non-logging 0600 validator for live-wlan-psk.env (requires LIVE_PSK & DAILY_PSK >= 8 chars).
func validateWlanPsk0600(secBase string) bool {
	raw, err := readStrictRegularFile(filepath.Join(secBase, "live-wlan-psk.env"), true)
	if err != nil || len(raw) == 0 {
		return false
	}
	livePsk := ""
	dailyPsk := ""
	for _, rawLine := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(rawLine, "LIVE_PSK=") && livePsk == "" {
			livePsk = strings.TrimSpace(strings.TrimPrefix(rawLine, "LIVE_PSK="))
		} else if strings.HasPrefix(rawLine, "DAILY_PSK=") && dailyPsk == "" {
			dailyPsk = strings.TrimSpace(strings.TrimPrefix(rawLine, "DAILY_PSK="))
		}
	}
	return len(livePsk) >= 8 && len(dailyPsk) >= 8 &&
		!hasWhitespaceOrShellControl(livePsk) && !hasWhitespaceOrShellControl(dailyPsk)
}

// Strict non-logging 0600 validator for wg-roam-alert.webhook (requires https://, loopback http://127.0.0.1:<port>, or Tailnet CGNAT http://100.64.0.0/10:<port>/).
func validateAlertWebhook0600(secBase string) bool {
	raw, err := readStrictRegularFile(filepath.Join(secBase, "wg-roam-alert.webhook"), true)
	if err != nil || len(raw) == 0 {
		return false
	}
	firstLine := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n", 2)[0])
	if firstLine == "" || hasWhitespaceOrShellControl(firstLine) {
		return false
	}
	return strings.HasPrefix(firstLine, "https://") || loopbackWebhookRe.MatchString(firstLine) || tailnetWebhookRe.MatchString(firstLine)
}

func syncPersistedAuthFlag(stateDir, filename, exactLine string, enabled bool) error {
	p := filepath.Join(stateDir, filename)
	if enabled {
		return writeFsyncedFile(p, []byte(exactLine+"\n"), 0o600)
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func verifyWlanEnabledReadback(root, stateDir string, allowlist uciAllowlist) bool {
	if !readPersistedAuthFlag(stateDir, wlanAuthFilename, wlanAuthExactLine) {
		return false
	}
	doc, err := readCommittedUciPackage(root, "wireless")
	if err != nil || !doc.Exists {
		return false
	}
	liveOK := false
	dailyOK := false
	for _, sec := range doc.Sections {
		if sec.Anonymous || sec.Type != "wifi-iface" {
			continue
		}
		if allowlist != nil && !isOwnedUciSection("wireless", sec, allowlist) {
			continue
		}
		if allowlist == nil && (sec.Options["nsp_managed"] != "1" || !strings.HasPrefix(sec.Options["nsp_owner_scope"], "nsp52-")) {
			continue
		}
		enc := sec.Options["encryption"]
		if (enc != "psk2" && enc != "psk2+ccmp") || sec.Options["disabled"] != "0" || len(sec.Options["key"]) < 8 {
			continue
		}
		if sec.Name == "nsp_live_5g" && sec.Options["network"] == "lan_live" {
			liveOK = true
		} else if sec.Name == "nsp_daily_5g" && sec.Options["network"] == "lan" {
			dailyOK = true
		}
	}
	return liveOK && dailyOK
}

var passwall2AllowedGlobalKeys = map[string]string{
	"acl_enable":      "1",
	"localhost_proxy": "0",
	"client_proxy":    "1",
	"node":            "nsp_pw_shunt",
	"enabled":         "1",
}

// Verifies that passwall2.@global[0] mutated ONLY the 5 explicit safe shared-LAN switches
// (with localhost_proxy strictly '0' and node strictly 'nsp_pw_shunt') and left all other options/lists untouched.
func verifyPasswall2GlobalSelectionTransition(beforeSec, afterSec uciSection) bool {
	if beforeSec.Anonymous != afterSec.Anonymous || beforeSec.Type != "global" || afterSec.Type != "global" || beforeSec.Name != afterSec.Name {
		return false
	}
	if len(beforeSec.Lists) != len(afterSec.Lists) {
		return false
	}
	for k, bvals := range beforeSec.Lists {
		avals, ok := afterSec.Lists[k]
		if !ok || len(bvals) != len(avals) {
			return false
		}
		for i := range bvals {
			if bvals[i] != avals[i] {
				return false
			}
		}
	}
	for k, wantVal := range passwall2AllowedGlobalKeys {
		if afterSec.Options[k] != wantVal {
			return false
		}
	}
	for k, bv := range beforeSec.Options {
		if _, allowed := passwall2AllowedGlobalKeys[k]; allowed {
			continue
		}
		if av, ok := afterSec.Options[k]; !ok || av != bv {
			return false
		}
	}
	for k := range afterSec.Options {
		if _, allowed := passwall2AllowedGlobalKeys[k]; allowed {
			continue
		}
		if _, ok := beforeSec.Options[k]; !ok {
			return false
		}
	}
	return true
}

func verifyPasswall2GlobalDelayTransition(beforeSec, afterSec uciSection) bool {
	if beforeSec.Anonymous != afterSec.Anonymous || beforeSec.Type != "global_delay" || afterSec.Type != "global_delay" || beforeSec.Name != afterSec.Name {
		return false
	}
	if len(beforeSec.Lists) != len(afterSec.Lists) {
		return false
	}
	for k, bvals := range beforeSec.Lists {
		avals, ok := afterSec.Lists[k]
		if !ok || len(bvals) != len(avals) {
			return false
		}
		for i := range bvals {
			if bvals[i] != avals[i] {
				return false
			}
		}
	}
	for k, bv := range beforeSec.Options {
		if k == "start_delay" {
			av, ok := afterSec.Options[k]
			if !ok || (av != bv && av != "10") {
				return false
			}
			continue
		}
		if av, ok := afterSec.Options[k]; !ok || av != bv {
			return false
		}
	}
	for k, av := range afterSec.Options {
		if k == "start_delay" {
			if av != "10" && av != beforeSec.Options[k] {
				return false
			}
			continue
		}
		if _, ok := beforeSec.Options[k]; !ok {
			return false
		}
	}
	return true
}

func verifyPasswall2SelectedReadback(root, stateDir string, allowlist uciAllowlist) bool {
	if !readPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine) {
		return false
	}
	doc, err := readCommittedUciPackage(root, "passwall2")
	if err != nil || !doc.Exists {
		return false
	}
	globalOK := false
	seenGlobal := false
	shuntOK := false
	privDirectOK := false
	relayDirectOK := false
	aclBypassOK := false
	aclSrcOK := false
	for _, sec := range doc.Sections {
		if sec.Type == "global" && !seenGlobal {
			seenGlobal = true
			globalOK = sec.Options["enabled"] == "1" &&
				sec.Options["acl_enable"] == "1" &&
				sec.Options["client_proxy"] == "1" &&
				sec.Options["localhost_proxy"] == "0" &&
				sec.Options["node"] == "nsp_pw_shunt"
			continue
		}
		if sec.Anonymous {
			continue
		}
		owned := false
		if allowlist != nil {
			owned = isOwnedUciSection("passwall2", sec, allowlist)
		} else {
			owned = sec.Options["nsp_managed"] == "1" && strings.HasPrefix(sec.Options["nsp_owner_scope"], "nsp58-")
		}
		if !owned {
			continue
		}
		switch sec.Name {
		case "nsp_pw_shunt":
			shuntOK = sec.Type == "nodes" && sec.Options["enable_geoview_ip"] == "0" && sec.Options["default_node"] == "nsp_pw_ha"
		case "nsp_shunt_private_direct":
			privDirectOK = sec.Type == "shunt_rules"
		case "nsp_shunt_live_relay_direct":
			relayDirectOK = sec.Type == "shunt_rules"
		case "nsp_acl_live_bypass":
			aclBypassOK = sec.Type == "acl_rule" && sec.Options["enabled"] == "1" && sec.Options["mode"] == "0"
		case "nsp_acl_live_src":
			aclSrcOK = sec.Type == "acl_rule" && sec.Options["enabled"] == "1" && sec.Options["mode"] == "0"
		}
	}
	return globalOK && shuntOK && privDirectOK && relayDirectOK && aclBypassOK && aclSrcOK
}

var passwall2SnapDirOutRe = regexp.MustCompile(`snapshot_dir=([^\s]+)`)

func validatePasswall2SnapshotDirPath(snapDir, stateDir string) (string, error) {
	if snapDir == "" || !filepath.IsAbs(snapDir) || strings.Contains(snapDir, "..") {
		return "", errors.New("passwall2_snapshot_dir_invalid")
	}
	cleanSnap := filepath.Clean(snapDir)
	cleanState := filepath.Clean(stateDir)
	if filepath.Dir(cleanSnap) != cleanState {
		return "", errors.New("passwall2_snapshot_dir_outside_state")
	}
	st, err := os.Lstat(cleanSnap)
	if err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || (st.Mode().Perm()&0o077) != 0 {
		return "", errors.New("passwall2_snapshot_dir_untrusted")
	}
	for _, fn := range []string{"meta.env", "meta.sha256", "passwall2.orig", "passwall2.orig.sha256"} {
		if raw, err := readStrictRegularFile(filepath.Join(cleanSnap, fn), true); err != nil || len(raw) == 0 {
			return "", errors.New("passwall2_snapshot_files_invalid")
		}
	}
	return cleanSnap, nil
}

func parsePasswall2SnapshotDirOutput(out, stateDir string) (string, error) {
	m := passwall2SnapDirOutRe.FindStringSubmatch(out)
	if len(m) != 2 {
		return "", errors.New("passwall2_snapshot_dir_missing")
	}
	return validatePasswall2SnapshotDirPath(m[1], stateDir)
}

func readVerifiedPasswall2SnapshotOrigDoc(snapDir, stateDir string) (uciPackageDoc, error) {
	cleanSnap, err := validatePasswall2SnapshotDirPath(snapDir, stateDir)
	if err != nil {
		return uciPackageDoc{}, err
	}
	origBytes, err := readStrictRegularFile(filepath.Join(cleanSnap, "passwall2.orig"), true)
	if err != nil {
		return uciPackageDoc{}, err
	}
	wantShaRaw, err := readStrictRegularFile(filepath.Join(cleanSnap, "passwall2.orig.sha256"), true)
	if err != nil {
		return uciPackageDoc{}, err
	}
	wantSha := strings.TrimSpace(string(wantShaRaw))
	if !hex64Re.MatchString(wantSha) || sha256Hex(origBytes) != wantSha {
		return uciPackageDoc{}, errors.New("passwall2_snapshot_orig_sha_mismatch")
	}
	return parseUciConfig(origBytes, "passwall2")
}

func passwall2HelperEnv(root, stateDir string, liveOpenWrtRoot bool, includeAuthFile bool) []string {
	pw2Cfg := filepath.Join(root, "etc/config/passwall2")
	pw2Init := filepath.Join(root, "etc/init.d/passwall2")
	if liveOpenWrtRoot {
		pw2Cfg = "/etc/config/passwall2"
		pw2Init = "/etc/init.d/passwall2"
	}
	env := []string{
		"NSP_PASSWALL2_SHARED_LAN_ENABLE=1",
		"NSP_PW2_SNAP_PARENT=" + stateDir,
		"NSP_PW2_CONFIG_PATH=" + pw2Cfg,
		"NSP_PW2_INIT_SCRIPT=" + pw2Init,
	}
	if includeAuthFile {
		env = append(env, "NSP_PASSWALL2_AUTH_FILE="+filepath.Join(stateDir, passwall2AuthFilename))
	}
	return env
}

type uciSection struct {
	Type      string
	Name      string
	Anonymous bool
	Options   map[string]string
	Lists     map[string][]string
}

type uciPackageDoc struct {
	Exists   bool
	Sections []uciSection
}

type uciAllowedEntry struct {
	ExpectedType  string
	AllowedScopes map[string]bool
}

type uciAllowlist map[string]map[string]uciAllowedEntry // pkg -> sectionName -> entry

type protectedStateSnapshot struct {
	Immutable map[string]string
	Uci       map[string]uciPackageDoc
}

func parseUciStatements(raw []byte, pkg string) ([][]string, error) {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	var stmts [][]string
	var curStmt []string
	var curTok strings.Builder
	inTok := false

	flushTok := func() {
		if inTok {
			curStmt = append(curStmt, curTok.String())
			curTok.Reset()
			inTok = false
		}
	}
	flushStmt := func() {
		flushTok()
		if len(curStmt) > 0 {
			stmts = append(stmts, curStmt)
			curStmt = nil
		}
	}

	for i := 0; i < len(s); {
		c := s[i]
		if c == ' ' || c == '\t' {
			flushTok()
			i++
			continue
		}
		if c == '\n' || c == ';' {
			flushStmt()
			i++
			continue
		}
		if c == '#' && !inTok {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\'' {
			inTok = true
			i++
			start := i
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i >= len(s) {
				return nil, fmt.Errorf("uci_parse_unterminated_single_quote:%s", pkg)
			}
			curTok.WriteString(s[start:i])
			i++
			continue
		}
		if c == '"' {
			inTok = true
			i++
			closed := false
			for i < len(s) {
				if s[i] == '\\' {
					if i+1 >= len(s) {
						return nil, fmt.Errorf("uci_parse_unterminated_escape:%s", pkg)
					}
					i++
					curTok.WriteByte(s[i])
					i++
					continue
				}
				if s[i] == '"' {
					i++
					closed = true
					break
				}
				curTok.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("uci_parse_unterminated_double_quote:%s", pkg)
			}
			continue
		}
		if c == '\\' {
			if i+1 < len(s) && s[i+1] == '\n' {
				i += 2
				continue
			}
			if i+1 < len(s) {
				inTok = true
				curTok.WriteByte(s[i+1])
				i += 2
				continue
			}
			return nil, fmt.Errorf("uci_parse_dangling_escape:%s", pkg)
		}
		inTok = true
		curTok.WriteByte(c)
		i++
	}
	flushStmt()
	return stmts, nil
}

func parseUciConfig(raw []byte, pkg string) (uciPackageDoc, error) {
	stmts, err := parseUciStatements(raw, pkg)
	if err != nil {
		return uciPackageDoc{}, err
	}
	doc := uciPackageDoc{Exists: true}
	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		switch stmt[0] {
		case "package":
			if len(stmt) != 2 || stmt[1] != pkg {
				return uciPackageDoc{}, fmt.Errorf("uci_parse_package_mismatch:%s", pkg)
			}
		case "config":
			if len(stmt) != 2 && len(stmt) != 3 {
				return uciPackageDoc{}, fmt.Errorf("uci_parse_config_invalid:%s", pkg)
			}
			if stmt[1] == "" {
				return uciPackageDoc{}, fmt.Errorf("uci_parse_config_type_empty:%s", pkg)
			}
			sec := uciSection{
				Type:      stmt[1],
				Anonymous: len(stmt) == 2,
				Options:   make(map[string]string),
				Lists:     make(map[string][]string),
			}
			if len(stmt) == 3 {
				if stmt[2] == "" {
					return uciPackageDoc{}, fmt.Errorf("uci_parse_config_name_empty:%s", pkg)
				}
				sec.Name = stmt[2]
			}
			doc.Sections = append(doc.Sections, sec)
		case "option":
			if len(doc.Sections) == 0 || (len(stmt) != 2 && len(stmt) != 3) || stmt[1] == "" {
				return uciPackageDoc{}, fmt.Errorf("uci_parse_option_invalid:%s", pkg)
			}
			val := ""
			if len(stmt) == 3 {
				val = stmt[2]
			}
			cur := &doc.Sections[len(doc.Sections)-1]
			cur.Options[stmt[1]] = val
			delete(cur.Lists, stmt[1])
		case "list":
			if len(doc.Sections) == 0 || len(stmt) != 3 || stmt[1] == "" {
				return uciPackageDoc{}, fmt.Errorf("uci_parse_list_invalid:%s", pkg)
			}
			cur := &doc.Sections[len(doc.Sections)-1]
			delete(cur.Options, stmt[1])
			cur.Lists[stmt[1]] = append(cur.Lists[stmt[1]], stmt[2])
		default:
			return uciPackageDoc{}, fmt.Errorf("uci_parse_unknown_directive:%s", pkg)
		}
	}
	return doc, nil
}

func uciSectionsEqual(a, b uciSection) bool {
	if a.Anonymous != b.Anonymous || a.Type != b.Type || a.Name != b.Name {
		return false
	}
	if len(a.Options) != len(b.Options) || len(a.Lists) != len(b.Lists) {
		return false
	}
	for k, v := range a.Options {
		bv, ok := b.Options[k]
		if !ok || bv != v {
			return false
		}
	}
	for k, vals := range a.Lists {
		bvals, ok := b.Lists[k]
		if !ok || len(vals) != len(bvals) {
			return false
		}
		for i := range vals {
			if vals[i] != bvals[i] {
				return false
			}
		}
	}
	return true
}

func isOwnedUciSection(pkg string, sec uciSection, allowlist uciAllowlist) bool {
	if sec.Anonymous || allowlist == nil {
		return false
	}
	byName, ok := allowlist[pkg]
	if !ok {
		return false
	}
	entry, ok := byName[sec.Name]
	if !ok || sec.Type != entry.ExpectedType {
		return false
	}
	if sec.Options["nsp_managed"] != "1" {
		return false
	}
	scope, ok := sec.Options["nsp_owner_scope"]
	if !ok || !entry.AllowedScopes[scope] {
		return false
	}
	return true
}

func extractVerifiedUciAllowlist(scriptContentsByTarget map[string][]byte, applicableTargets map[string]bool) (uciAllowlist, error) {
	allow := make(uciAllowlist)
	scriptTargets := make([]string, 0, len(knownUciSectionsByScript))
	for t := range knownUciSectionsByScript {
		scriptTargets = append(scriptTargets, t)
	}
	sort.Strings(scriptTargets)

	for _, targetPosix := range scriptTargets {
		if !applicableTargets[targetPosix] {
			continue
		}
		raw, ok := scriptContentsByTarget[targetPosix]
		if !ok {
			continue
		}
		spec := knownUciSectionsByScript[targetPosix]
		text := string(raw)

		scopeMatches := ownerScopeAssignRe.FindAllStringSubmatch(text, -1)
		if len(scopeMatches) == 0 {
			if strings.Contains(text, "reconcile_uci") || strings.Contains(text, "uci set") ||
				strings.Contains(text, "uci commit") || strings.Contains(text, "uci delete") {
				return nil, fmt.Errorf("uci_reconcile_script_missing_owner_scope:%s", path.Base(targetPosix))
			}
			continue
		}
		if len(scopeMatches) != 1 {
			return nil, fmt.Errorf("uci_reconcile_script_ambiguous_owner_scope:%s", path.Base(targetPosix))
		}
		ownerScope := scopeMatches[0][1]
		if !strings.HasPrefix(ownerScope, spec.ScopePrefix) {
			return nil, fmt.Errorf("uci_reconcile_script_scope_prefix_mismatch:%s", path.Base(targetPosix))
		}

		managedDeclared := make(map[string]bool)
		for _, m := range uciSetManagedRe.FindAllStringSubmatch(text, -1) {
			managedDeclared[m[1]+"."+m[2]] = true
		}
		scopeDeclared := make(map[string]string)
		for _, m := range uciSetScopeRe.FindAllStringSubmatch(text, -1) {
			key := m[1] + "." + m[2]
			if m[3] != ownerScope {
				return nil, fmt.Errorf("uci_reconcile_script_mixed_scope:%s", key)
			}
			if _, ok := spec.Sections[key]; !ok {
				return nil, fmt.Errorf("uci_reconcile_script_unallowlisted_section:%s", key)
			}
			scopeDeclared[key] = m[3]
		}

		sectionMatches := uciSetSectionRe.FindAllStringSubmatch(text, -1)
		if len(sectionMatches) == 0 {
			return nil, fmt.Errorf("uci_reconcile_script_no_sections_declared:%s", path.Base(targetPosix))
		}
		for _, m := range sectionMatches {
			pkg, name, secType := m[1], m[2], m[3]
			key := pkg + "." + name
			rule, ok := spec.Sections[key]
			if !ok || rule.Package != pkg || rule.Name != name || rule.ExpectedType != secType {
				return nil, fmt.Errorf("uci_reconcile_script_unallowlisted_section:%s", key)
			}
			if !managedDeclared[key] || scopeDeclared[key] != ownerScope {
				return nil, fmt.Errorf("uci_reconcile_script_missing_ownership_markers:%s", key)
			}
			if allow[pkg] == nil {
				allow[pkg] = make(map[string]uciAllowedEntry)
			}
			entry, exists := allow[pkg][name]
			if !exists {
				entry = uciAllowedEntry{
					ExpectedType:  rule.ExpectedType,
					AllowedScopes: make(map[string]bool),
				}
			} else if entry.ExpectedType != rule.ExpectedType {
				return nil, fmt.Errorf("uci_allowlist_type_conflict:%s", key)
			}
			entry.AllowedScopes[ownerScope] = true
			allow[pkg][name] = entry
		}
	}
	return allow, nil
}

func snapshotImmutableSentinels(root string) map[string]string {
	out := make(map[string]string, len(immutableProtectedPaths))
	for _, p := range immutableProtectedPaths {
		full := filepath.Join(root, strings.TrimPrefix(p, "/"))
		st, err := os.Lstat(full)
		if err == nil && st.Mode().IsRegular() && (st.Mode()&os.ModeSymlink) == 0 {
			if raw, err := os.ReadFile(full); err == nil {
				out[p] = sha256Hex(raw)
				continue
			}
		}
		out[p] = ""
	}
	return out
}

func verifyImmutableSentinels(root string, before map[string]string) error {
	after := snapshotImmutableSentinels(root)
	for _, p := range immutableProtectedPaths {
		if after[p] != before[p] {
			return fmt.Errorf("protected_path_mutated:%s", p)
		}
	}
	return nil
}

func readCommittedUciPackage(root, pkg string) (uciPackageDoc, error) {
	full := filepath.Join(root, "etc/config", pkg)
	st, err := os.Lstat(full)
	if errors.Is(err, os.ErrNotExist) {
		return uciPackageDoc{Exists: false}, nil
	}
	if err != nil {
		return uciPackageDoc{}, fmt.Errorf("protected_uci_stat_failed:%s", pkg)
	}
	if !st.Mode().IsRegular() || (st.Mode()&os.ModeSymlink) != 0 {
		return uciPackageDoc{}, fmt.Errorf("protected_uci_not_regular_file:%s", pkg)
	}
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return uciPackageDoc{}, fmt.Errorf("protected_uci_open_failed:%s", pkg)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4*1024*1024))
	if err != nil {
		return uciPackageDoc{}, fmt.Errorf("protected_uci_read_failed:%s", pkg)
	}
	return parseUciConfig(raw, pkg)
}

func snapshotProtectedState(root string) (protectedStateSnapshot, error) {
	snap := protectedStateSnapshot{
		Immutable: snapshotImmutableSentinels(root),
		Uci:       make(map[string]uciPackageDoc, len(scopedProtectedUciPackages)),
	}
	for _, pkg := range scopedProtectedUciPackages {
		doc, err := readCommittedUciPackage(root, pkg)
		if err != nil {
			return protectedStateSnapshot{}, err
		}
		snap.Uci[pkg] = doc
	}
	return snap, nil
}

func verifyScopedUciConfigs(root string, before map[string]uciPackageDoc, allowlist uciAllowlist, requireExactAll bool) error {
	return verifyScopedUciConfigsWithPasswall2(root, before, allowlist, requireExactAll, false)
}

func verifyScopedUciConfigsWithPasswall2(root string, before map[string]uciPackageDoc, allowlist uciAllowlist, requireExactAll bool, allowPasswall2GlobalSelection bool) error {
	for _, pkg := range scopedProtectedUciPackages {
		beforeDoc := before[pkg]
		afterDoc, err := readCommittedUciPackage(root, pkg)
		if err != nil {
			return err
		}
		if beforeDoc.Exists && !afterDoc.Exists {
			return fmt.Errorf("protected_uci_deleted:%s", pkg)
		}
		if !beforeDoc.Exists && !afterDoc.Exists {
			continue
		}
		if requireExactAll {
			if len(beforeDoc.Sections) != len(afterDoc.Sections) {
				return fmt.Errorf("protected_uci_mutated:%s", pkg)
			}
			for i := range beforeDoc.Sections {
				if !uciSectionsEqual(beforeDoc.Sections[i], afterDoc.Sections[i]) {
					return fmt.Errorf("protected_uci_mutated:%s", pkg)
				}
			}
			continue
		}

		var nonOwnedBefore []uciSection
		for _, sec := range beforeDoc.Sections {
			if !isOwnedUciSection(pkg, sec, allowlist) {
				nonOwnedBefore = append(nonOwnedBefore, sec)
			}
		}
		var nonOwnedAfter []uciSection
		ownedNamesAfter := make(map[string]bool)
		nonOwnedNamesAfter := make(map[string]bool)
		for _, sec := range afterDoc.Sections {
			if isOwnedUciSection(pkg, sec, allowlist) {
				if ownedNamesAfter[sec.Name] {
					return fmt.Errorf("protected_uci_duplicate_owned_section:%s", pkg)
				}
				ownedNamesAfter[sec.Name] = true
			} else {
				if !sec.Anonymous {
					nonOwnedNamesAfter[sec.Name] = true
				}
				nonOwnedAfter = append(nonOwnedAfter, sec)
			}
		}
		for ownedName := range ownedNamesAfter {
			if nonOwnedNamesAfter[ownedName] {
				return fmt.Errorf("protected_uci_owned_foreign_name_collision:%s", pkg)
			}
		}
		if len(nonOwnedBefore) != len(nonOwnedAfter) {
			return fmt.Errorf("protected_uci_nonowned_mutated:%s", pkg)
		}
		seenPasswall2Global := false
		seenPasswall2Delay := false
		for i := range nonOwnedBefore {
			if pkg == "passwall2" && allowPasswall2GlobalSelection && !seenPasswall2Global && nonOwnedBefore[i].Type == "global" {
				seenPasswall2Global = true
				if !verifyPasswall2GlobalSelectionTransition(nonOwnedBefore[i], nonOwnedAfter[i]) {
					return fmt.Errorf("protected_uci_nonowned_mutated:%s", pkg)
				}
				continue
			}
			if pkg == "passwall2" && allowPasswall2GlobalSelection && !seenPasswall2Delay && nonOwnedBefore[i].Type == "global_delay" {
				seenPasswall2Delay = true
				if !verifyPasswall2GlobalDelayTransition(nonOwnedBefore[i], nonOwnedAfter[i]) {
					return fmt.Errorf("protected_uci_nonowned_mutated:%s", pkg)
				}
				continue
			}
			if !uciSectionsEqual(nonOwnedBefore[i], nonOwnedAfter[i]) {
				return fmt.Errorf("protected_uci_nonowned_mutated:%s", pkg)
			}
		}
	}
	return nil
}

func findUciBin(cfg agentConfig, liveOpenWrtRoot bool) (string, bool, error) {
	if liveOpenWrtRoot && cfg.ExecuteOwned {
		bin, err := exec.LookPath("uci")
		if err != nil {
			return "", true, errors.New("uci_binary_missing")
		}
		return bin, true, nil
	}
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		candidate := filepath.Join(cfg.TestActuatorDir, "uci")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, true, nil
		}
	}
	return "", false, nil
}

// Ensures zero uncommitted UCI deltas exist in /tmp/.uci before or after owned UCI commits.
// Never echoes raw `uci changes` content (which could contain secret values).
func assertNoUncommittedUciChanges(cfg agentConfig, root string, liveOpenWrtRoot bool) error {
	uciBin, active, err := findUciBin(cfg, liveOpenWrtRoot)
	if err != nil {
		return err
	}
	if !active {
		return nil
	}
	for _, pkg := range scopedProtectedUciPackages {
		_, cfgErr := os.Lstat(filepath.Join(root, "etc/config", pkg))
		_, deltaErr := os.Lstat(filepath.Join(root, "tmp/.uci", pkg))
		if errors.Is(cfgErr, os.ErrNotExist) && errors.Is(deltaErr, os.ErrNotExist) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, uciBin, "changes", pkg)
		cmd.Env = actuatorBaseEnv(cfg, root, liveOpenWrtRoot, nil)
		out, runErr := cmd.Output()
		cancel()
		if runErr != nil {
			return fmt.Errorf("uci_changes_check_failed:%s", pkg)
		}
		if strings.TrimSpace(string(out)) != "" {
			return fmt.Errorf("uncommitted_uci_changes_present:%s", pkg)
		}
	}
	return nil
}

func findUbusBin(cfg agentConfig, liveOpenWrtRoot bool) (string, bool) {
	if liveOpenWrtRoot && cfg.ExecuteOwned {
		bin, err := exec.LookPath("ubus")
		if err != nil {
			return "", true
		}
		return bin, true
	}
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		candidate := filepath.Join(cfg.TestActuatorDir, "ubus")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, true
		}
	}
	return "", false
}

func checkMissingNetifdInterfaces(cfg agentConfig, root string, liveOpenWrtRoot bool, ubusBin string, ifaces []string) []string {
	var missing []string
	for _, iface := range ifaces {
		if !allowedOwnedInterfaces[iface] {
			missing = append(missing, iface)
			continue
		}
		wantObj := "network.interface." + iface
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, ubusBin, "list", wantObj)
		cmd.Env = actuatorBaseEnv(cfg, root, liveOpenWrtRoot, nil)
		out, err := cmd.Output()
		cancel()
		found := false
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.TrimSpace(line) == wantObj {
					found = true
					break
				}
			}
		}
		if !found {
			missing = append(missing, iface)
		}
	}
	return missing
}

func triggerNetifdReloadOnly(cfg agentConfig, root string, liveOpenWrtRoot bool) error {
	ubusBin, active := findUbusBin(cfg, liveOpenWrtRoot)
	if !active {
		return nil
	}
	if ubusBin == "" {
		return errors.New("ubus_binary_missing")
	}
	if err := appendCommandLog(cfg, "reload_netifd_config", "network"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ubusBin, "call", "network", "reload")
	cmd.Env = actuatorBaseEnv(cfg, root, liveOpenWrtRoot, nil)
	if _, err := cmd.CombinedOutput(); err != nil {
		return errors.New("netifd_config_reload_failed")
	}
	return nil
}

// Verifies new owned interfaces exist in netifd BEFORE any `ifup`, reloading config strictly via
// `ubus call network reload` (NEVER `/etc/init.d/network restart`). If runtime registration cannot
// be verified safely, returns ready=false so the caller keeps ifup explicitly pending.
func ensureNetifdInterfacesReady(cfg agentConfig, root string, liveOpenWrtRoot bool, ifaces []string) (ready bool, reloaded bool, missing []string, reason string) {
	if len(ifaces) == 0 {
		return true, false, nil, ""
	}
	ubusBin, active := findUbusBin(cfg, liveOpenWrtRoot)
	if !active {
		return true, false, nil, ""
	}
	if ubusBin == "" {
		return false, false, append([]string{}, ifaces...), "ubus_binary_missing"
	}
	missing = checkMissingNetifdInterfaces(cfg, root, liveOpenWrtRoot, ubusBin, ifaces)
	if len(missing) == 0 {
		return true, false, nil, ""
	}
	if err := triggerNetifdReloadOnly(cfg, root, liveOpenWrtRoot); err != nil {
		return false, false, missing, err.Error()
	}
	attempts := 15
	delay := 200 * time.Millisecond
	if !liveOpenWrtRoot {
		attempts = 5
		delay = 20 * time.Millisecond
	}
	for i := 0; i < attempts; i++ {
		missing = checkMissingNetifdInterfaces(cfg, root, liveOpenWrtRoot, ubusBin, ifaces)
		if len(missing) == 0 {
			return true, true, nil, ""
		}
		if i+1 < attempts {
			time.Sleep(delay)
		}
	}
	return false, true, missing, "netifd_interfaces_unregistered_after_reload"
}

type bootCakeIfaceOutcome struct {
	Device            string `json:"device"`
	Status            string `json:"status"`
	PreviousRootQdisc string `json:"previousRootQdisc,omitempty"`
	FinalRootQdisc    string `json:"finalRootQdisc,omitempty"`
	ErrorCode         string `json:"errorCode,omitempty"`
}

type bootCakeRecoveryReport struct {
	OverallStatus  string                          `json:"overallStatus"`
	Bandwidth      string                          `json:"bandwidth,omitempty"`
	TcBinary       string                          `json:"tcBinary,omitempty"`
	ProbeUntouched bool                            `json:"probeUntouched"`
	Interfaces     map[string]bootCakeIfaceOutcome `json:"interfaces"`
}

func parseCakeBandwidthBps(token string) (int64, bool) {
	m := cakeBwTokenRe.FindStringSubmatch(strings.TrimSpace(token))
	if len(m) != 3 {
		return 0, false
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val <= 0 {
		return 0, false
	}
	var mult float64
	switch strings.ToLower(m[2]) {
	case "bit":
		mult = 1
	case "kbit":
		mult = 1_000
	case "mbit":
		mult = 1_000_000
	case "gbit":
		mult = 1_000_000_000
	default:
		return 0, false
	}
	bps := int64(val*mult + 0.5)
	if bps <= 0 {
		return 0, false
	}
	return bps, true
}

// Validates the SHA-verified §5.6 nsp-cake-owned-ctl.sh template strictly to extract ONLY its
// signed bandwidth token; never executes parsed shell text or arbitrary commands.
func parseVerifiedCakeOwnedCtlSpec(raw []byte) (string, int64, error) {
	bwMatches := cakeBwAssignRe.FindAllSubmatch(raw, -1)
	if len(bwMatches) != 1 || len(bwMatches[0]) != 2 {
		return "", 0, errors.New("cake_ctl_spec_invalid")
	}
	bw := string(bwMatches[0][1])
	bps, ok := parseCakeBandwidthBps(bw)
	if !ok {
		return "", 0, errors.New("cake_ctl_spec_invalid")
	}
	if len(cakeDevLoopRe.FindAll(raw, -1)) != 1 || !cakeReplaceTplRe.Match(raw) {
		return "", 0, errors.New("cake_ctl_spec_invalid")
	}
	return bw, bps, nil
}

func findTcBin(cfg agentConfig, liveOpenWrtRoot bool) (bin string, active bool, err error) {
	if liveOpenWrtRoot && cfg.ExecuteOwned {
		for _, cand := range []string{"/usr/libexec/tc-full", "/sbin/tc"} {
			if st, statErr := os.Stat(cand); statErr == nil && st.Mode().IsRegular() && (st.Mode().Perm()&0o111) != 0 {
				return cand, true, nil
			}
		}
		looked, lookErr := exec.LookPath("tc")
		if lookErr != nil {
			return "", true, errors.New("tc_binary_missing")
		}
		return looked, true, nil
	}
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		cand := filepath.Join(cfg.TestActuatorDir, "tc")
		if _, statErr := os.Stat(cand); statErr == nil {
			return cand, true, nil
		}
	}
	return "", false, nil
}

func isOwnedNetdevPresent(root string, liveOpenWrtRoot bool, dev string) bool {
	if dev != "wg0" && dev != "wg1" {
		return false
	}
	sysPath := filepath.Join(root, "sys/class/net", dev)
	if liveOpenWrtRoot {
		sysPath = filepath.Join("/sys/class/net", dev)
	}
	_, err := os.Stat(sysPath)
	return err == nil
}

func isUbusOwnedIfaceUp(parentCtx context.Context, perCallTimeout time.Duration, cfg agentConfig, root string, liveOpenWrtRoot bool, ubusBin, dev string) (bool, string) {
	if ubusBin == "" {
		return false, "ubus_binary_missing"
	}
	ctx, cancel := context.WithTimeout(parentCtx, perCallTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ubusBin, "call", "network.interface."+dev, "status")
	cmd.Env = actuatorBaseEnv(cfg, root, liveOpenWrtRoot, nil)
	out, err := cmd.Output()
	if err != nil {
		return false, "ubus_interface_status_failed"
	}
	var st struct {
		Up        bool  `json:"up"`
		Available *bool `json:"available"`
	}
	if json.Unmarshal(out, &st) != nil {
		return false, "ubus_interface_status_invalid"
	}
	if !st.Up {
		return false, "ubus_interface_not_up"
	}
	if st.Available != nil && !*st.Available {
		return false, "ubus_interface_unavailable"
	}
	return true, ""
}

// Bounded read-only wait for wg0 and wg1 kernel netdevs + ubus up=true under ONE overall deadline
// (10s live OpenWrt / 400ms test double; per-call cap 2s live / 150ms test double).
// Only re-queries interfaces not yet ready, never assumes up from sysfs alone when ubus is missing,
// and never touches other routes or services.
func waitForOwnedCakeInterfacesReady(cfg agentConfig, root string, liveOpenWrtRoot bool, devs []string) map[string]string {
	errs := make(map[string]string, len(devs))
	ready := make(map[string]bool, len(devs))
	ubusBin, ubusActive := findUbusBin(cfg, liveOpenWrtRoot)
	if !ubusActive || ubusBin == "" {
		for _, dev := range devs {
			errs[dev] = "ubus_binary_missing"
		}
		return errs
	}

	totalTimeout := 10 * time.Second
	perCallTimeout := 2 * time.Second
	pollDelay := 200 * time.Millisecond
	if !liveOpenWrtRoot {
		totalTimeout = 400 * time.Millisecond
		perCallTimeout = 150 * time.Millisecond
		pollDelay = 20 * time.Millisecond
	}

	for _, dev := range devs {
		errs[dev] = "wait_deadline_exceeded"
	}

	totalCtx, cancelTotal := context.WithTimeout(context.Background(), totalTimeout)
	defer cancelTotal()

	for {
		allReady := true
		for _, dev := range devs {
			if ready[dev] {
				continue
			}
			if totalCtx.Err() != nil {
				allReady = false
				break
			}
			if !isOwnedNetdevPresent(root, liveOpenWrtRoot, dev) {
				errs[dev] = "netdev_not_present_timeout"
				allReady = false
				continue
			}
			up, reason := isUbusOwnedIfaceUp(totalCtx, perCallTimeout, cfg, root, liveOpenWrtRoot, ubusBin, dev)
			if !up {
				errs[dev] = reason + "_timeout"
				allReady = false
				continue
			}
			ready[dev] = true
			errs[dev] = ""
		}
		if allReady || totalCtx.Err() != nil {
			return errs
		}
		timer := time.NewTimer(pollDelay)
		select {
		case <-totalCtx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return errs
		case <-timer.C:
		}
	}
}

func inspectRootQdiscForOwnedCake(tcShowOut string, expectedBwBps int64) (kind string, rootLine string) {
	var rootLines []string
	for _, rawLine := range strings.Split(tcShowOut, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 || fields[0] != "qdisc" {
			continue
		}
		hasRoot := false
		for _, tok := range fields[2:] {
			if tok == "root" {
				hasRoot = true
				break
			}
		}
		if hasRoot {
			rootLines = append(rootLines, trimmed)
		}
	}
	if len(rootLines) != 1 {
		return "unknown", ""
	}
	line := rootLines[0]
	fields := strings.Fields(line)
	qType := strings.ToLower(fields[1])
	if qType == "noqueue" {
		return "noqueue", line
	}
	if qType == "cake" {
		bwOK := false
		diffserv4OK := false
		natOK := false
		rttOK := false
		for i := 2; i < len(fields); i++ {
			tok := fields[i]
			switch tok {
			case "diffserv4":
				diffserv4OK = true
			case "nat":
				natOK = true
			case "bandwidth":
				if i+1 < len(fields) {
					if bps, ok := parseCakeBandwidthBps(fields[i+1]); ok && bps == expectedBwBps {
						bwOK = true
					}
				}
			case "rtt":
				if i+1 < len(fields) {
					if m := cakeRttTokenRe.FindStringSubmatch(fields[i+1]); len(m) == 2 {
						if ms, err := strconv.ParseFloat(m[1], 64); err == nil {
							diff := ms - 200.0
							if diff < 0 {
								diff = -diff
							}
							if diff < 0.05 {
								rttOK = true
							}
						}
					}
				}
			}
		}
		if bwOK && diffserv4OK && natOK && rttOK {
			return "matching_cake", line
		}
		return "foreign_cake", line
	}
	if cakeQdiscNameRe.MatchString(qType) {
		return "foreign_" + qType, line
	}
	return "unknown", line
}

func runTcArgs(cfg agentConfig, root string, liveOpenWrtRoot bool, tcBin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tcBin, args...)
	cmd.Env = actuatorBaseEnv(cfg, root, liveOpenWrtRoot, nil)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Scoped §5.6 CAKE recovery for runBootRecover ONLY:
// - Strictly limited to wg0 and wg1 (NEVER wg_probe or any other interface).
// - Verifies SHA-256 and fixed template of installed nsp-cake-owned-ctl.sh to extract signed BW.
// - Waits boundedly for wg0/wg1 kernel netdevs + ubus up=true.
// - Attaches fixed-argv CAKE ONLY when root qdisc is noqueue; preserves matching CAKE idempotently;
//   refuses to overwrite any foreign/unknown root qdisc; performs mandatory real `tc qdisc show` readback.
func recoverOwnedCakeBoot56(cfg agentConfig, root string, liveOpenWrtRoot bool, active activeDurableState) (*bootCakeRecoveryReport, bool) {
	tcBin, activeTc, tcErr := findTcBin(cfg, liveOpenWrtRoot)
	if !activeTc {
		if isTestDoubleActive(cfg, liveOpenWrtRoot) {
			return nil, false
		}
		return &bootCakeRecoveryReport{
			OverallStatus:  "skipped_non_executing",
			ProbeUntouched: true,
			Interfaces:     map[string]bootCakeIfaceOutcome{},
		}, true
	}

	report := &bootCakeRecoveryReport{
		OverallStatus:  "failed",
		TcBinary:       tcBin,
		ProbeUntouched: true,
		Interfaces:     make(map[string]bootCakeIfaceOutcome, len(allowedCakeBootInterfaces)),
	}
	markAllFailed := func(code string) *bootCakeRecoveryReport {
		for _, dev := range allowedCakeBootInterfaces {
			report.Interfaces[dev] = bootCakeIfaceOutcome{
				Device:    dev,
				Status:    "failed",
				ErrorCode: code,
			}
		}
		report.OverallStatus = "failed"
		return report
	}

	if tcErr != nil {
		return markAllFailed(tcErr.Error()), true
	}

	meta, hasMeta := active.OwnedFiles["master-supplement/5.6-cake/cake-owned-ctl.sh"]
	if !hasMeta || meta.IntendedTargetPath != "/usr/local/bin/nsp-cake-owned-ctl.sh" {
		return markAllFailed("cake_ctl_manifest_missing"), true
	}
	ctlFull := filepath.Join(root, strings.TrimPrefix(meta.IntendedTargetPath, "/"))
	ctlRaw, err := readStrictRegularFile(ctlFull, false)
	if err != nil || sha256Hex(ctlRaw) != meta.Sha256 {
		return markAllFailed("cake_ctl_digest_mismatch"), true
	}
	bw, expectedBwBps, err := parseVerifiedCakeOwnedCtlSpec(ctlRaw)
	if err != nil {
		return markAllFailed(err.Error()), true
	}
	report.Bandwidth = bw

	readyErrs := waitForOwnedCakeInterfacesReady(cfg, root, liveOpenWrtRoot, allowedCakeBootInterfaces)

	okCount := 0
	for _, dev := range allowedCakeBootInterfaces {
		if unready := readyErrs[dev]; unready != "" {
			report.Interfaces[dev] = bootCakeIfaceOutcome{
				Device:    dev,
				Status:    "failed",
				ErrorCode: unready,
			}
			continue
		}
		beforeOut, showErr := runTcArgs(cfg, root, liveOpenWrtRoot, tcBin, "qdisc", "show", "dev", dev)
		if showErr != nil {
			report.Interfaces[dev] = bootCakeIfaceOutcome{
				Device:    dev,
				Status:    "failed",
				ErrorCode: "tc_qdisc_show_failed",
			}
			continue
		}
		kind, beforeLine := inspectRootQdiscForOwnedCake(beforeOut, expectedBwBps)
		switch kind {
		case "matching_cake":
			_ = appendCommandLog(cfg, "boot_cake_56_idempotent_keep", dev)
			report.Interfaces[dev] = bootCakeIfaceOutcome{
				Device:            dev,
				Status:            "already_matching_idempotent",
				PreviousRootQdisc: beforeLine,
				FinalRootQdisc:    beforeLine,
			}
			okCount++
		case "noqueue":
			_ = appendCommandLog(cfg, "boot_cake_56_replace", dev)
			if _, replErr := runTcArgs(cfg, root, liveOpenWrtRoot, tcBin,
				"qdisc", "replace", "dev", dev, "root", "cake", "bandwidth", bw, "rtt", "200ms", "diffserv4", "nat"); replErr != nil {
				report.Interfaces[dev] = bootCakeIfaceOutcome{
					Device:            dev,
					Status:            "failed",
					PreviousRootQdisc: beforeLine,
					ErrorCode:         "tc_qdisc_replace_failed",
				}
				continue
			}
			afterOut, rbErr := runTcArgs(cfg, root, liveOpenWrtRoot, tcBin, "qdisc", "show", "dev", dev)
			if rbErr != nil {
				report.Interfaces[dev] = bootCakeIfaceOutcome{
					Device:            dev,
					Status:            "failed",
					PreviousRootQdisc: beforeLine,
					ErrorCode:         "tc_qdisc_readback_failed",
				}
				continue
			}
			afterKind, afterLine := inspectRootQdiscForOwnedCake(afterOut, expectedBwBps)
			if afterKind != "matching_cake" {
				report.Interfaces[dev] = bootCakeIfaceOutcome{
					Device:            dev,
					Status:            "failed",
					PreviousRootQdisc: beforeLine,
					FinalRootQdisc:    afterLine,
					ErrorCode:         "cake_readback_mismatch",
				}
				continue
			}
			report.Interfaces[dev] = bootCakeIfaceOutcome{
				Device:            dev,
				Status:            "applied_verified",
				PreviousRootQdisc: beforeLine,
				FinalRootQdisc:    afterLine,
			}
			okCount++
		default:
			_ = appendCommandLog(cfg, "boot_cake_56_skip_foreign", dev)
			report.Interfaces[dev] = bootCakeIfaceOutcome{
				Device:            dev,
				Status:            "skipped_foreign_qdisc",
				PreviousRootQdisc: beforeLine,
				FinalRootQdisc:    beforeLine,
				ErrorCode:         "foreign_or_unknown_root_qdisc",
			}
		}
	}

	switch okCount {
	case len(allowedCakeBootInterfaces):
		report.OverallStatus = "verified_both"
	case 0:
		report.OverallStatus = "failed"
	default:
		report.OverallStatus = "partial"
	}
	return report, true
}

func isTestDoubleActive(cfg agentConfig, liveOpenWrtRoot bool) bool {
	return !liveOpenWrtRoot && cfg.TestActuatorDir != ""
}

func assertStatUid(st os.FileInfo, wantUid int) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == wantUid
}

// Safely creates and verifies the fixed private 0700 `/var/run/nsp-wg-roam` runtime directory
// before running `wg-roam-ctl.sh init` or `wg-roam` boot startup.
// Preserves standard OpenWrt `/var -> /tmp` and `/var/run -> /tmp/run` canonical parent layouts
// with strict ownership checks, while rejecting any symlink/foreign leaf or lock collision.
func ensureWgRoamRuntimeDir(cfg agentConfig, root string, liveOpenWrtRoot bool) error {
	if liveOpenWrtRoot && !cfg.ExecuteOwned {
		return nil
	}
	if !liveOpenWrtRoot && !isTestDoubleActive(cfg, liveOpenWrtRoot) {
		return nil
	}
	if err := appendCommandLog(cfg, "ensure_wg_roam_runtime_dir", "/"+wgRoamRuntimeRelDir); err != nil {
		return err
	}

	var expectedUid int
	var canonParent string

	if liveOpenWrtRoot {
		if os.Getuid() != 0 {
			return errors.New("wg_roam_runtime_root_uid_required")
		}
		expectedUid = 0
		varSt, err := os.Lstat("/var")
		if err != nil || !assertStatUid(varSt, 0) {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		if (varSt.Mode() & os.ModeSymlink) != 0 {
			target, err := os.Readlink("/var")
			if err != nil || (target != "/tmp" && target != "tmp") {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
		} else if !varSt.IsDir() {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}

		varRunSt, err := os.Lstat("/var/run")
		if err != nil || !assertStatUid(varRunSt, 0) {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		if (varRunSt.Mode() & os.ModeSymlink) != 0 {
			target, err := os.Readlink("/var/run")
			if err != nil || (target != "/tmp/run" && target != "../tmp/run" && target != "/run" && target != "../run") {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
		} else if !varRunSt.IsDir() {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}

		resolved, err := filepath.EvalSymlinks("/var/run")
		if err != nil || (resolved != "/tmp/run" && resolved != "/var/run" && resolved != "/run") {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		if resolved == "/tmp/run" {
			if tmpSt, err := os.Lstat("/tmp"); err != nil || !tmpSt.IsDir() || (tmpSt.Mode()&os.ModeSymlink) != 0 || !assertStatUid(tmpSt, 0) {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
		}
		parentSt, err := os.Lstat(resolved)
		if err != nil || !parentSt.IsDir() || (parentSt.Mode()&os.ModeSymlink) != 0 || !assertStatUid(parentSt, 0) {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		canonParent = resolved
	} else {
		expectedUid = os.Getuid()
		varPath := filepath.Join(root, "var")
		allowedTmpRun := filepath.Join(root, "tmp/run")
		allowedVarRun := filepath.Join(root, "var/run")

		varSt, err := os.Lstat(varPath)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(varPath, 0o700); err != nil {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
			varSt, err = os.Lstat(varPath)
		}
		if err != nil || !assertStatUid(varSt, expectedUid) {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		if (varSt.Mode() & os.ModeSymlink) != 0 {
			target, err := os.Readlink(varPath)
			if err != nil || (target != "tmp" && target != filepath.Join(root, "tmp")) {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
		} else if !varSt.IsDir() || (varSt.Mode().Perm()&0o077) != 0 {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}

		varRunSt, err := os.Lstat(allowedVarRun)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(allowedVarRun, 0o700); err != nil {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
			varRunSt, err = os.Lstat(allowedVarRun)
		}
		if err != nil || !assertStatUid(varRunSt, expectedUid) {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		if (varRunSt.Mode() & os.ModeSymlink) != 0 {
			target, err := os.Readlink(allowedVarRun)
			if err != nil || (target != "../tmp/run" && target != allowedTmpRun) {
				return errors.New("wg_roam_runtime_parent_untrusted")
			}
		} else if !varRunSt.IsDir() || (varRunSt.Mode().Perm()&0o077) != 0 {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}

		resolved, err := filepath.EvalSymlinks(allowedVarRun)
		if err != nil || (resolved != allowedVarRun && resolved != allowedTmpRun) {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		parentSt, err := os.Lstat(resolved)
		if err != nil || !parentSt.IsDir() || (parentSt.Mode()&os.ModeSymlink) != 0 ||
			!assertStatUid(parentSt, expectedUid) || (parentSt.Mode().Perm()&0o077) != 0 {
			return errors.New("wg_roam_runtime_parent_untrusted")
		}
		canonParent = resolved
	}

	leafPath := filepath.Join(canonParent, wgRoamRuntimeLeafName)
	st, err := os.Lstat(leafPath)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(leafPath, 0o700); err != nil {
			return errors.New("wg_roam_runtime_dir_create_failed")
		}
		st, err = os.Lstat(leafPath)
	}
	if err != nil {
		return errors.New("wg_roam_runtime_dir_untrusted")
	}
	if !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 {
		return errors.New("wg_roam_runtime_dir_symlink_or_conflict")
	}
	if !assertStatUid(st, expectedUid) {
		return errors.New("wg_roam_runtime_dir_owner_untrusted")
	}
	if st.Mode().Perm() != 0o700 {
		if err := os.Chmod(leafPath, 0o700); err != nil {
			return errors.New("wg_roam_runtime_dir_mode_untrusted")
		}
		st, err = os.Lstat(leafPath)
		if err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || !assertStatUid(st, expectedUid) || st.Mode().Perm() != 0o700 {
			return errors.New("wg_roam_runtime_dir_mode_untrusted")
		}
	}

	resolvedLeaf, err := filepath.EvalSymlinks(filepath.Join(root, wgRoamRuntimeRelDir))
	if err != nil || resolvedLeaf != leafPath {
		return errors.New("wg_roam_runtime_dir_canonical_mismatch")
	}

	lockPath := filepath.Join(leafPath, wgRoamLockFilename)
	if lst, err := os.Lstat(lockPath); err == nil {
		if !lst.Mode().IsRegular() || (lst.Mode()&os.ModeSymlink) != 0 || !assertStatUid(lst, expectedUid) {
			return errors.New("wg_roam_runtime_lock_conflict")
		}
		if sys, ok := lst.Sys().(*syscall.Stat_t); ok && sys.Nlink != 1 {
			return errors.New("wg_roam_runtime_lock_conflict")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("wg_roam_runtime_lock_conflict")
	}

	return nil
}

func assertValidTestActuatorDir(dir string) error {
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) || strings.Contains(dir, "..") {
		return errors.New("test_actuator_dir_untrusted")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || (st.Mode().Perm()&0o077) != 0 {
		return errors.New("test_actuator_dir_untrusted")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return errors.New("test_actuator_dir_untrusted")
	}
	return nil
}

func actuatorBaseEnv(cfg agentConfig, root string, liveOpenWrtRoot bool, extra []string) []string {
	env := append([]string{}, os.Environ()...)
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		env = append(env,
			"IPKG_INSTROOT="+root,
			"NSP_TEST_ROOT="+root,
			"PATH="+cfg.TestActuatorDir+":/usr/bin:/bin",
		)
	}
	return append(env, extra...)
}

func snapshotDefaultRoute(cfg agentConfig, root string, liveOpenWrtRoot bool) (string, bool, error) {
	if !liveOpenWrtRoot && !isTestDoubleActive(cfg, liveOpenWrtRoot) {
		return "", false, nil
	}
	if liveOpenWrtRoot && !cfg.ExecuteOwned {
		return "", false, nil
	}
	ipBin := "ip"
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		candidate := filepath.Join(cfg.TestActuatorDir, "ip")
		if _, err := os.Stat(candidate); err != nil {
			return "", false, nil
		}
		ipBin = candidate
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ipBin, "-4", "route", "show", "table", "main", "default")
	cmd.Env = actuatorBaseEnv(cfg, root, liveOpenWrtRoot, nil)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", false, fmt.Errorf("default_route_preflight_failed:%v", err)
	}
	return strings.TrimSpace(string(out)), true, nil
}

func verifyDefaultRouteUnchanged(cfg agentConfig, root string, liveOpenWrtRoot bool, expected string, captured bool) error {
	if !captured {
		return nil
	}
	after, ok, err := snapshotDefaultRoute(cfg, root, liveOpenWrtRoot)
	if err != nil || !ok {
		return errors.New("default_route_postflight_failed")
	}
	if after != expected {
		return errors.New("protected_default_route_mutated")
	}
	return nil
}

func appendCommandLog(cfg agentConfig, action, target string) error {
	if cfg.CommandLogFile == "" {
		return nil
	}
	f, err := os.OpenFile(cfg.CommandLogFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(f, "%s %s\n", action, target)
	_ = f.Close()
	return werr
}

type executedAction struct {
	Kind   string // "rc" | "iface" | "script"
	Action string
	Target string
	Env    []string
}

// Invokes an OpenWrt rc.common init script STRICTLY through its actual rc entrypoint (NEVER `/bin/sh /etc/init.d/<svc>`!).
func runRcCommonAction(cfg agentConfig, root string, liveOpenWrtRoot bool, svcName, rcAction, logAction string, extraEnv []string) error {
	isBootOwner := svcName == bootOwnerServiceName
	if !isBootOwner && !allowedOwnedServiceNames[svcName] {
		return fmt.Errorf("service_not_allowlisted:%s", svcName)
	}
	if rcAction != "start" && rcAction != "stop" && rcAction != "enable" && rcAction != "disable" && rcAction != "enabled" {
		return fmt.Errorf("rc_action_not_allowlisted:%s", rcAction)
	}
	// Per-service boot symlinks are FORBIDDEN; ONLY guarded boot owner may be enabled!
	if !isBootOwner && rcAction == "enable" {
		return errors.New("per_service_boot_enable_forbidden")
	}
	if err := appendCommandLog(cfg, logAction, svcName); err != nil {
		return err
	}

	scriptFull := filepath.Join(root, "etc/init.d", svcName)
	if err := validateRcCommonScript(scriptFull, isBootOwner); err != nil {
		return fmt.Errorf("rc_script_invalid_%s:%w", svcName, err)
	}

	if liveOpenWrtRoot && cfg.ExecuteOwned {
		if _, err := os.Stat("/etc/rc.common"); err != nil {
			return errors.New("openwrt_rc_common_missing")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		// Direct execution honors `#!/bin/sh /etc/rc.common` shebang and kernel executable check!
		cmd := exec.CommandContext(ctx, "/etc/init.d/"+svcName, rcAction)
		cmd.Env = actuatorBaseEnv(cfg, root, true, extraEnv)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("rc_%s_%s_failed: %v (%s)", svcName, rcAction, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		rcCommon := filepath.Join(root, "etc/rc.common")
		if _, err := readStrictRegularFile(rcCommon, false); err != nil {
			return errors.New("test_double_rc_common_missing")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", rcCommon, scriptFull, rcAction)
		cmd.Env = actuatorBaseEnv(cfg, root, false, extraEnv)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("test_rc_%s_%s_failed: %v (%s)", svcName, rcAction, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Invokes a compiled-in owned shell helper (non-rc.common) after verifying executable bit & ownership.
func runOwnedScriptAction(cfg agentConfig, root string, liveOpenWrtRoot bool, logAction, targetLabel, targetPosix string, args, extraEnv []string) error {
	_, err := runOwnedScriptActionWithOutput(cfg, root, liveOpenWrtRoot, logAction, targetLabel, targetPosix, args, extraEnv)
	return err
}

func runOwnedScriptActionWithOutput(cfg agentConfig, root string, liveOpenWrtRoot bool, logAction, targetLabel, targetPosix string, args, extraEnv []string) (string, error) {
	if _, err := assertNotProtectedTarget(targetPosix); err != nil {
		return "", err
	}
	if err := appendCommandLog(cfg, logAction, targetLabel); err != nil {
		return "", err
	}
	full := filepath.Join(root, strings.TrimPrefix(targetPosix, "/"))
	if _, err := assertExecutableRegularFile(full); err != nil {
		return "", fmt.Errorf("owned_script_invalid_%s:%w", targetPosix, err)
	}
	if liveOpenWrtRoot && cfg.ExecuteOwned {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, full, args...)
		cmd.Env = actuatorBaseEnv(cfg, root, true, extraEnv)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("script_%s_failed: %v (%s)", logAction, err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var cmd *exec.Cmd
		wrapper := filepath.Join(cfg.TestActuatorDir, "run-owned-script")
		if _, err := os.Stat(wrapper); err == nil {
			wArgs := append([]string{logAction, full}, args...)
			cmd = exec.CommandContext(ctx, wrapper, wArgs...)
		} else {
			cmd = exec.CommandContext(ctx, full, args...)
		}
		cmd.Env = actuatorBaseEnv(cfg, root, false, extraEnv)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("test_script_%s_failed: %v (%s)", logAction, err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	return "", nil
}

// Explicitly brings up/down ONLY exact owned auto=0 interfaces (wg0, wg_probe, wg1, lan_live).
func runOwnedIfaceCtl(cfg agentConfig, root string, liveOpenWrtRoot bool, action, iface string) error {
	if (action != "ifup" && action != "ifdown") || !allowedOwnedInterfaces[iface] {
		return fmt.Errorf("iface_action_disallowed:%s:%s", action, iface)
	}
	if err := appendCommandLog(cfg, action+"_owned_iface", iface); err != nil {
		return err
	}
	if liveOpenWrtRoot && cfg.ExecuteOwned {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, action, iface)
		cmd.Env = actuatorBaseEnv(cfg, root, true, nil)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s_%s_failed: %v (%s)", action, iface, err, strings.TrimSpace(string(out)))
		}
		if action == "ifup" && (iface == "wg0" || iface == "wg_probe" || iface == "wg1") {
			if _, statErr := os.Stat(filepath.Join("/sys/class/net", iface)); errors.Is(statErr, os.ErrNotExist) {
				// Pre-reboot OpenWrt where wireguard-tools was freshly installed after netifd booted:
				// bring up ONLY this exact owned WG interface directly from committed UCI without restarting netifd.
				_ = ensureOwnedWireGuardLinkLive(cfg, root, iface)
			}
		}
		return nil
	}
	if isTestDoubleActive(cfg, liveOpenWrtRoot) {
		bin := filepath.Join(cfg.TestActuatorDir, action)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, iface)
		cmd.Env = actuatorBaseEnv(cfg, root, false, nil)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("test_%s_%s_failed: %v (%s)", action, iface, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func ensureOwnedWireGuardLinkLive(cfg agentConfig, root, iface string) error {
	if iface != "wg0" && iface != "wg_probe" && iface != "wg1" {
		return errors.New("wg_iface_not_owned")
	}
	uciGet := func(key string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "uci", "-q", "get", key).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	secDir := cfg.SecretsDir
	if secDir == "" {
		secDir = filepath.Join(root, defaultSecretsRelDir)
	}
	privPath := filepath.Join(secDir, iface+".key")
	if _, err := readStrictRegularFile(privPath, true); err != nil {
		return err
	}
	pub := uciGet("network.nsp_peer_" + iface + ".public_key")
	epHost := uciGet("network.nsp_peer_" + iface + ".endpoint_host")
	epPort := uciGet("network.nsp_peer_" + iface + ".endpoint_port")
	addr := uciGet("network." + iface + ".addresses")
	mtu := uciGet("network." + iface + ".mtu")
	if mtu == "" {
		mtu = "1280"
	}
	ka := uciGet("network.nsp_peer_" + iface + ".persistent_keepalive")
	if ka == "" {
		ka = "20"
	}
	if pub == "" || epHost == "" || epPort == "" || addr == "" {
		return errors.New("wg_uci_fields_incomplete")
	}
	addrFirst := strings.Fields(addr)[0]
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "ip", "link", "add", "dev", iface, "type", "wireguard").Run()
	if out, err := exec.CommandContext(ctx, "wg", "set", iface,
		"private-key", privPath,
		"peer", pub,
		"endpoint", epHost+":"+epPort,
		"allowed-ips", "0.0.0.0/0",
		"persistent-keepalive", ka,
	).CombinedOutput(); err != nil {
		return fmt.Errorf("wg_set_%s_failed: %v (%s)", iface, err, strings.TrimSpace(string(out)))
	}
	_ = exec.CommandContext(ctx, "ip", "addr", "replace", addrFirst, "dev", iface).Run()
	_ = exec.CommandContext(ctx, "ip", "link", "set", "dev", iface, "mtu", mtu, "up").Run()
	return nil
}

// Asserts NO per-service /etc/rc.d/S* boot symlink exists for sing-box-live/wg-roam/wg-roam-alert/live-rec
// (per-service boot links would bypass the top-level same-generation guard!).
func assertNoPerServiceBootSymlinks(root string) error {
	rcDir := filepath.Join(root, "etc/rc.d")
	entries, err := os.ReadDir(rcDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "S") {
			continue
		}
		for svc := range allowedOwnedServiceNames {
			if strings.HasSuffix(name, svc) && len(name) > len(svc)+1 {
				return fmt.Errorf("per_service_boot_bypass_symlink_forbidden:%s", name)
			}
		}
	}
	return nil
}

// Inspects /etc/rc.d for owned boot-owner symlinks and detects any foreign collision before mutation.
func checkBootOwnerSymlinkCollision(root string, activeOwnedSymlinks map[string]string) error {
	for _, linkPosix := range []string{bootOwnerStartSymlink, bootOwnerStopSymlink} {
		full := filepath.Join(root, strings.TrimPrefix(linkPosix, "/"))
		st, err := os.Lstat(full)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if (st.Mode() & os.ModeSymlink) == 0 {
			return errors.New("foreign_boot_symlink_collision")
		}
		target, err := os.Readlink(full)
		if err != nil {
			return err
		}
		if activeOwnedSymlinks != nil {
			if expected, ok := activeOwnedSymlinks[linkPosix]; ok && expected == target {
				continue
			}
		}
		if target != bootOwnerSymlinkTarget {
			return errors.New("foreign_boot_symlink_collision")
		}
	}
	return nil
}

func collectVerifiedBootOwnerSymlinks(root string) (map[string]string, error) {
	out := map[string]string{}
	startFull := filepath.Join(root, strings.TrimPrefix(bootOwnerStartSymlink, "/"))
	startTarget, err := os.Readlink(startFull)
	if err != nil || startTarget != bootOwnerSymlinkTarget {
		return nil, errors.New("boot_owner_start_symlink_unverified")
	}
	out[bootOwnerStartSymlink] = startTarget

	stopFull := filepath.Join(root, strings.TrimPrefix(bootOwnerStopSymlink, "/"))
	if stopTarget, err := os.Readlink(stopFull); err == nil {
		if stopTarget != bootOwnerSymlinkTarget {
			return nil, errors.New("boot_owner_stop_symlink_unverified")
		}
		out[bootOwnerStopSymlink] = stopTarget
	}
	return out, nil
}

func removeOwnedSymlinks(root string, symlinks map[string]string, keep map[string]string) {
	for linkPosix, expectedTarget := range symlinks {
		if keep != nil && keep[linkPosix] == expectedTarget {
			continue
		}
		full := filepath.Join(root, strings.TrimPrefix(linkPosix, "/"))
		if curTarget, err := os.Readlink(full); err == nil && curTarget == expectedTarget {
			_ = os.Remove(full)
		}
	}
}

func restoreOwnedSymlinks(root string, liveOpenWrtRoot bool, symlinks map[string]string) error {
	for linkPosix, target := range symlinks {
		rel := strings.TrimPrefix(linkPosix, "/")
		if _, err := ensureDirNoSymlink(root, filepath.Dir(rel), liveOpenWrtRoot); err != nil {
			return err
		}
		full := filepath.Join(root, rel)
		if curTarget, err := os.Readlink(full); err == nil {
			if curTarget == target {
				continue
			}
			return errors.New("foreign_boot_symlink_collision")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Symlink(target, full); err != nil {
			return err
		}
	}
	return nil
}

func restorePrevBackup(root, stateDir string, liveOpenWrtRoot bool, newTargets []string, newSymlinks map[string]string) (*activeDurableState, bool) {
	backupDir := filepath.Join(stateDir, prevBackupDirname)
	prevPath := filepath.Join(stateDir, prevGenFilename)
	prevRaw, err := readStrictRegularFile(prevPath, false)
	if err == nil {
		var prev activeDurableState
		if json.Unmarshal(prevRaw, &prev) != nil {
			return nil, false
		}
		prevTargets := make(map[string]bool, len(prev.OwnedFiles))
		for _, meta := range prev.OwnedFiles {
			prevTargets[meta.IntendedTargetPath] = true
			rel := strings.TrimPrefix(meta.IntendedTargetPath, "/")
			bRaw, err := readStrictRegularFile(filepath.Join(backupDir, rel), false)
			if err != nil || sha256Hex(bRaw) != meta.Sha256 {
				return nil, false
			}
			if _, err := ensureDirNoSymlink(root, filepath.Dir(rel), liveOpenWrtRoot); err != nil {
				return nil, false
			}
			perm := os.FileMode(0o600)
			if meta.Mode == "0700" {
				perm = 0o700
			}
			dest := filepath.Join(root, rel)
			if err := writeFsyncedFile(dest, bRaw, perm); err != nil {
				return nil, false
			}
		}
		for _, t := range newTargets {
			if prevTargets[t] {
				continue
			}
			full := filepath.Join(root, strings.TrimPrefix(t, "/"))
			if st, err := os.Lstat(full); err == nil && st.Mode().IsRegular() && (st.Mode()&os.ModeSymlink) == 0 {
				_ = os.Remove(full)
			}
		}
		// Remove only newly created owned symlinks and restore preexisting owned symlinks verbatim.
		removeOwnedSymlinks(root, newSymlinks, prev.OwnedSymlinks)
		if err := restoreOwnedSymlinks(root, liveOpenWrtRoot, prev.OwnedSymlinks); err != nil {
			return nil, false
		}
		_ = syncPersistedAuthFlag(stateDir, wlanAuthFilename, wlanAuthExactLine, prev.WlanAuthorized)
		_ = syncPersistedAuthFlag(stateDir, alertAuthFilename, alertAuthExactLine, prev.AlertAuthorized)
		_ = syncPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine, prev.Passwall2Authorized)
		_ = syncPersistedAuthFlag(stateDir, recorderAuthFilename, recorderAuthExactLine, prev.RecorderAuthorized)

		restoredBoot := bootManifestDoc{
			SchemaVersion:                  1,
			BootAutonomousWithoutMac:       prev.BootAutonomousWithoutMac,
			BootOwnerService:               prev.BootOwnerService,
			RequiresMacRuntime:             false,
			RequiresShortLivedPairingToken: false,
			RebootVerifiedByField:          false,
			WlanAuthorized:                 prev.WlanAuthorized,
			AlertAuthorized:                prev.AlertAuthorized,
			Passwall2Authorized:            prev.Passwall2Authorized,
			RecorderAuthorized:             prev.RecorderAuthorized,
			LocalFeatureLandingEvidence:    prev.LocalFeatureLandingEvidence,
			Generation:                     prev.Generation,
			OrderBindingCommitment:         prev.OrderBindingCommitment,
			EnabledOwnedServices:           prev.EnabledOwnedServices,
			OwnedInterfaces:                prev.OwnedInterfaces,
			OwnedSymlinks:                  prev.OwnedSymlinks,
			ProtectedPathsUntouched:        protectedManagementPaths,
			WrittenAt:                      prev.AppliedAt,
		}
		if restoredBoot.EnabledOwnedServices == nil {
			restoredBoot.EnabledOwnedServices = []string{}
		}
		if restoredBoot.OwnedInterfaces == nil {
			restoredBoot.OwnedInterfaces = []string{}
		}
		if restoredBoot.OwnedSymlinks == nil {
			restoredBoot.OwnedSymlinks = map[string]string{}
		}
		if bootJSON, err := json.MarshalIndent(restoredBoot, "", "  "); err == nil {
			if err := writeFsyncedFile(filepath.Join(stateDir, bootManifestFilename), append(bootJSON, '\n'), 0o600); err != nil {
				return nil, false
			}
		}
		if err := writeFsyncedFile(filepath.Join(stateDir, activeGenFilename), prevRaw, 0o600); err != nil {
			return nil, false
		}
		_ = os.Remove(prevPath)
		_ = os.RemoveAll(backupDir)
		return &prev, true
	}

	// Clean removal of only newly written owned files, owned symlinks, and persisted auth flags.
	removeOwnedSymlinks(root, newSymlinks, nil)
	for _, t := range newTargets {
		full := filepath.Join(root, strings.TrimPrefix(t, "/"))
		if st, err := os.Lstat(full); err == nil && st.Mode().IsRegular() && (st.Mode()&os.ModeSymlink) == 0 {
			_ = os.Remove(full)
		}
	}
	_ = syncPersistedAuthFlag(stateDir, wlanAuthFilename, wlanAuthExactLine, false)
	_ = syncPersistedAuthFlag(stateDir, alertAuthFilename, alertAuthExactLine, false)
	_ = syncPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine, false)
	_ = syncPersistedAuthFlag(stateDir, recorderAuthFilename, recorderAuthExactLine, false)
	_ = os.Remove(filepath.Join(stateDir, activeGenFilename))
	_ = os.Remove(filepath.Join(stateDir, bootManifestFilename))
	return nil, true
}

func acquireStateLock(stateDir string) (func(), error) {
	lockPath := filepath.Join(stateDir, lockFilename)
	f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("namespace_lock_busy")
	}
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	_ = f.Sync()
	_ = f.Close()
	return func() { _ = os.Remove(lockPath) }, nil
}

func recoverInterruptedJournal(root, stateDir string, liveOpenWrtRoot bool) error {
	jPath := filepath.Join(stateDir, txnJournalFilename)
	raw, err := readStrictRegularFile(jPath, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("txn_journal_unreadable")
	}
	var j txnJournalDoc
	if err := json.Unmarshal(raw, &j); err != nil {
		return errors.New("txn_journal_corrupt")
	}
	if j.State == "rollback_unverified" {
		return errors.New("previous_rollback_unverified")
	}
	_, ok := restorePrevBackup(root, stateDir, liveOpenWrtRoot, j.TargetPaths, j.OwnedSymlinks)
	if !ok {
		return errors.New("journal_recovery_failed")
	}
	_ = os.Remove(jPath)
	return nil
}

func evidenceOriginForHost(liveOpenWrtRoot bool) string {
	if liveOpenWrtRoot {
		return "openwrt_host"
	}
	return "local_isolated_consumer"
}

// ---- Mode 2: Sync + Apply + Readback + Authenticated ACKs ----

func runSyncApply(cfg agentConfig) (map[string]any, error) {
	if !uuidRe.MatchString(cfg.DeliveryID) || !uuidRe.MatchString(cfg.DeviceID) ||
		cfg.Generation < 1 || !hex64Re.MatchString(cfg.ConfigVersion) {
		return nil, errors.New("sync_scope_args_invalid")
	}
	if err := assertValidTestActuatorDir(cfg.TestActuatorDir); err != nil {
		return nil, err
	}
	root, liveOpenWrtRoot, err := assertTargetRoot(cfg.TargetRoot, cfg.AllowOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	token, err := readStrictTokenFile(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	client, err := buildHTTPClient(cfg.AuthURL, cfg.ConnectIP, cfg.CACertPath, cfg.LeafPin, cfg.AllowLoopbackHTTP, cfg.AllowPublicWebPKI)
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimRight(cfg.AuthURL, "/")

	// 1) Fetch and verify both 7-file core bundle and order-bound standard supplement bundle.
	st7, raw7, err := postJSONIdempotentRetry(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/staged-bundle", token, map[string]any{}, 3)
	if err != nil || st7 != 200 {
		if st7 == 200 && err != nil {
			return nil, errors.New("fetch_staged_bundle_body_truncated")
		}
		return nil, fmt.Errorf("fetch_staged_bundle_http_%d", st7)
	}
	coreBundle, coreDigests, err := verifyCoreBundle(raw7, cfg.DeliveryID, cfg.DeviceID, cfg.Generation, cfg.ConfigVersion)
	if err != nil {
		return nil, err
	}
	stStd, rawStd, err := postJSONIdempotentRetry(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/standard-bundle", token, map[string]any{}, 3)
	if err != nil || stStd != 200 {
		if stStd == 200 && err != nil {
			return nil, errors.New("fetch_standard_bundle_body_truncated")
		}
		return nil, fmt.Errorf("fetch_standard_bundle_http_%d", stStd)
	}
	stdBundle, stdDigests, err := verifyStandardBundle(rawStd, coreBundle)
	if err != nil {
		return nil, err
	}

	// Build unified allowlisted target file plan.
	var mapped []mappedOwnedFile
	seenTargets := make(map[string]bool)
	bundleContentByTarget := make(map[string][]byte)
	for _, cf := range coreBundle.Files {
		if cf.RelativePath == coreStageManifestPath {
			continue
		}
		target := coreTargetByRelPath[cf.RelativePath]
		if _, err := assertNotProtectedTarget(target); err != nil {
			return nil, err
		}
		if seenTargets[target] {
			return nil, errors.New("duplicate_target_path")
		}
		seenTargets[target] = true
		contentBytes := []byte(cf.Content)
		bundleContentByTarget[target] = contentBytes
		mapped = append(mapped, mappedOwnedFile{
			RelPath: cf.RelativePath, IntendedTargetPath: target, Mode: cf.Mode, Content: contentBytes, Sha256: cf.Sha256,
		})
	}
	hasSec52 := false
	hasSec58 := false
	for _, sf := range stdBundle.Files {
		if sf.Section == "5.2" {
			hasSec52 = true
		}
		if sf.Section == "5.8" {
			hasSec58 = true
		}
		if seenTargets[sf.IntendedTargetPath] {
			return nil, errors.New("duplicate_target_path")
		}
		seenTargets[sf.IntendedTargetPath] = true
		contentBytes := []byte(sf.Content)
		bundleContentByTarget[sf.IntendedTargetPath] = contentBytes
		mapped = append(mapped, mappedOwnedFile{
			RelPath: sf.RelativePath, IntendedTargetPath: sf.IntendedTargetPath, Mode: sf.Mode, Content: contentBytes, Sha256: sf.Sha256,
		})
	}

	// Preflight protected immutable sentinels + canonical committed UCI configs, zero uncommitted UCI deltas,
	// default route, and zero per-service boot bypass symlinks.
	protectedBefore, err := snapshotProtectedState(root)
	if err != nil {
		return nil, err
	}
	if err := assertNoUncommittedUciChanges(cfg, root, liveOpenWrtRoot); err != nil {
		return nil, err
	}
	defaultRouteBefore, hasDefaultRouteSnap, err := snapshotDefaultRoute(cfg, root, liveOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	if err := assertNoPerServiceBootSymlinks(root); err != nil {
		return nil, err
	}

	stateDir, err := ensureDirNoSymlink(root, stateDirRel, liveOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	unlock, err := acquireStateLock(stateDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := recoverInterruptedJournal(root, stateDir, liveOpenWrtRoot); err != nil {
		return nil, err
	}

	// Read prior active generation for foreign collision check and rollback backup.
	activePath := filepath.Join(stateDir, activeGenFilename)
	var activeGen *activeDurableState
	activeRaw, err := readStrictRegularFile(activePath, false)
	if err == nil {
		var parsed activeDurableState
		if err := json.Unmarshal(activeRaw, &parsed); err != nil {
			return nil, errors.New("active_generation_corrupt")
		}
		activeGen = &parsed
	}
	var prevOwnedSymlinks map[string]string
	if activeGen != nil {
		prevOwnedSymlinks = activeGen.OwnedSymlinks
	}
	if err := checkBootOwnerSymlinkCollision(root, prevOwnedSymlinks); err != nil {
		return nil, err
	}

	activeOwnedByTarget := make(map[string]string)
	if activeGen != nil {
		for _, meta := range activeGen.OwnedFiles {
			activeOwnedByTarget[meta.IntendedTargetPath] = meta.Sha256
		}
	}
	for _, mf := range mapped {
		dest := filepath.Join(root, strings.TrimPrefix(mf.IntendedTargetPath, "/"))
		existing, err := readStrictRegularFile(dest, false)
		if err == nil {
			expectedPrev, ok := activeOwnedByTarget[mf.IntendedTargetPath]
			if !ok || sha256Hex(existing) != expectedPrev {
				return nil, errors.New("foreign_file_collision")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	secrets := inspectLocalSecrets(root, cfg.SecretsDir)
	applicableUciScripts := map[string]bool{}
	if secrets.WgKeysPresent && seenTargets["/usr/local/bin/nsp-reconcile-wg-interfaces.sh"] {
		applicableUciScripts["/usr/local/bin/nsp-reconcile-wg-interfaces.sh"] = true
	}
	if hasSec52 && seenTargets["/usr/local/bin/nsp-reconcile-br-live.sh"] {
		applicableUciScripts["/usr/local/bin/nsp-reconcile-br-live.sh"] = true
	}
	if hasSec58 && seenTargets["/usr/local/bin/nsp-reconcile-passwall2-daily.sh"] {
		applicableUciScripts["/usr/local/bin/nsp-reconcile-passwall2-daily.sh"] = true
	}
	uciAllowlist, err := extractVerifiedUciAllowlist(bundleContentByTarget, applicableUciScripts)
	if err != nil {
		return nil, err
	}
	bootOwnerFull := filepath.Join(root, strings.TrimPrefix(bootOwnerInitPath, "/"))
	bootOwnerInstalled := validateRcCommonScript(bootOwnerFull, true) == nil
	secBase := resolveSecretsDir(root, cfg.SecretsDir)
	wlanPskValid := validateWlanPsk0600(secBase)
	alertWebhookValid := validateAlertWebhook0600(secBase)

	reqWlanEnable := cfg.AuthorizeWlanEnable || (stdBundle.TenantFeatureAuthorizations != nil && stdBundle.TenantFeatureAuthorizations.WlanEnable)
	reqAlert := cfg.AuthorizeAlert || (stdBundle.TenantFeatureAuthorizations != nil && stdBundle.TenantFeatureAuthorizations.Alert)
	reqPasswall2 := cfg.AuthorizePasswall2 || (stdBundle.TenantFeatureAuthorizations != nil && stdBundle.TenantFeatureAuthorizations.Passwall2GlobalSelection)
	reqRecorder := cfg.AuthorizeRecorder || (stdBundle.TenantFeatureAuthorizations != nil && stdBundle.TenantFeatureAuthorizations.Recorder)

	hasSec58SharedLanHelper := seenTargets["/usr/local/bin/nsp-enable-passwall2-shared-lan.sh"]
	wlanAuthEffective := hasSec52 && reqWlanEnable && secrets.WlanPskPresent && wlanPskValid && seenTargets["/usr/local/bin/nsp-reconcile-br-live.sh"]
	alertAuthEffective := reqAlert && secrets.AlertWebhookPresent && alertWebhookValid && seenTargets["/etc/init.d/wg-roam-alert"]
	passwall2AuthEffective := hasSec58 && hasSec58SharedLanHelper && reqPasswall2 && seenTargets["/usr/local/bin/nsp-reconcile-passwall2-daily.sh"]
	recorderAuthEffective := reqRecorder && seenTargets["/etc/init.d/live-rec"]

	buildPendingFns := func(wlanReadbackOK, passwall2ReadbackOK, alertStarted, recorderStarted, netifdReady bool, netifdReason string, missingIfaces []string) []string {
		out := []string{}
		if !secrets.WgKeysPresent {
			out = append(out, "5.1_wg_private_keys_and_live_boot")
		}
		if !bootOwnerInstalled {
			out = append(out, "boot_owner_service_not_installed")
		}
		if hasSec52 {
			if !secrets.WlanPskPresent || !wlanPskValid {
				out = append(out, "5.2_wlan_psk_ssids_disabled")
			} else if !wlanReadbackOK {
				out = append(out, "5.2_wlan_ssid_enable_pending")
			}
		}
		if !secrets.AlertWebhookPresent || !alertWebhookValid {
			out = append(out, "5.7_alert_webhook_inert")
		}
		if !reqAlert {
			out = append(out, "5.7_alert_authorization_pending")
		} else if alertAuthEffective && !alertStarted {
			out = append(out, "5.7_alert_start_pending")
		}
		if hasSec58 && !passwall2ReadbackOK {
			out = append(out, "5.8_passwall2_global_selection_pending")
		}
		if !reqRecorder {
			out = append(out, "5.10_recorder_authorization_pending")
		} else if recorderAuthEffective && !recorderStarted {
			out = append(out, "5.10_recorder_start_pending")
		}
		if !netifdReady {
			out = append(out, fmt.Sprintf("5.1_netifd_ifup_pending_%s:%s", netifdReason, strings.Join(missingIfaces, ",")))
		}
		return out
	}
	pendingFns := buildPendingFns(false, false, false, false, true, "", nil)

	// Backup previous valid generation before writing.
	backupDir := filepath.Join(stateDir, prevBackupDirname)
	_ = os.RemoveAll(backupDir)
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		return nil, err
	}
	if activeGen != nil {
		for _, meta := range activeGen.OwnedFiles {
			rel := strings.TrimPrefix(meta.IntendedTargetPath, "/")
			existing, err := readStrictRegularFile(filepath.Join(root, rel), false)
			if err != nil || sha256Hex(existing) != meta.Sha256 {
				return nil, errors.New("previous_generation_corrupt")
			}
			if _, err := ensureDirNoSymlink(backupDir, filepath.Dir(rel), false); err != nil {
				return nil, err
			}
			perm := os.FileMode(0o600)
			if meta.Mode == "0700" {
				perm = 0o700
			}
			if err := writeFsyncedFile(filepath.Join(backupDir, rel), existing, perm); err != nil {
				return nil, err
			}
		}
		if err := writeFsyncedFile(filepath.Join(stateDir, prevGenFilename), activeRaw, 0o600); err != nil {
			return nil, err
		}
	}

	newTargets := make([]string, 0, len(mapped))
	for _, mf := range mapped {
		newTargets = append(newTargets, mf.IntendedTargetPath)
	}
	newSymlinks := map[string]string{}
	writeJournal := func() error {
		jBytes, _ := json.Marshal(txnJournalDoc{
			State:                  "applying",
			OrderBindingCommitment: stdBundle.OrderBindingCommitment,
			TargetPaths:            newTargets,
			OwnedSymlinks:          newSymlinks,
		})
		return writeFsyncedFile(filepath.Join(stateDir, txnJournalFilename), jBytes, 0o600)
	}
	journalPath := filepath.Join(stateDir, txnJournalFilename)
	if err := writeJournal(); err != nil {
		return nil, err
	}

	origin := evidenceOriginForHost(liveOpenWrtRoot)
	var executed []executedAction

	rollbackAndAck := func(failCode string) (map[string]any, error) {
		actuatorRollbackOK := true
		needNetifdReloadAfterRollback := false
		for i := len(executed) - 1; i >= 0; i-- {
			act := executed[i]
			var actErr error
			switch act.Action {
			case "enable_boot_owner":
				actErr = runRcCommonAction(cfg, root, liveOpenWrtRoot, bootOwnerServiceName, "disable", "disable_boot_owner", nil)
			case "start_owned_service":
				actErr = runRcCommonAction(cfg, root, liveOpenWrtRoot, act.Target, "stop", "stop_owned_service", nil)
			case "apply_oom_59":
				actErr = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "restore_oom_59", act.Target, "/usr/bin/live-oom-protect.sh", []string{"restore"}, []string{"NSP_OOM_GUARD_APPLY=1"})
			case "apply_cake_56":
				actErr = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_cake_56", act.Target, "/usr/local/bin/nsp-cake-owned-ctl.sh", []string{"rollback"}, nil)
			case "ifup_owned_iface":
				actErr = runOwnedIfaceCtl(cfg, root, liveOpenWrtRoot, "ifdown", act.Target)
			case "reload_netifd_config":
				needNetifdReloadAfterRollback = true
			case "enable_passwall2_58":
				actErr = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_passwall2_58", act.Target, "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh", []string{"rollback", act.Target}, passwall2HelperEnv(root, stateDir, liveOpenWrtRoot, false))
				if actErr == nil {
					_ = os.RemoveAll(act.Target)
				}
			case "reconcile_uci_58":
				actErr = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_uci_58", act.Target, "/usr/local/bin/nsp-reconcile-passwall2-daily.sh", []string{"rollback"}, []string{"NSP_PASSWALL2_DAILY_APPLY=1"})
			case "reconcile_uci_52":
				actErr = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_uci_52", act.Target, "/usr/local/bin/nsp-reconcile-br-live.sh", []string{"rollback"}, []string{"NSP_MASTER_FRESH_DEVICE_APPLY=1"})
			case "reconcile_uci_51":
				actErr = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_uci_51", act.Target, "/usr/local/bin/nsp-reconcile-wg-interfaces.sh", []string{"rollback"}, []string{"NSP_MASTER_APPLY_EXPLICIT=1"})
			}
			if actErr != nil {
				actuatorRollbackOK = false
			}
		}
		if needNetifdReloadAfterRollback {
			if err := triggerNetifdReloadOnly(cfg, root, liveOpenWrtRoot); err != nil {
				actuatorRollbackOK = false
			}
		}
		// Never restore whole UCI files or overwrite foreign changes; restorePrevBackup touches ONLY owned files/symlinks/state.
		_, rbFilesOK := restorePrevBackup(root, stateDir, liveOpenWrtRoot, newTargets, newSymlinks)

		// Verify post-rollback invariants BEFORE removing journal or reporting outcome!
		immErr := verifyImmutableSentinels(root, protectedBefore.Immutable)
		uciErr := verifyScopedUciConfigs(root, protectedBefore.Uci, uciAllowlist, activeGen == nil)
		uncommittedErr := assertNoUncommittedUciChanges(cfg, root, liveOpenWrtRoot)
		routeErr := verifyDefaultRouteUnchanged(cfg, root, liveOpenWrtRoot, defaultRouteBefore, hasDefaultRouteSnap)
		bypassErr := assertNoPerServiceBootSymlinks(root)

		tailscaleAndNftOK := immErr == nil
		protectedOK := immErr == nil && uciErr == nil && uncommittedErr == nil && routeErr == nil && bypassErr == nil
		rollbackVerified := actuatorRollbackOK && rbFilesOK && protectedOK

		journalRetained := false
		if rollbackVerified {
			_ = os.Remove(journalPath)
		} else {
			journalRetained = true
			verifyErrCode := failCode
			if immErr != nil {
				verifyErrCode = immErr.Error()
			} else if uciErr != nil {
				verifyErrCode = uciErr.Error()
			} else if uncommittedErr != nil {
				verifyErrCode = uncommittedErr.Error()
			} else if routeErr != nil {
				verifyErrCode = routeErr.Error()
			} else if bypassErr != nil {
				verifyErrCode = bypassErr.Error()
			}
			jBytes, _ := json.Marshal(txnJournalDoc{
				State:                  "rollback_unverified",
				OrderBindingCommitment: stdBundle.OrderBindingCommitment,
				TargetPaths:            newTargets,
				OwnedSymlinks:          newSymlinks,
				FailureCode:            failCode,
				VerifyError:            verifyErrCode,
			})
			_ = writeFsyncedFile(journalPath, jBytes, 0o600)
		}

		outcome := "apply_failed"
		if rollbackVerified {
			outcome = "failed_reverted"
		}
		_, _, _ = postJSON(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/staged-ack", token, map[string]any{
			"deviceId":             cfg.DeviceID,
			"generation":           cfg.Generation,
			"configurationVersion": cfg.ConfigVersion,
			"stageBundleSha256":    coreBundle.StageBundleSha256,
			"deliveryNonce":        coreBundle.DeliveryNonce,
			"outcome":              outcome,
			"fileDigests":          map[string]string{},
			"systemUntouched":      protectedOK,
			"rolledBack":           rollbackVerified,
			"evidenceOrigin":       origin,
			"failureCode":          failCode,
		})
		_, _, _ = postJSON(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/standard-ack", token, map[string]any{
			"deviceId":                    cfg.DeviceID,
			"generation":                  cfg.Generation,
			"configurationVersion":        cfg.ConfigVersion,
			"stageBundleSha256":           coreBundle.StageBundleSha256,
			"supplementBundleSha256":      stdBundle.SupplementBundleSha256,
			"orderBindingCommitment":      stdBundle.OrderBindingCommitment,
			"deliveryNonce":               stdBundle.DeliveryNonce,
			"outcome":                     outcome,
			"supplementFileDigests":       map[string]string{},
			"bootAutonomousWithoutMac":    false,
			"protectedPathsUntouched":     protectedOK,
			"tailscaleAndNftUntouched":    tailscaleAndNftOK,
			"localSecretsPresence":        secrets,
			"pendingLocalSecretFunctions": pendingFns,
			"enabledOwnedServices":        []string{},
			"rolledBack":                  rollbackVerified,
			"evidenceOrigin":              origin,
			"failureCode":                 failCode,
		})
		return map[string]any{
			"ok":                       false,
			"mode":                     "sync-apply",
			"status":                   outcome,
			"rolledBack":               rollbackVerified,
			"journalRetained":          journalRetained,
			"protectedPathsUntouched":  protectedOK,
			"tailscaleAndNftUntouched": tailscaleAndNftOK,
			"activated":                false,
			"failureCode":              failCode,
		}, nil
	}

	// Publish all owned files atomically with exact 0600/0700 mode.
	for _, mf := range mapped {
		rel := strings.TrimPrefix(mf.IntendedTargetPath, "/")
		if _, err := ensureDirNoSymlink(root, filepath.Dir(rel), liveOpenWrtRoot); err != nil {
			return rollbackAndAck("mkdir_owned_failed")
		}
		perm := os.FileMode(0o600)
		if mf.Mode == "0700" {
			perm = 0o700
		}
		if err := writeFsyncedFile(filepath.Join(root, rel), mf.Content, perm); err != nil {
			return rollbackAndAck("write_owned_failed")
		}
	}
	if cfg.InjectFault == "after_publish" {
		return rollbackAndAck("injected_fault_after_publish")
	}

	// Post-write SHA256 + rc.common script form & executable bit verification BEFORE invoking any actuator!
	for _, mf := range mapped {
		full := filepath.Join(root, strings.TrimPrefix(mf.IntendedTargetPath, "/"))
		disk, err := readStrictRegularFile(full, false)
		if err != nil || sha256Hex(disk) != mf.Sha256 {
			return rollbackAndAck("post_write_digest_mismatch")
		}
		if strings.HasPrefix(mf.IntendedTargetPath, "/etc/init.d/") {
			if err := validateRcCommonScript(full, false); err != nil {
				return rollbackAndAck("init_script_rc_form_invalid")
			}
		}
	}

	// Sync explicit persisted per-tenant authorization markers (all default OFF).
	if err := syncPersistedAuthFlag(stateDir, wlanAuthFilename, wlanAuthExactLine, wlanAuthEffective); err != nil {
		return rollbackAndAck("persist_wlan_auth_failed")
	}
	if err := syncPersistedAuthFlag(stateDir, alertAuthFilename, alertAuthExactLine, alertAuthEffective); err != nil {
		return rollbackAndAck("persist_alert_auth_failed")
	}
	if err := syncPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine, passwall2AuthEffective); err != nil {
		return rollbackAndAck("persist_passwall2_auth_failed")
	}
	if err := syncPersistedAuthFlag(stateDir, recorderAuthFilename, recorderAuthExactLine, recorderAuthEffective); err != nil {
		return rollbackAndAck("persist_recorder_auth_failed")
	}

	// Step A: Controlled UCI reconcile (5.1, 5.2, 5.8) + opt-in verified PassWall2 shared-LAN selection.
	enabledServices := []string{}
	ownedInterfaces := []string{}
	wlanReadbackEnabled := false
	passwall2ReadbackActive := false
	passwall2SnapDir := ""
	alertServiceStarted := false
	recorderServiceStarted := false
	isExecutingMode := (liveOpenWrtRoot && cfg.ExecuteOwned) || isTestDoubleActive(cfg, liveOpenWrtRoot)

	if secrets.WgKeysPresent && seenTargets["/usr/local/bin/nsp-reconcile-wg-interfaces.sh"] {
		if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "reconcile_uci_51", "wg0,wg_probe,wg1,table100", "/usr/local/bin/nsp-reconcile-wg-interfaces.sh", []string{"apply"}, []string{"NSP_MASTER_APPLY_EXPLICIT=1"}); err != nil {
			return rollbackAndAck("reconcile_51_failed")
		}
		executed = append(executed, executedAction{Kind: "script", Action: "reconcile_uci_51", Target: "wg0,wg_probe,wg1,table100"})
	}
	if hasSec52 && seenTargets["/usr/local/bin/nsp-reconcile-br-live.sh"] {
		env52 := []string{"NSP_MASTER_FRESH_DEVICE_APPLY=1"}
		label52 := "br-live,lan_live,radio1"
		if wlanAuthEffective {
			env52 = append(env52,
				"NSP_WLAN_ENABLE_ALLOWED=1",
				"NSP_WLAN_AUTH_FILE="+filepath.Join(stateDir, wlanAuthFilename),
				"NSP_WLAN_PSK_FILE="+filepath.Join(secBase, "live-wlan-psk.env"),
			)
			label52 = "br-live,lan_live,radio1_psk_enabled"
		}
		if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "reconcile_uci_52", label52, "/usr/local/bin/nsp-reconcile-br-live.sh", []string{"apply"}, env52); err != nil {
			return rollbackAndAck("reconcile_52_failed")
		}
		executed = append(executed, executedAction{Kind: "script", Action: "reconcile_uci_52", Target: label52})
		if wlanAuthEffective && isExecutingMode && verifyWlanEnabledReadback(root, stateDir, uciAllowlist) {
			wlanReadbackEnabled = true
			enabledServices = append(enabledServices, "wlan-dual-5g")
		}
	}
	if hasSec58 && seenTargets["/usr/local/bin/nsp-reconcile-passwall2-daily.sh"] {
		label58 := "nsp_pw_shunt_inert"
		if passwall2AuthEffective {
			label58 = "nsp_pw_shunt_opt_in"
		}
		if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "reconcile_uci_58", label58, "/usr/local/bin/nsp-reconcile-passwall2-daily.sh", []string{"apply"}, []string{"NSP_PASSWALL2_DAILY_APPLY=1"}); err != nil {
			return rollbackAndAck("reconcile_58_failed")
		}
		executed = append(executed, executedAction{Kind: "script", Action: "reconcile_uci_58", Target: label58})
		if passwall2AuthEffective && isExecutingMode {
			if !readPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine) {
				return rollbackAndAck("passwall2_auth_marker_unverified")
			}
			out58, err := runOwnedScriptActionWithOutput(
				cfg,
				root,
				liveOpenWrtRoot,
				"enable_passwall2_58",
				"nsp_pw_shunt_selected",
				"/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
				[]string{"apply"},
				passwall2HelperEnv(root, stateDir, liveOpenWrtRoot, true),
			)
			if err != nil {
				return rollbackAndAck("enable_passwall2_58_failed")
			}
			snapDir, snapErr := parsePasswall2SnapshotDirOutput(out58, stateDir)
			if snapErr != nil {
				return rollbackAndAck(snapErr.Error())
			}
			passwall2SnapDir = snapDir
			executed = append(executed, executedAction{Kind: "script", Action: "enable_passwall2_58", Target: snapDir})
			if !verifyPasswall2SelectedReadback(root, stateDir, uciAllowlist) {
				return rollbackAndAck("passwall2_selection_readback_failed")
			}
			passwall2ReadbackActive = true
			enabledServices = append(enabledServices, "passwall2-daily-shunt")
		}
	}

	// Step B: Netifd config reload readiness check (ubus call network reload; NEVER /etc/init.d/network restart)
	// + data-chain ordering for owned services & auto=0 interfaces!
	bootOwnerVerified := false
	finalNetifdReady := true
	finalNetifdReason := ""
	var finalMissingIfaces []string
	netifdReadiness := map[string]any{
		"ready":             true,
		"reloaded":          false,
		"missingInterfaces": []string{},
		"reason":            "",
	}

	if secrets.WgKeysPresent {
		ifacesToUp := []string{"wg0", "wg_probe", "wg1"}
		if hasSec52 {
			ifacesToUp = append(ifacesToUp, "lan_live")
		}
		netifdReady, netifdReloaded, missingIfaces, netifdReason := ensureNetifdInterfacesReady(cfg, root, liveOpenWrtRoot, ifacesToUp)
		if netifdReady && wlanReadbackEnabled && !netifdReloaded {
			if err := triggerNetifdReloadOnly(cfg, root, liveOpenWrtRoot); err != nil {
				return rollbackAndAck("wlan_netifd_reload_failed")
			}
			netifdReloaded = true
		}
		if netifdReloaded {
			executed = append(executed, executedAction{Kind: "ubus", Action: "reload_netifd_config", Target: "network"})
		}
		if missingIfaces == nil {
			missingIfaces = []string{}
		}
		finalNetifdReady = netifdReady
		finalNetifdReason = netifdReason
		finalMissingIfaces = missingIfaces
		netifdReadiness = map[string]any{
			"ready":             netifdReady,
			"reloaded":          netifdReloaded,
			"missingInterfaces": missingIfaces,
			"reason":            netifdReason,
		}
		if !netifdReady {
			// Do NOT blindly run ifup on unregistered interfaces or restart /etc/init.d/network.
			// Keep live bring-up explicitly pending and inform the manager.
			if cfg.InjectFault == "during_exec" {
				return rollbackAndAck("injected_fault_during_exec")
			}
		} else {
			// 1) Start/restart carrier tunnel FIRST via real rc.common entrypoint (listens 127.0.0.1:51821/51822/51831/51832).
			// Use "restart" on live OpenWrt so updating /etc/xray-live/live-tunnel.json reloads the running procd instance!
			if seenTargets["/etc/init.d/sing-box-live"] {
				svcAct := "start"
				if liveOpenWrtRoot {
					svcAct = "restart"
				}
				if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "sing-box-live", svcAct, "start_owned_service", nil); err != nil {
					return rollbackAndAck("start_sing_box_live_failed")
				}
				executed = append(executed, executedAction{Kind: "rc", Action: "start_owned_service", Target: "sing-box-live"})
				enabledServices = append(enabledServices, "sing-box-live")
			}
			// 2) Explicitly bring up ONLY exact owned auto=0 interfaces verified present in netifd.
			for _, iface := range ifacesToUp {
				if err := runOwnedIfaceCtl(cfg, root, liveOpenWrtRoot, "ifup", iface); err != nil {
					return rollbackAndAck("ifup_" + iface + "_failed")
				}
				executed = append(executed, executedAction{Kind: "iface", Action: "ifup_owned_iface", Target: iface})
				ownedInterfaces = append(ownedInterfaces, iface)
			}
			// 3) Apply owned CAKE qdisc on wg0/wg1 AFTER interfaces are up.
			if seenTargets["/usr/local/bin/nsp-cake-owned-ctl.sh"] {
				if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "apply_cake_56", "wg0,wg1", "/usr/local/bin/nsp-cake-owned-ctl.sh", []string{"apply"}, []string{"NSP_CAKE_HOTPLUG_ENABLED=1"}); err != nil {
					return rollbackAndAck("apply_cake_56_failed")
				}
				executed = append(executed, executedAction{Kind: "script", Action: "apply_cake_56", Target: "wg0,wg1"})
			}
			if cfg.InjectFault == "during_exec" {
				return rollbackAndAck("injected_fault_during_exec")
			}
			// 4) Prepare trusted private /var/run/nsp-wg-roam (0700), initialize table 100 policy & nft loopback guard, then start wg-roam.
			if seenTargets["/usr/local/bin/wg-roam-ctl.sh"] || seenTargets["/etc/init.d/wg-roam"] {
				if err := ensureWgRoamRuntimeDir(cfg, root, liveOpenWrtRoot); err != nil {
					return rollbackAndAck("ensure_wg_roam_runtime_dir_failed")
				}
			}
			if seenTargets["/usr/local/bin/wg-roam-ctl.sh"] {
				if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "init_wg_roam_ctl", "wg0,wg_probe,wg1", "/usr/local/bin/wg-roam-ctl.sh", []string{"init"}, nil); err != nil {
					return rollbackAndAck("init_wg_roam_ctl_failed")
				}
			}
			if seenTargets["/etc/init.d/wg-roam"] {
				if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "wg-roam", "start", "start_owned_service", nil); err != nil {
					return rollbackAndAck("start_wg_roam_failed")
				}
				executed = append(executed, executedAction{Kind: "rc", Action: "start_owned_service", Target: "wg-roam"})
				enabledServices = append(enabledServices, "wg-roam")
			}
			// 5) Apply owned OOM protection AFTER sing-box-live & wg-roam are running.
			if seenTargets["/usr/bin/live-oom-protect.sh"] {
				if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "apply_oom_59", "sing-box-live,wg-roam", "/usr/bin/live-oom-protect.sh", []string{"apply"}, []string{"NSP_OOM_GUARD_APPLY=1"}); err != nil {
					return rollbackAndAck("apply_oom_59_failed")
				}
				executed = append(executed, executedAction{Kind: "script", Action: "apply_oom_59", Target: "sing-box-live,wg-roam"})
			}
			// 6) Optional recorder & alert ONLY when explicitly authorized AND persisted auth file exists!
			if recorderAuthEffective {
				recEnv := []string{
					"NSP_LIVE_REC_ENABLED=1",
					"NSP_RECORDER_AUTH_FILE=" + filepath.Join(stateDir, recorderAuthFilename),
				}
				if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "live-rec", "start", "start_owned_service", recEnv); err != nil {
					return rollbackAndAck("start_live_rec_failed")
				}
				executed = append(executed, executedAction{Kind: "rc", Action: "start_owned_service", Target: "live-rec"})
				enabledServices = append(enabledServices, "live-rec")
				recorderServiceStarted = readPersistedAuthFlag(stateDir, recorderAuthFilename, recorderAuthExactLine)
			}
			if alertAuthEffective {
				alertEnv := []string{
					"NSP_ALERT_ENABLED=1",
					"NSP_ALERT_AUTH_FILE=" + filepath.Join(stateDir, alertAuthFilename),
					"NSP_ALERT_SECRET_FILE=" + filepath.Join(secBase, "wg-roam-alert.webhook"),
				}
				if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "wg-roam-alert", "start", "start_owned_service", alertEnv); err != nil {
					return rollbackAndAck("start_alert_failed")
				}
				executed = append(executed, executedAction{Kind: "rc", Action: "start_owned_service", Target: "wg-roam-alert"})
				enabledServices = append(enabledServices, "wg-roam-alert")
				alertServiceStarted = readPersistedAuthFlag(stateDir, alertAuthFilename, alertAuthExactLine) && validateAlertWebhook0600(secBase)
			}
			// 7) Enable ONLY the ONE guarded boot owner (nsp-xr30-standard) via real rc.common entrypoint!
			if bootOwnerInstalled {
				if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, bootOwnerServiceName, "enable", "enable_boot_owner", nil); err != nil {
					return rollbackAndAck("enable_boot_owner_failed")
				}
				executed = append(executed, executedAction{Kind: "rc", Action: "enable_boot_owner", Target: bootOwnerServiceName})
				if isExecutingMode {
					links, err := collectVerifiedBootOwnerSymlinks(root)
					if err != nil {
						return rollbackAndAck("boot_owner_symlink_unverified")
					}
					newSymlinks = links
					_ = writeJournal()
					bootOwnerVerified = true
				} else {
					// Dry/non-executing mode cannot verify live symlink creation.
					bootOwnerVerified = true
				}
			}
		}
	} else if cfg.InjectFault == "during_exec" {
		return rollbackAndAck("injected_fault_during_exec")
	}

	// Reconcile persisted auth markers to actual verified readback state (never leave unverified markers!).
	if !wlanReadbackEnabled {
		_ = syncPersistedAuthFlag(stateDir, wlanAuthFilename, wlanAuthExactLine, false)
	}
	if !passwall2ReadbackActive {
		_ = syncPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine, false)
	}
	if !alertServiceStarted {
		_ = syncPersistedAuthFlag(stateDir, alertAuthFilename, alertAuthExactLine, false)
	}
	if !recorderServiceStarted {
		_ = syncPersistedAuthFlag(stateDir, recorderAuthFilename, recorderAuthExactLine, false)
	}
	pendingFns = buildPendingFns(wlanReadbackEnabled, passwall2ReadbackActive, alertServiceStarted, recorderServiceStarted, finalNetifdReady, finalNetifdReason, finalMissingIfaces)

	// PRE-COMMIT VERIFICATION BARRIER:
	// Verify zero per-service S* bypass symlinks, exact non-UCI sentinels, normalized non-owned UCI semantics/order,
	// zero uncommitted UCI deltas, and unchanged default route STRICTLY BEFORE writing boot/active, deleting journal, or sending ACK!
	if err := assertNoPerServiceBootSymlinks(root); err != nil {
		return rollbackAndAck("per_service_boot_bypass_detected")
	}
	if err := verifyImmutableSentinels(root, protectedBefore.Immutable); err != nil {
		return rollbackAndAck(err.Error())
	}
	if err := verifyScopedUciConfigsWithPasswall2(root, protectedBefore.Uci, uciAllowlist, false, passwall2ReadbackActive); err != nil {
		return rollbackAndAck(err.Error())
	}
	if err := assertNoUncommittedUciChanges(cfg, root, liveOpenWrtRoot); err != nil {
		return rollbackAndAck(err.Error())
	}
	if err := verifyDefaultRouteUnchanged(cfg, root, liveOpenWrtRoot, defaultRouteBefore, hasDefaultRouteSnap); err != nil {
		return rollbackAndAck("protected_default_route_mutated")
	}

	_, wlanAuthSha := readPersistedAuthFlagSha256(stateDir, wlanAuthFilename, wlanAuthExactLine)
	_, alertAuthSha := readPersistedAuthFlagSha256(stateDir, alertAuthFilename, alertAuthExactLine)
	_, pw2AuthSha := readPersistedAuthFlagSha256(stateDir, passwall2AuthFilename, passwall2AuthExactLine)
	_, recAuthSha := readPersistedAuthFlagSha256(stateDir, recorderAuthFilename, recorderAuthExactLine)
	landingEvidence := &localFeatureLandingEvidence{
		WlanPskValidated:        wlanPskValid,
		WlanAuthFileSha256:      wlanAuthSha,
		WlanReadbackEnabled:     wlanReadbackEnabled,
		AlertWebhookValidated:   alertWebhookValid,
		AlertAuthFileSha256:     alertAuthSha,
		AlertServiceStarted:     alertServiceStarted,
		Passwall2AuthFileSha256: pw2AuthSha,
		Passwall2ReadbackActive: passwall2ReadbackActive,
		RecorderAuthFileSha256:  recAuthSha,
		RecorderServiceStarted:  recorderServiceStarted,
	}

	nowISO := time.Now().UTC().Format(time.RFC3339)
	ownedMeta := make(map[string]ownedFileMeta, len(mapped))
	for _, mf := range mapped {
		ownedMeta[mf.RelPath] = ownedFileMeta{IntendedTargetPath: mf.IntendedTargetPath, Mode: mf.Mode, Sha256: mf.Sha256}
	}
	bootAuto := secrets.WgKeysPresent && bootOwnerVerified
	bootOwnerRecorded := ""
	if bootOwnerVerified {
		bootOwnerRecorded = bootOwnerServiceName
	}
	stateDoc := activeDurableState{
		SchemaVersion:               1,
		DeliveryID:                  coreBundle.DeliveryID,
		DeviceID:                    coreBundle.DeviceID,
		Generation:                  coreBundle.Generation,
		ConfigurationVersion:        coreBundle.ConfigurationVersion,
		MasterSha256:                coreBundle.MasterSha256,
		StageBundleSha256:           coreBundle.StageBundleSha256,
		SupplementBundleSha256:      stdBundle.SupplementBundleSha256,
		OrderBindingCommitment:      stdBundle.OrderBindingCommitment,
		BootAutonomousWithoutMac:    bootAuto,
		BootOwnerService:            bootOwnerRecorded,
		WlanAuthorized:              wlanReadbackEnabled,
		AlertAuthorized:             alertServiceStarted,
		Passwall2Authorized:         passwall2ReadbackActive,
		Passwall2SnapshotDir:        passwall2SnapDir,
		RecorderAuthorized:          recorderServiceStarted,
		LocalFeatureLandingEvidence: landingEvidence,
		LocalSecretsPresence:        secrets,
		EnabledOwnedServices:        enabledServices,
		OwnedInterfaces:             ownedInterfaces,
		OwnedSymlinks:               newSymlinks,
		PendingLocalSecretFunctions: pendingFns,
		OwnedFiles:                  ownedMeta,
		AppliedAt:                   nowISO,
	}
	bootDoc := bootManifestDoc{
		SchemaVersion:                  1,
		BootAutonomousWithoutMac:       bootAuto,
		BootOwnerService:               bootOwnerRecorded,
		RequiresMacRuntime:             false,
		RequiresShortLivedPairingToken: false,
		RebootVerifiedByField:          false,
		WlanAuthorized:                 wlanReadbackEnabled,
		AlertAuthorized:                alertServiceStarted,
		Passwall2Authorized:            passwall2ReadbackActive,
		RecorderAuthorized:             recorderServiceStarted,
		LocalFeatureLandingEvidence:    landingEvidence,
		Generation:                     coreBundle.Generation,
		OrderBindingCommitment:         stdBundle.OrderBindingCommitment,
		EnabledOwnedServices:           enabledServices,
		OwnedInterfaces:                ownedInterfaces,
		OwnedSymlinks:                  newSymlinks,
		ProtectedPathsUntouched:        protectedManagementPaths,
		WrittenAt:                      nowISO,
	}
	bootJSON, _ := json.MarshalIndent(bootDoc, "", "  ")
	stateJSON, _ := json.MarshalIndent(stateDoc, "", "  ")
	if err := writeFsyncedFile(filepath.Join(stateDir, bootManifestFilename), append(bootJSON, '\n'), 0o600); err != nil {
		return rollbackAndAck("write_boot_manifest_failed")
	}
	if err := writeFsyncedFile(activePath, append(stateJSON, '\n'), 0o600); err != nil {
		return rollbackAndAck("write_active_state_failed")
	}

	outcome := "applied_pending_local_secrets"
	if bootAuto && (!hasSec52 || secrets.WlanPskPresent) {
		outcome = "applied_durable_ready_pending_independent_six"
	}

	// Send authenticated 7-file staged-ack AND standard-ack BEFORE clearing journal!
	// If either ACK fails, roll back cleanly while journal is still intact.
	ack7St, _, err := postJSON(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/staged-ack", token, map[string]any{
		"deviceId":             cfg.DeviceID,
		"generation":           cfg.Generation,
		"configurationVersion": cfg.ConfigVersion,
		"stageBundleSha256":    coreBundle.StageBundleSha256,
		"deliveryNonce":        coreBundle.DeliveryNonce,
		"outcome":              "applied_local_verified",
		"fileDigests":          coreDigests,
		"systemUntouched":      true,
		"rolledBack":           false,
		"evidenceOrigin":       origin,
	})
	if err != nil || ack7St != 200 {
		return rollbackAndAck(fmt.Sprintf("staged_ack_http_%d", ack7St))
	}
	ackStdSt, _, err := postJSON(client, baseURL+"/api/router-deliveries/"+cfg.DeliveryID+"/standard-ack", token, map[string]any{
		"deviceId":                    cfg.DeviceID,
		"generation":                  cfg.Generation,
		"configurationVersion":        cfg.ConfigVersion,
		"stageBundleSha256":           coreBundle.StageBundleSha256,
		"supplementBundleSha256":      stdBundle.SupplementBundleSha256,
		"orderBindingCommitment":      stdBundle.OrderBindingCommitment,
		"deliveryNonce":               stdBundle.DeliveryNonce,
		"outcome":                     outcome,
		"supplementFileDigests":       stdDigests,
		"bootAutonomousWithoutMac":    bootAuto,
		"protectedPathsUntouched":     true,
		"tailscaleAndNftUntouched":    true,
		"localSecretsPresence":        secrets,
		"pendingLocalSecretFunctions": pendingFns,
		"enabledOwnedServices":        enabledServices,
		"rolledBack":                  false,
		"evidenceOrigin":              origin,
	})
	if err != nil || ackStdSt != 200 {
		return rollbackAndAck(fmt.Sprintf("standard_ack_http_%d", ackStdSt))
	}

	// Clear journal ONLY after pre-commit verification, durable writes, and both ACKs succeeded!
	_ = os.Remove(journalPath)

	// Activate owned live OpenWrt firewall/DHCP/Wi-Fi/cron/PassWall2 strictly AFTER pre-commit UCI barrier & durable ACKs
	// (Kwrt's passwall2 init hooks dhcp.@dnsmasq[0], which must not run before UCI barrier!).
	if liveOpenWrtRoot && cfg.ExecuteOwned {
		if hasSec52 {
			if _, err := os.Stat("/etc/init.d/firewall"); err == nil {
				ctxFw, cancelFw := context.WithTimeout(context.Background(), 15*time.Second)
				_ = exec.CommandContext(ctxFw, "/etc/init.d/firewall", "reload").Run()
				cancelFw()
			}
			if _, err := os.Stat("/etc/init.d/dnsmasq"); err == nil {
				ctxDns, cancelDns := context.WithTimeout(context.Background(), 15*time.Second)
				_ = exec.CommandContext(ctxDns, "/etc/init.d/dnsmasq", "reload").Run()
				cancelDns()
			}
		}
		if wlanReadbackEnabled {
			if wifiBin, err := exec.LookPath("wifi"); err == nil {
				ctxWifi, cancelWifi := context.WithTimeout(context.Background(), 20*time.Second)
				_ = exec.CommandContext(ctxWifi, wifiBin, "reload").Run()
				cancelWifi()
			}
		}
		if seenTargets["/usr/bin/live-oom-protect.sh"] {
			_ = os.MkdirAll("/etc/crontabs", 0o755)
			cronLine := "* * * * * /usr/bin/live-oom-protect.sh >/dev/null 2>&1"
			existingCron, _ := os.ReadFile("/etc/crontabs/root")
			if !strings.Contains(string(existingCron), "/usr/bin/live-oom-protect.sh") {
				newCron := strings.TrimRight(string(existingCron), "\n")
				if newCron != "" {
					newCron += "\n"
				}
				newCron += cronLine + "\n"
				_ = os.WriteFile("/etc/crontabs/root", []byte(newCron), 0o600)
				if _, err := os.Stat("/etc/init.d/cron"); err == nil {
					ctxCr, cancelCr := context.WithTimeout(context.Background(), 10*time.Second)
					_ = exec.CommandContext(ctxCr, "/etc/init.d/cron", "reload").Run()
					cancelCr()
				}
			}
		}
		if passwall2ReadbackActive {
			if _, err := os.Stat("/etc/init.d/passwall2"); err == nil {
				ctxPw, cancelPw := context.WithTimeout(context.Background(), 20*time.Second)
				_ = exec.CommandContext(ctxPw, "/etc/init.d/passwall2", "start").Run()
				cancelPw()
			}
		}
	}

	return map[string]any{
		"ok":                          true,
		"mode":                        "sync-apply",
		"status":                      outcome,
		"activated":                   false,
		"rebootVerifiedByField":       false,
		"bootAutonomousWithoutMac":    bootAuto,
		"bootOwnerService":            bootOwnerRecorded,
		"protectedPathsUntouched":     true,
		"tailscaleAndNftUntouched":    true,
		"generation":                  coreBundle.Generation,
		"orderBindingCommitment":      stdBundle.OrderBindingCommitment,
		"stageBundleSha256":           coreBundle.StageBundleSha256,
		"supplementBundleSha256":      stdBundle.SupplementBundleSha256,
		"enabledOwnedServices":        enabledServices,
		"ownedInterfaces":             ownedInterfaces,
		"ownedSymlinks":               newSymlinks,
		"pendingLocalSecretFunctions": pendingFns,
		"localFeatureLandingEvidence": landingEvidence,
		"netifdReadiness":             netifdReadiness,
		"stagedAckStatus":             ack7St,
		"standardAckStatus":           ackStdSt,
	}, nil
}

// ---- Mode 3: Offline Guarded Boot Owner Recovery (ZERO Mac, ZERO Auth, ZERO Token) ----

func runBootRecover(cfg agentConfig) (map[string]any, error) {
	if err := assertValidTestActuatorDir(cfg.TestActuatorDir); err != nil {
		return nil, err
	}
	root, liveOpenWrtRoot, err := assertTargetRoot(cfg.TargetRoot, cfg.AllowOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	protectedBefore, err := snapshotProtectedState(root)
	if err != nil {
		return nil, err
	}
	defaultRouteBefore, hasDefaultRouteSnap, err := snapshotDefaultRoute(cfg, root, liveOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	stateDir := filepath.Join(root, stateDirRel)
	if _, err := os.Stat(stateDir); errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("boot_state_missing")
	}
	unlock, err := acquireStateLock(stateDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := recoverInterruptedJournal(root, stateDir, liveOpenWrtRoot); err != nil {
		return nil, err
	}

	// Top-level guard FIRST: verify same-gen state, boot-manifest, zero per-service bypass links, and every file SHA256!
	if err := assertNoPerServiceBootSymlinks(root); err != nil {
		return nil, err
	}
	activeRaw, err := readStrictRegularFile(filepath.Join(stateDir, activeGenFilename), false)
	if err != nil {
		return nil, errors.New("boot_state_missing")
	}
	bootRaw, err := readStrictRegularFile(filepath.Join(stateDir, bootManifestFilename), false)
	if err != nil {
		return nil, errors.New("boot_manifest_missing")
	}
	var active activeDurableState
	var boot bootManifestDoc
	if json.Unmarshal(activeRaw, &active) != nil || json.Unmarshal(bootRaw, &boot) != nil {
		return nil, errors.New("boot_state_corrupt")
	}
	if boot.RequiresMacRuntime || boot.RequiresShortLivedPairingToken ||
		boot.Generation != active.Generation ||
		boot.OrderBindingCommitment != active.OrderBindingCommitment {
		return nil, errors.New("boot_manifest_contract_invalid")
	}
	if err := validateRcCommonScript(filepath.Join(root, strings.TrimPrefix(bootOwnerInitPath, "/")), true); err != nil {
		return nil, fmt.Errorf("boot_owner_script_invalid:%w", err)
	}

	keys := make([]string, 0, len(active.OwnedFiles))
	for k := range active.OwnedFiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		meta := active.OwnedFiles[k]
		if _, err := assertNotProtectedTarget(meta.IntendedTargetPath); err != nil {
			return nil, err
		}
		full := filepath.Join(root, strings.TrimPrefix(meta.IntendedTargetPath, "/"))
		disk, err := readStrictRegularFile(full, false)
		if err != nil || sha256Hex(disk) != meta.Sha256 {
			return nil, fmt.Errorf("boot_file_digest_mismatch:%s", k)
		}
		if strings.HasPrefix(meta.IntendedTargetPath, "/etc/init.d/") {
			if err := validateRcCommonScript(full, false); err != nil {
				return nil, fmt.Errorf("boot_init_script_invalid:%s", k)
			}
		}
	}

	// Verify explicit persisted wlan/alert/passwall2/recorder authorization markers (all default OFF).
	persistedWlanAuth := active.WlanAuthorized && boot.WlanAuthorized && readPersistedAuthFlag(stateDir, wlanAuthFilename, wlanAuthExactLine)
	persistedAlertAuth := active.AlertAuthorized && boot.AlertAuthorized && readPersistedAuthFlag(stateDir, alertAuthFilename, alertAuthExactLine)
	persistedPasswall2Auth := active.Passwall2Authorized && boot.Passwall2Authorized && readPersistedAuthFlag(stateDir, passwall2AuthFilename, passwall2AuthExactLine)
	persistedRecAuth := active.RecorderAuthorized && boot.RecorderAuthorized && readPersistedAuthFlag(stateDir, recorderAuthFilename, recorderAuthExactLine)

	secBase := resolveSecretsDir(root, cfg.SecretsDir)
	secrets := inspectLocalSecrets(root, cfg.SecretsDir)
	wlanBootReadbackOK := persistedWlanAuth && validateWlanPsk0600(secBase) && verifyWlanEnabledReadback(root, stateDir, nil)
	passwall2BootReadbackOK := persistedPasswall2Auth && verifyPasswall2SelectedReadback(root, stateDir, nil)
	restoredServices := []string{}
	restoredIfaces := []string{}
	var cakeReport *bootCakeRecoveryReport

	// Data-chain startup order after top-level guard passes:
	// 1) sing-box-live -> 2) explicit ifup wg0/wg_probe/wg1[/lan_live] -> 3) bounded verified CAKE (wg0/wg1 only) -> 4) wg-roam-ctl init + wg-roam -> 5) OOM -> 6) authorized optional services.
	if secrets.WgKeysPresent {
		if hasOwnedTarget(active.OwnedFiles, "/etc/init.d/sing-box-live") {
			if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "sing-box-live", "start", "boot_start_owned_service", nil); err != nil {
				return nil, err
			}
			restoredServices = append(restoredServices, "sing-box-live")
		}
		ifaces := active.OwnedInterfaces
		if len(ifaces) == 0 {
			ifaces = []string{"wg0", "wg_probe", "wg1"}
			if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-reconcile-br-live.sh") {
				ifaces = append(ifaces, "lan_live")
			}
		}
		if ready, _, missing, reason := ensureNetifdInterfacesReady(cfg, root, liveOpenWrtRoot, ifaces); !ready {
			return nil, fmt.Errorf("boot_netifd_interfaces_unready_%s:%s", reason, strings.Join(missing, ","))
		}
		for _, iface := range ifaces {
			if !allowedOwnedInterfaces[iface] {
				return nil, fmt.Errorf("boot_iface_not_allowlisted:%s", iface)
			}
			if err := runOwnedIfaceCtl(cfg, root, liveOpenWrtRoot, "ifup", iface); err != nil {
				return nil, err
			}
			restoredIfaces = append(restoredIfaces, iface)
		}
		if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-cake-owned-ctl.sh") {
			rep, handled := recoverOwnedCakeBoot56(cfg, root, liveOpenWrtRoot, active)
			if handled {
				cakeReport = rep
			} else {
				if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "boot_apply_cake_56", "wg0,wg1", "/usr/local/bin/nsp-cake-owned-ctl.sh", []string{"apply"}, []string{"NSP_CAKE_HOTPLUG_ENABLED=1"}); err != nil {
					return nil, err
				}
			}
		}
		if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/wg-roam-ctl.sh") || hasOwnedTarget(active.OwnedFiles, "/etc/init.d/wg-roam") {
			if err := ensureWgRoamRuntimeDir(cfg, root, liveOpenWrtRoot); err != nil {
				return nil, err
			}
		}
		if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/wg-roam-ctl.sh") {
			if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "boot_init_wg_roam_ctl", "wg0,wg_probe,wg1", "/usr/local/bin/wg-roam-ctl.sh", []string{"init"}, nil); err != nil {
				return nil, err
			}
		}
		if hasOwnedTarget(active.OwnedFiles, "/etc/init.d/wg-roam") {
			if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "wg-roam", "start", "boot_start_owned_service", nil); err != nil {
				return nil, err
			}
			restoredServices = append(restoredServices, "wg-roam")
		}
		if hasOwnedTarget(active.OwnedFiles, "/usr/bin/live-oom-protect.sh") {
			if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "boot_apply_oom_59", "sing-box-live,wg-roam", "/usr/bin/live-oom-protect.sh", []string{"apply"}, []string{"NSP_OOM_GUARD_APPLY=1"}); err != nil {
				return nil, err
			}
		}
		if persistedRecAuth && hasOwnedTarget(active.OwnedFiles, "/etc/init.d/live-rec") {
			recEnv := []string{
				"NSP_LIVE_REC_ENABLED=1",
				"NSP_RECORDER_AUTH_FILE=" + filepath.Join(stateDir, recorderAuthFilename),
			}
			if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "live-rec", "start", "boot_start_owned_service", recEnv); err != nil {
				return nil, err
			}
			restoredServices = append(restoredServices, "live-rec")
		}
		if persistedAlertAuth && secrets.AlertWebhookPresent && validateAlertWebhook0600(secBase) && hasOwnedTarget(active.OwnedFiles, "/etc/init.d/wg-roam-alert") {
			alertEnv := []string{
				"NSP_ALERT_ENABLED=1",
				"NSP_ALERT_AUTH_FILE=" + filepath.Join(stateDir, alertAuthFilename),
				"NSP_ALERT_SECRET_FILE=" + filepath.Join(secBase, "wg-roam-alert.webhook"),
			}
			if err := runRcCommonAction(cfg, root, liveOpenWrtRoot, "wg-roam-alert", "start", "boot_start_owned_service", alertEnv); err != nil {
				return nil, err
			}
			restoredServices = append(restoredServices, "wg-roam-alert")
		}
	}

	if err := verifyImmutableSentinels(root, protectedBefore.Immutable); err != nil {
		return nil, err
	}
	if err := verifyScopedUciConfigs(root, protectedBefore.Uci, nil, true); err != nil {
		return nil, err
	}
	if err := verifyDefaultRouteUnchanged(cfg, root, liveOpenWrtRoot, defaultRouteBefore, hasDefaultRouteSnap); err != nil {
		return nil, err
	}

	pw2GlobalState := "inert_pending_scoped_selection"
	if passwall2BootReadbackOK {
		pw2GlobalState = "selected_shared_lan_verified"
	}

	res := map[string]any{
		"ok":                           true,
		"mode":                         "boot-recover",
		"evidenceScope":                "boot_recover_local_invocation",
		"rebootVerifiedByField":        false,
		"bootAutonomousWithoutMac":     active.BootAutonomousWithoutMac,
		"bootOwnerService":             bootOwnerServiceName,
		"generation":                   active.Generation,
		"orderBindingCommitment":       active.OrderBindingCommitment,
		"restoredServices":             restoredServices,
		"restoredInterfaces":           restoredIfaces,
		"passwall2GlobalState":         pw2GlobalState,
		"wlanAuthorizedPersisted":      persistedWlanAuth,
		"wlanReadbackEnabled":          wlanBootReadbackOK,
		"alertAuthorizedPersisted":     persistedAlertAuth,
		"passwall2AuthorizedPersisted": persistedPasswall2Auth,
		"passwall2ReadbackActive":      passwall2BootReadbackOK,
		"recorderAuthorizedPersisted":  persistedRecAuth,
		"protectedPathsUntouched":      true,
		"activated":                    false,
	}
	if cakeReport != nil {
		res["cakeRecovery"] = cakeReport
		if cakeReport.OverallStatus == "partial" {
			res["ok"] = false
			res["errorCode"] = "boot_cake_56_partial"
		} else if cakeReport.OverallStatus == "failed" {
			res["ok"] = false
			res["errorCode"] = "boot_cake_56_failed"
		}
	}
	return res, nil
}

// ---- Mode 4: Exact Owned-Only Rollback ----

func runRollback(cfg agentConfig) (map[string]any, error) {
	if !hex64Re.MatchString(cfg.ExpectedCommitment) {
		return nil, errors.New("expected_commitment_required")
	}
	if err := assertValidTestActuatorDir(cfg.TestActuatorDir); err != nil {
		return nil, err
	}
	root, liveOpenWrtRoot, err := assertTargetRoot(cfg.TargetRoot, cfg.AllowOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	protectedBefore, err := snapshotProtectedState(root)
	if err != nil {
		return nil, err
	}
	if err := assertNoUncommittedUciChanges(cfg, root, liveOpenWrtRoot); err != nil {
		return nil, err
	}
	defaultRouteBefore, hasDefaultRouteSnap, err := snapshotDefaultRoute(cfg, root, liveOpenWrtRoot)
	if err != nil {
		return nil, err
	}
	stateDir := filepath.Join(root, stateDirRel)
	if _, err := os.Stat(stateDir); errors.Is(err, os.ErrNotExist) {
		return map[string]any{"ok": true, "mode": "rollback", "status": "noop_not_applied", "protectedPathsUntouched": true}, nil
	}
	unlock, err := acquireStateLock(stateDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	activeRaw, err := readStrictRegularFile(filepath.Join(stateDir, activeGenFilename), false)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"ok": true, "mode": "rollback", "status": "noop_not_applied", "protectedPathsUntouched": true}, nil
	}
	if err != nil {
		return nil, err
	}
	var active activeDurableState
	if json.Unmarshal(activeRaw, &active) != nil {
		return nil, errors.New("active_state_corrupt")
	}
	if active.OrderBindingCommitment != cfg.ExpectedCommitment {
		return nil, errors.New("rollback_commitment_mismatch")
	}

	targets := make([]string, 0, len(active.OwnedFiles))
	verifiedContentByTarget := make(map[string][]byte, len(active.OwnedFiles))
	applicableRollbackUci := map[string]bool{}
	for _, meta := range active.OwnedFiles {
		if _, err := assertNotProtectedTarget(meta.IntendedTargetPath); err != nil {
			return nil, err
		}
		disk, err := readStrictRegularFile(filepath.Join(root, strings.TrimPrefix(meta.IntendedTargetPath, "/")), false)
		if err != nil || sha256Hex(disk) != meta.Sha256 {
			return nil, errors.New("rollback_ownership_unproven")
		}
		targets = append(targets, meta.IntendedTargetPath)
		verifiedContentByTarget[meta.IntendedTargetPath] = disk
		if _, isUciScript := knownUciSectionsByScript[meta.IntendedTargetPath]; isUciScript {
			applicableRollbackUci[meta.IntendedTargetPath] = true
		}
	}
	uciAllowlist, err := extractVerifiedUciAllowlist(verifiedContentByTarget, applicableRollbackUci)
	if err != nil {
		return nil, err
	}

	// Reverse data-chain order: stop alert/rec/wg-roam -> restore OOM -> rollback CAKE -> ifdown owned ifaces -> stop sing-box-live -> rollback UCI -> disable guarded boot owner.
	for _, svc := range []string{"wg-roam-alert", "live-rec", "wg-roam"} {
		if hasOwnedTarget(active.OwnedFiles, "/etc/init.d/"+svc) {
			_ = runRcCommonAction(cfg, root, liveOpenWrtRoot, svc, "stop", "stop_owned_service", nil)
		}
	}
	if hasOwnedTarget(active.OwnedFiles, "/usr/bin/live-oom-protect.sh") {
		_ = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "restore_oom_59", "sing-box-live,wg-roam", "/usr/bin/live-oom-protect.sh", []string{"restore"}, []string{"NSP_OOM_GUARD_APPLY=1"})
	}
	if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-cake-owned-ctl.sh") {
		_ = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_cake_56", "wg0,wg1", "/usr/local/bin/nsp-cake-owned-ctl.sh", []string{"rollback"}, nil)
	}
	for i := len(active.OwnedInterfaces) - 1; i >= 0; i-- {
		iface := active.OwnedInterfaces[i]
		if allowedOwnedInterfaces[iface] {
			_ = runOwnedIfaceCtl(cfg, root, liveOpenWrtRoot, "ifdown", iface)
		}
	}
	if hasOwnedTarget(active.OwnedFiles, "/etc/init.d/sing-box-live") {
		_ = runRcCommonAction(cfg, root, liveOpenWrtRoot, "sing-box-live", "stop", "stop_owned_service", nil)
	}
	expectedUciAfterRb := make(map[string]uciPackageDoc, len(protectedBefore.Uci))
	for k, v := range protectedBefore.Uci {
		expectedUciAfterRb[k] = v
	}
	uciNetworkRolledBack := false
	if active.Passwall2Authorized && active.Passwall2SnapshotDir != "" && hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh") {
		snapOrigDoc, snapErr := readVerifiedPasswall2SnapshotOrigDoc(active.Passwall2SnapshotDir, stateDir)
		if snapErr != nil {
			return nil, snapErr
		}
		expectedUciAfterRb["passwall2"] = snapOrigDoc
		if err := verifyScopedUciConfigsWithPasswall2(root, expectedUciAfterRb, uciAllowlist, false, true); err != nil {
			return nil, fmt.Errorf("passwall2_snapshot_drift:%w", err)
		}
		if err := runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_passwall2_58", active.Passwall2SnapshotDir, "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh", []string{"rollback", active.Passwall2SnapshotDir}, passwall2HelperEnv(root, stateDir, liveOpenWrtRoot, false)); err != nil {
			return nil, err
		}
		_ = os.RemoveAll(active.Passwall2SnapshotDir)
	}
	if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-reconcile-passwall2-daily.sh") {
		_ = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_uci_58", "nsp_pw_shunt_inert", "/usr/local/bin/nsp-reconcile-passwall2-daily.sh", []string{"rollback"}, []string{"NSP_PASSWALL2_DAILY_APPLY=1"})
	}
	if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-reconcile-br-live.sh") {
		_ = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_uci_52", "br-live,lan_live,radio1", "/usr/local/bin/nsp-reconcile-br-live.sh", []string{"rollback"}, []string{"NSP_MASTER_FRESH_DEVICE_APPLY=1"})
		uciNetworkRolledBack = true
	}
	if hasOwnedTarget(active.OwnedFiles, "/usr/local/bin/nsp-reconcile-wg-interfaces.sh") {
		_ = runOwnedScriptAction(cfg, root, liveOpenWrtRoot, "rollback_uci_51", "wg0,wg_probe,wg1,table100", "/usr/local/bin/nsp-reconcile-wg-interfaces.sh", []string{"rollback"}, []string{"NSP_MASTER_APPLY_EXPLICIT=1"})
		uciNetworkRolledBack = true
	}
	if uciNetworkRolledBack {
		_ = triggerNetifdReloadOnly(cfg, root, liveOpenWrtRoot)
	}
	if active.BootOwnerService == bootOwnerServiceName {
		if _, err := os.Stat(filepath.Join(stateDir, prevGenFilename)); errors.Is(err, os.ErrNotExist) {
			_ = runRcCommonAction(cfg, root, liveOpenWrtRoot, bootOwnerServiceName, "disable", "disable_boot_owner", nil)
		}
	}

	restored, ok := restorePrevBackup(root, stateDir, liveOpenWrtRoot, targets, active.OwnedSymlinks)
	if !ok {
		return nil, errors.New("rollback_restore_failed")
	}
	if err := verifyImmutableSentinels(root, protectedBefore.Immutable); err != nil {
		return nil, err
	}
	if err := verifyScopedUciConfigs(root, expectedUciAfterRb, uciAllowlist, false); err != nil {
		return nil, err
	}
	if err := assertNoUncommittedUciChanges(cfg, root, liveOpenWrtRoot); err != nil {
		return nil, err
	}
	if err := verifyDefaultRouteUnchanged(cfg, root, liveOpenWrtRoot, defaultRouteBefore, hasDefaultRouteSnap); err != nil {
		return nil, err
	}
	status := "rolled_back_clean_owned_only"
	var restoredGen any = nil
	if restored != nil {
		status = "rolled_back_to_previous_generation"
		restoredGen = restored.Generation
	}
	return map[string]any{
		"ok":                      true,
		"mode":                    "rollback",
		"status":                  status,
		"restoredGeneration":      restoredGen,
		"removedFileCount":        len(targets),
		"protectedPathsUntouched": true,
		"preservedForeignFiles":   true,
	}, nil
}

func resolveWarehouseOrderAssignment(cfg agentConfig) (agentConfig, error) {
	if strings.TrimSpace(cfg.DeviceID) == "" {
		return cfg, errors.New("device_id_invalid")
	}
	token, err := readStrictTokenFile(cfg.TokenFile)
	if err != nil {
		return cfg, err
	}
	client, err := buildHTTPClient(cfg.AuthURL, cfg.ConnectIP, cfg.CACertPath, cfg.LeafPin, cfg.AllowLoopbackHTTP, cfg.AllowPublicWebPKI)
	if err != nil {
		return cfg, err
	}
	baseURL := strings.TrimRight(cfg.AuthURL, "/")
	resolveBody := map[string]any{"deviceId": strings.TrimSpace(cfg.DeviceID)}
	if tsIP := detectLocalTailscaleIPv4(); tsIP != "" {
		resolveBody["tailscaleIp"] = tsIP
	}
	st, raw, err := postJSONIdempotentRetry(
		client,
		baseURL+"/api/router-deliveries/resolve-assignment",
		token,
		resolveBody,
		2,
	)
	if err != nil || st != 200 {
		return cfg, fmt.Errorf("resolve_assignment_http_%d", st)
	}
	var resp struct {
		Assigned             bool   `json:"assigned"`
		DeviceID             string `json:"deviceId"`
		DeliveryID           string `json:"deliveryId"`
		Generation           int    `json:"generation"`
		ConfigurationVersion string `json:"configurationVersion"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return cfg, errors.New("resolve_assignment_json_invalid")
	}
	if !resp.Assigned {
		return cfg, errors.New("order_assignment_pending")
	}
	if !uuidRe.MatchString(resp.DeliveryID) || !hex64Re.MatchString(resp.ConfigurationVersion) || resp.Generation < 1 {
		return cfg, errors.New("resolve_assignment_scope_invalid")
	}
	if uuidRe.MatchString(strings.TrimSpace(resp.DeviceID)) {
		cfg.DeviceID = strings.TrimSpace(resp.DeviceID)
	}
	cfg.DeliveryID = resp.DeliveryID
	cfg.Generation = resp.Generation
	cfg.ConfigVersion = resp.ConfigurationVersion
	return cfg, nil
}

func runAutoEnroll(cfg agentConfig) (map[string]any, error) {
	resolvedFromInventory := false
	if strings.TrimSpace(cfg.DeliveryID) == "" || strings.TrimSpace(cfg.ConfigVersion) == "" {
		nextCfg, rErr := resolveWarehouseOrderAssignment(cfg)
		if rErr != nil {
			return nil, rErr
		}
		cfg = nextCfg
		resolvedFromInventory = true
	}
	claimRan := false
	claimSkipped := false
	if cfg.TargetRoot != "" {
		if root, _, err := assertTargetRoot(cfg.TargetRoot, cfg.AllowOpenWrtRoot); err == nil {
			chalPath := filepath.Join(root, ".nsp-standard-state", "claim-trial-challenges.json")
			if raw, rErr := readStrictRegularFile(chalPath, true); rErr == nil {
				var saved struct {
					DeliveryID           string `json:"deliveryId"`
					DeviceID             string `json:"deviceId"`
					Generation           int    `json:"generation"`
					ConfigurationVersion string `json:"configurationVersion"`
				}
				if json.Unmarshal(raw, &saved) == nil &&
					saved.DeliveryID == cfg.DeliveryID &&
					saved.DeviceID == cfg.DeviceID &&
					saved.Generation == cfg.Generation &&
					saved.ConfigurationVersion == cfg.ConfigVersion {
					claimSkipped = true
				}
			}
		}
	}
	var claimRes map[string]any
	if !claimSkipped {
		res, err := runClaimAndPoP(cfg)
		if err != nil {
			// If order was already paired on Auth (HTTP 403/409), proceed idempotently to sync-apply.
			if !strings.Contains(err.Error(), "claim_failed_http_403") && !strings.Contains(err.Error(), "claim_failed_http_409") {
				return nil, err
			}
			claimSkipped = true
		} else {
			claimRan = true
			claimRes = res
		}
	}
	var syncRes map[string]any
	var syncErr error
	for attempt := 0; attempt < 6; attempt++ {
		syncRes, syncErr = runSyncApply(cfg)
		if syncErr == nil {
			break
		}
		errMsg := syncErr.Error()
		if attempt < 5 && (strings.Contains(errMsg, "fetch_staged_bundle_http_409") || strings.Contains(errMsg, "fetch_standard_bundle_http_409")) {
			time.Sleep(1500 * time.Millisecond)
			continue
		}
		return nil, syncErr
	}
	workerStarted := false
	if cfg.TargetRoot == "/" && cfg.AllowOpenWrtRoot && cfg.ExecuteOwned && runtime.GOOS == "linux" {
		if _, wErr := os.Stat("/etc/nsp-speedtest/worker.json"); wErr == nil {
			if _, iErr := os.Stat("/etc/init.d/nsp-speedtest"); iErr == nil {
				ctxW, cancelW := context.WithTimeout(context.Background(), 15*time.Second)
				_ = exec.CommandContext(ctxW, "/etc/init.d/nsp-speedtest", "stop").Run()
				for w := 0; w < 8; w++ {
					if exec.CommandContext(ctxW, "pidof", "nsp-speedtest-worker").Run() != nil {
						break
					}
					time.Sleep(500 * time.Millisecond)
				}
				if exec.CommandContext(ctxW, "/etc/init.d/nsp-speedtest", "start").Run() == nil {
					workerStarted = true
				}
				cancelW()
			}
		}
	}
	out := map[string]any{
		"ok":                    syncRes["ok"],
		"mode":                  "auto-enroll",
		"resolvedFromInventory": resolvedFromInventory,
		"deliveryId":            cfg.DeliveryID,
		"generation":            cfg.Generation,
		"claimRan":              claimRan,
		"claimSkipped":          claimSkipped,
		"workerStarted":         workerStarted,
		"sync":                  syncRes,
	}
	if claimRes != nil {
		out["claim"] = claimRes
	}
	return out, nil
}

func executeAgent(cfg agentConfig) (map[string]any, error) {
	switch cfg.Mode {
	case "claim-pop":
		return runClaimAndPoP(cfg)
	case "sync-apply":
		return runSyncApply(cfg)
	case "auto-enroll":
		return runAutoEnroll(cfg)
	case "boot-recover":
		return runBootRecover(cfg)
	case "rollback":
		return runRollback(cfg)
	default:
		return nil, errors.New("mode_invalid")
	}
}

func main() {
	var cfg agentConfig
	flag.StringVar(&cfg.Mode, "mode", "", "mode: claim-pop | sync-apply | auto-enroll | boot-recover | rollback")
	flag.StringVar(&cfg.AuthURL, "auth-url", "", "Auth base URL (HTTPS required outside loopback test)")
	flag.StringVar(&cfg.ConnectIP, "connect-ip", "", "optional pinned direct IPv4 dial target")
	flag.StringVar(&cfg.CACertPath, "ca-cert", "", "pinned CA PEM file path")
	flag.StringVar(&cfg.LeafPin, "leaf-pin", "", "pinned leaf SPKI sha256//... pin")
	flag.BoolVar(&cfg.AllowLoopbackHTTP, "allow-loopback-http", false, "local 127.0.0.1 unit/smoke test only")
	flag.BoolVar(&cfg.AllowPublicWebPKI, "allow-public-webpki", false, "validate public HTTPS server via system WebPKI root store (TLS 1.3)")
	flag.StringVar(&cfg.DeliveryID, "delivery-id", "", "order delivery UUID")
	flag.StringVar(&cfg.DeviceID, "device-id", "", "paired device UUID")
	flag.IntVar(&cfg.Generation, "generation", 0, "order generation")
	flag.StringVar(&cfg.ConfigVersion, "config-version", "", "order 64-hex configurationVersion")
	flag.StringVar(&cfg.TokenFile, "token-file", "", "0600 device token file path")
	flag.StringVar(&cfg.TargetRoot, "target-root", "", "isolated 0700 test root (or / with -allow-openwrt-root on Linux OpenWrt)")
	flag.StringVar(&cfg.SecretsDir, "secrets-dir", "", "optional local 0700 secrets dir override")
	flag.BoolVar(&cfg.AllowOpenWrtRoot, "allow-openwrt-root", false, "explicitly permit / ONLY on Linux OpenWrt")
	flag.BoolVar(&cfg.ExecuteOwned, "execute-owned", false, "execute compiled-in fixed owned scripts/services on Linux OpenWrt (default false)")
	flag.BoolVar(&cfg.AuthorizeWlanEnable, "authorize-wlan-enable", false, "explicit persisted opt-in to enable dual 5G WLAN SSIDs when valid local 0600 PSK file exists (default false)")
	flag.BoolVar(&cfg.AuthorizeAlert, "authorize-alert", false, "explicit persisted opt-in to enable wg-roam-alert when local 0600 webhook exists (default false)")
	flag.BoolVar(&cfg.AuthorizePasswall2, "authorize-passwall2", false, "explicit persisted opt-in to apply verified shared-LAN PassWall2 selection when opt-in helper is bundled (default false)")
	flag.BoolVar(&cfg.AuthorizeRecorder, "authorize-recorder", false, "explicit persisted opt-in to enable live-rec (default false)")
	flag.StringVar(&cfg.TestActuatorDir, "test-actuator-dir", "", "isolated 0700 test-double bin dir (non-live test roots only)")
	flag.StringVar(&cfg.CommandLogFile, "command-log-file", "", "optional local test log path recording fixed actions")
	flag.StringVar(&cfg.ExpectedCommitment, "expected-commitment", "", "exact 64-hex orderBindingCommitment required for rollback")
	flag.StringVar(&cfg.InjectFault, "inject-fault", "", "local test fault injection only: after_publish | during_exec")
	flag.Parse()

	res, err := executeAgent(cfg)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"ok": false, "mode": cfg.Mode, "errorCode": err.Error()})
		fmt.Println(string(out))
		os.Exit(2)
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
	if okVal, ok := res["ok"].(bool); ok && !okVal {
		os.Exit(2)
	}
}
