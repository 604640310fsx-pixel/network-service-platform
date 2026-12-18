package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mustMkPrivateTempDir(t *testing.T, prefix string) string {
	t.Helper()
	raw, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	realPath, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatalf("evalsymlinks: %v", err)
	}
	if err := os.Chmod(realPath, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(realPath) })
	return realPath
}

func makePinnedTLSServer(t *testing.T, handler http.Handler) (srv *httptest.Server, caPath, spkiPin string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nsp-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    now,
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)
	pinSum := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	spkiPin = "sha256//" + base64.StdEncoding.EncodeToString(pinSum[:])

	caDir := mustMkPrivateTempDir(t, "nsp-go-ca-")
	caPath = filepath.Join(caDir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	srv = httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, caPath, spkiPin
}

// Installs realistic POSIX OpenWrt rc.common + ifup/ifdown/ip test doubles inside isolated 0700 test dirs.
// Verifies actual rc.common execution, executable bit, real S94/K12 symlinks, procd instance starts,
// explicit auto=0 ifup/ifdown ordering, and protected main default route preservation!
func setupOpenWrtTestDoubles(t *testing.T, targetRoot string) (actuatorDir, rcEventsLog, procdStateDir, defaultRouteFile string) {
	t.Helper()
	actuatorDir = mustMkPrivateTempDir(t, "nsp-go-act-")
	rcEventsLog = filepath.Join(actuatorDir, "rc-events.log")
	procdStateDir = filepath.Join(actuatorDir, "procd-state")
	if err := os.MkdirAll(procdStateDir, 0o700); err != nil {
		t.Fatalf("mkdir procd state: %v", err)
	}
	defaultRouteFile = filepath.Join(actuatorDir, "default-route.txt")
	if err := os.WriteFile(defaultRouteFile, []byte("default via 192.0.2.1 dev eth1 proto static\n"), 0o600); err != nil {
		t.Fatalf("write default route: %v", err)
	}

	// Real POSIX rc.common test double: enforces executable bit, parses START/STOP/USE_PROCD,
	// creates/removes real S<START><name>/K<STOP><name> symlinks in $IPKG_INSTROOT/etc/rc.d,
	// and executes start_service()/stop_service() recording procd_open_instance calls!
	rcCommonScript := `#!/bin/sh
INIT_SCRIPT="${1:-}"
ACTION="${2:-}"
[ -n "$INIT_SCRIPT" ] && [ -x "$INIT_SCRIPT" ] || { echo "rc.common: script not executable: $INIT_SCRIPT" >&2; exit 126; }
ROOT="${IPKG_INSTROOT:?missing IPKG_INSTROOT}"
NAME=$(basename "$INIT_SCRIPT")
START=""
STOP=""
USE_PROCD=0
_CUR_INST=""
procd_open_instance() { _CUR_INST="${1:-default}"; echo "procd_start $NAME $_CUR_INST" >> "` + rcEventsLog + `"; printf '%s\n' "$_CUR_INST" >> "` + procdStateDir + `/$NAME.running"; }
procd_set_param() { if [ "${1:-}" = "env" ]; then shift; echo "procd_env $NAME $*" >> "` + rcEventsLog + `"; fi; }
procd_close_instance() { _CUR_INST=""; }
start_service() { :; }
stop_service() { :; }
. "$INIT_SCRIPT"
case "$ACTION" in
	enable)
		mkdir -m 0700 -p "$ROOT/etc/rc.d"
		if [ -n "$START" ]; then ln -sf "../init.d/$NAME" "$ROOT/etc/rc.d/S${START}${NAME}"; fi
		if [ -n "$STOP" ]; then ln -sf "../init.d/$NAME" "$ROOT/etc/rc.d/K${STOP}${NAME}"; fi
		echo "rc_enable $NAME S${START}${NAME}" >> "` + rcEventsLog + `"
		;;
	disable)
		if [ -n "$START" ]; then rm -f "$ROOT/etc/rc.d/S${START}${NAME}"; fi
		if [ -n "$STOP" ]; then rm -f "$ROOT/etc/rc.d/K${STOP}${NAME}"; fi
		echo "rc_disable $NAME" >> "` + rcEventsLog + `"
		;;
	start)
		echo "rc_start $NAME" >> "` + rcEventsLog + `"
		start_service
		;;
	stop)
		echo "rc_stop $NAME" >> "` + rcEventsLog + `"
		stop_service
		rm -f "` + procdStateDir + `/$NAME.running"
		;;
	*)
		echo "unsupported rc action: $ACTION" >&2
		exit 2
		;;
esac
`
	if err := os.MkdirAll(filepath.Join(targetRoot, "etc/init.d"), 0o700); err != nil {
		t.Fatalf("mkdir etc/init.d: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(targetRoot, "etc/rc.d"), 0o700); err != nil {
		t.Fatalf("mkdir etc/rc.d: %v", err)
	}
	if err := os.WriteFile(filepath.Join(targetRoot, "etc/rc.common"), []byte(rcCommonScript), 0o700); err != nil {
		t.Fatalf("write rc.common: %v", err)
	}

	// Install owned guarded boot owner script into targetRoot/etc/init.d/nsp-xr30-standard.
	bootOwnerBody := `#!/bin/sh /etc/rc.common
# NSP_OWNED_BOOT_OWNER=xr30-standard-v1
START=94
STOP=12
USE_PROCD=1
start_service() {
	procd_open_instance nsp_standard_boot
	procd_set_param command /usr/local/bin/xr30-standard-agent -mode boot-recover
	procd_close_instance
}
`
	if err := os.WriteFile(filepath.Join(targetRoot, "etc/init.d/nsp-xr30-standard"), []byte(bootOwnerBody), 0o700); err != nil {
		t.Fatalf("write boot owner: %v", err)
	}

	// Pre-populate a preexisting protected Tailscale boot symlink that MUST survive untouched!
	if err := os.Symlink("../init.d/tailscale", filepath.Join(targetRoot, "etc/rc.d/S99tailscale")); err != nil {
		t.Fatalf("write S99tailscale: %v", err)
	}

	// Test doubles for ifup, ifdown, ip.
	ifupScript := "#!/bin/sh\necho \"ifup $1\" >> \"" + rcEventsLog + "\"\n"
	ifdownScript := "#!/bin/sh\necho \"ifdown $1\" >> \"" + rcEventsLog + "\"\n"
	ipScript := "#!/bin/sh\ncat \"" + defaultRouteFile + "\"\n"
	for name, body := range map[string]string{"ifup": ifupScript, "ifdown": ifdownScript, "ip": ipScript} {
		if err := os.WriteFile(filepath.Join(actuatorDir, name), []byte(body), 0o700); err != nil {
			t.Fatalf("write %s double: %v", name, err)
		}
	}
	return actuatorDir, rcEventsLog, procdStateDir, defaultRouteFile
}

func makeBundlePair(
	deliveryID, deviceID string,
	generation int,
	cfgVersion, masterSha, orderCommit, coreNonce, stdNonce, liveContentMarker string,
) (coreDeliveryBundle, stdDeliveryBundle) {
	tBool := true
	fBool := false
	overlaySha := sha256Hex([]byte("overlay-" + liveContentMarker))

	singBoxInit := "#!/bin/sh /etc/rc.common\n# " + liveContentMarker + "\nSTART=95\nUSE_PROCD=1\nstart_service() {\n\tprocd_open_instance tunnel\n\tprocd_close_instance\n}\n"
	wgRoamInit := "#!/bin/sh /etc/rc.common\n# " + liveContentMarker + "\nSTART=99\nSTOP=10\nUSE_PROCD=1\nstart_service() {\n\tprocd_open_instance probe\n\tprocd_close_instance\n\tprocd_open_instance main\n\tprocd_close_instance\n}\n"
	alertInit := "#!/bin/sh /etc/rc.common\n# " + liveContentMarker + "\nSTART=99\nSTOP=10\nUSE_PROCD=1\nstart_service() {\n\tlocal secret_file=\"${NSP_ALERT_SECRET_FILE:-/etc/nsp-secrets/wg-roam-alert.webhook}\"\n\tlocal auth_file=\"${NSP_ALERT_AUTH_FILE:-/.nsp-standard-state/alert.authorized}\"\n\t[ \"${NSP_ALERT_ENABLED:-0}\" = \"1\" ] || return 0\n\t[ -f \"$auth_file\" ] && [ ! -L \"$auth_file\" ] && [ \"$(tr -d '\\r\\n' < \"$auth_file\" 2>/dev/null)\" = \"NSP_ALERT_AUTHORIZED=1\" ] || return 0\n\t[ -f \"$secret_file\" ] && [ ! -L \"$secret_file\" ] || return 0\n\tprocd_open_instance alert\n\tprocd_set_param env NSP_ALERT_ENABLED=1 \"NSP_ALERT_SECRET_FILE=$secret_file\"\n\tprocd_close_instance\n}\n"
	recInit := "#!/bin/sh /etc/rc.common\n# " + liveContentMarker + "\nSTART=99\nSTOP=10\nUSE_PROCD=1\nstart_service() {\n\tlocal auth_file=\"${NSP_RECORDER_AUTH_FILE:-/.nsp-standard-state/recorder.authorized}\"\n\t[ \"${NSP_LIVE_REC_ENABLED:-0}\" = \"1\" ] || return 0\n\t[ -f \"$auth_file\" ] && [ ! -L \"$auth_file\" ] && [ \"$(tr -d '\\r\\n' < \"$auth_file\" 2>/dev/null)\" = \"NSP_RECORDER_AUTHORIZED=1\" ] || return 0\n\tprocd_open_instance main\n\tprocd_close_instance\n}\n"

	coreSpecs := []struct {
		rel, mode, syntax, content string
	}{
		{"xray-live/live-tunnel.json", "0600", "json", `{"marker":"` + liveContentMarker + `"}` + "\n"},
		{"init.d/sing-box-live", "0700", "sh", singBoxInit},
		{"bin/wg-roam-ctl.sh", "0700", "sh", "#!/bin/sh\n# ctl " + liveContentMarker + "\nexit 0\n"},
		{"bin/wg-roam.sh", "0700", "sh", "#!/bin/sh\n# wd " + liveContentMarker + "\nexit 0\n"},
		{"init.d/wg-roam", "0700", "sh", wgRoamInit},
		{"wireguard/peers-public.json", "0600", "json", `{"devicePrivateKeysIncluded":false,"marker":"` + liveContentMarker + `"}` + "\n"},
	}
	var coreFiles []coreBundleFile
	var manifestEntries []map[string]string
	for _, s := range coreSpecs {
		h := sha256Hex([]byte(s.content))
		coreFiles = append(coreFiles, coreBundleFile{RelativePath: s.rel, Mode: s.mode, Syntax: s.syntax, Content: s.content, Sha256: h})
		manifestEntries = append(manifestEntries, map[string]string{"relativePath": s.rel, "mode": s.mode, "sha256": h})
	}
	stageSha := sha256Hex([]byte("stage-bundle-" + liveContentMarker))
	stageManifestObj := map[string]any{
		"kind":                      coreStageManifestKind,
		"stagedOnly":                true,
		"activated":                 false,
		"devicePrivateKeysIncluded": false,
		"masterSha256":              masterSha,
		"overlaySha256":             overlaySha,
		"stageBundleSha256":         stageSha,
		"scope": map[string]any{
			"deliveryId":           deliveryID,
			"deviceId":             deviceID,
			"generation":           generation,
			"configurationVersion": cfgVersion,
		},
		"files": manifestEntries,
	}
	stageManifestBytes, _ := json.Marshal(stageManifestObj)
	coreFiles = append(coreFiles, coreBundleFile{
		RelativePath: coreStageManifestPath, Mode: "0600", Syntax: "json",
		Content: string(stageManifestBytes), Sha256: sha256Hex(stageManifestBytes),
	})

	core := coreDeliveryBundle{
		Kind:                                coreBundleKind,
		SchemaVersion:                       1,
		DeliveryID:                          deliveryID,
		DeviceID:                            deviceID,
		Generation:                          generation,
		ConfigurationVersion:                cfgVersion,
		MasterSha256:                        masterSha,
		OverlaySha256:                       overlaySha,
		StageBundleSha256:                   stageSha,
		DeliveryNonce:                       coreNonce,
		DevicePrivateKeysIncluded:           &fBool,
		IndependentSixRequiredForActivation: &tBool,
		Files:                               coreFiles,
	}

	suppSpecs := []struct {
		sec, rel, target, mode, syntax, content string
	}{
		{"5.1", "master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh", "/usr/local/bin/nsp-reconcile-wg-interfaces.sh", "0700", "sh", "#!/bin/sh\n# 5.1 " + liveContentMarker + "\nexit 0\n"},
		{"5.2", "master-supplement/5.2-live-wlan/reconcile-br-live.sh", "/usr/local/bin/nsp-reconcile-br-live.sh", "0700", "sh", "#!/bin/sh\n# 5.2 " + liveContentMarker + "\nexit 0\n"},
		{"5.6", "master-supplement/5.6-cake/cake-owned-ctl.sh", "/usr/local/bin/nsp-cake-owned-ctl.sh", "0700", "sh", "#!/bin/sh\n# 5.6 " + liveContentMarker + "\nexit 0\n"},
		{"5.7", "master-supplement/5.7-alert/wg-roam-alert.sh", "/usr/bin/wg-roam-alert.sh", "0700", "sh", "#!/bin/sh\n# 5.7 " + liveContentMarker + "\nexit 0\n"},
		{"5.7", "master-supplement/5.7-alert/init.d-wg-roam-alert", "/etc/init.d/wg-roam-alert", "0700", "sh", alertInit},
		{"5.8", "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh", "/usr/local/bin/nsp-reconcile-passwall2-daily.sh", "0700", "sh", "#!/bin/sh\n# 5.8 " + liveContentMarker + "\nexit 0\n"},
		{"5.9", "master-supplement/5.9-sysctl-oom/99-nsp-live-rmem.conf", "/etc/sysctl.d/99-nsp-live-rmem.conf", "0600", "conf", "net.core.rmem_max=4194304\n"},
		{"5.9", "master-supplement/5.9-sysctl-oom/live-oom-protect.sh", "/usr/bin/live-oom-protect.sh", "0700", "sh", "#!/bin/sh\n# 5.9 " + liveContentMarker + "\nexit 0\n"},
		{"5.10", "master-supplement/5.10-observability/live-rec-report", "/usr/bin/live-rec-report", "0700", "sh", "#!/bin/sh\n# 5.10 " + liveContentMarker + "\nexit 0\n"},
		{"5.10", "master-supplement/5.10-observability/init.d-live-rec", "/etc/init.d/live-rec", "0700", "sh", recInit},
	}
	var stdFiles []stdBundleFile
	var suppManifestFiles []map[string]string
	for _, s := range suppSpecs {
		h := sha256Hex([]byte(s.content))
		stdFiles = append(stdFiles, stdBundleFile{
			Section: s.sec, RelativePath: s.rel, IntendedTargetPath: s.target,
			Mode: s.mode, Syntax: s.syntax, Content: s.content, Sha256: h,
		})
		suppManifestFiles = append(suppManifestFiles, map[string]string{"relativePath": s.rel, "sha256": h})
	}
	suppSha := sha256Hex([]byte("supp-bundle-" + liveContentMarker))
	suppManifestObj := map[string]any{
		"kind":                   stdSupplementKind,
		"orderBindingCommitment": orderCommit,
		"supplementBundleSha256": suppSha,
		"masterProvenance":       map[string]string{"masterSha256": masterSha},
		"files":                  suppManifestFiles,
	}
	suppManifestBytes, _ := json.Marshal(suppManifestObj)
	stdFiles = append(stdFiles, stdBundleFile{
		Section: "5.10", RelativePath: stdSupplementManifest, IntendedTargetPath: "/etc/nsp-master/supplement-manifest.json",
		Mode: "0600", Syntax: "json", Content: string(suppManifestBytes), Sha256: sha256Hex(suppManifestBytes),
	})

	std := stdDeliveryBundle{
		Kind:                                stdBundleKind,
		SchemaVersion:                       1,
		DeliveryID:                          deliveryID,
		DeviceID:                            deviceID,
		Generation:                          generation,
		ConfigurationVersion:                cfgVersion,
		MasterSha256:                        masterSha,
		StageBundleSha256:                   stageSha,
		SupplementBundleSha256:              suppSha,
		OrderBindingCommitment:              orderCommit,
		DeliveryNonce:                       stdNonce,
		StagedOnly:                          &tBool,
		Activated:                           &fBool,
		DevicePrivateKeysIncluded:           &fBool,
		IndependentSixRequiredForActivation: &tBool,
		Files:                               stdFiles,
	}
	return core, std
}

func TestNativeGoXR30StandardAgentLifecycleAndRcCommonActuators(t *testing.T) {
	const (
		deliveryID = "11111111-1111-4111-8111-111111111111"
		deviceID   = "22222222-2222-4222-8222-222222222222"
	)
	cfgVer := sha256Hex([]byte("cfg-ver-1"))
	masterSha := sha256Hex([]byte("master-sha-1"))
	orderCommit1 := sha256Hex([]byte("order-commit-gen-1"))
	orderCommit2 := sha256Hex([]byte("order-commit-gen-2"))
	tokenRaw := sha256Hex([]byte("synthetic-device-token"))
	challenge := sha256Hex([]byte("fresh-claim-challenge"))
	claimContent := `{"executionAllowed":false,"generation":1}`

	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("srv x25519: %v", err)
	}
	srvPubB64 := base64.StdEncoding.EncodeToString(srvPriv.PublicKey().Bytes())

	activeGenToServe := 1
	var lastPreflightOK bool
	var lastStagedAck map[string]any
	var lastStdAck map[string]any
	var badTargetInject bool

	mux := http.NewServeMux()
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/claim", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tokenRaw {
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"deviceId":             deviceID,
			"deliveryId":           deliveryID,
			"generation":           1,
			"configurationVersion": cfgVer,
			"content":              claimContent,
			"sha256":               sha256Hex([]byte(claimContent)),
			"challenge":            challenge,
			"keyPairingChallenge": map[string]any{
				"algorithm":             expectedPoPAlg,
				"serverPublicKey":       srvPubB64,
				"serverPublicKeySha256": sha256Hex([]byte(srvPubB64)),
				"roles":                 []string{"e1_business", "e1_probe", "e2_business"},
			},
		})
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/receipt", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Kind         string `json:"kind"`
			WgKeyPairing struct {
				Keys   tripleKeys `json:"keys"`
				Proofs tripleKeys `json:"proofs"`
			} `json:"wgKeyPairing"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Kind != "preflight" ||
			len(body.WgKeyPairing.Proofs.E1Business) != 64 ||
			len(body.WgKeyPairing.Proofs.E1Probe) != 64 ||
			len(body.WgKeyPairing.Proofs.E2Business) != 64 {
			w.WriteHeader(400)
			return
		}
		lastPreflightOK = true
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/staged-bundle", func(w http.ResponseWriter, r *http.Request) {
		commit, marker := orderCommit1, "gen1"
		if activeGenToServe == 2 {
			commit, marker = orderCommit2, "gen2"
		}
		core, _ := makeBundlePair(deliveryID, deviceID, activeGenToServe, cfgVer, masterSha, commit, sha256Hex([]byte("cn-"+marker)), sha256Hex([]byte("sn-"+marker)), marker)
		_ = json.NewEncoder(w).Encode(core)
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/standard-bundle", func(w http.ResponseWriter, r *http.Request) {
		commit, marker := orderCommit1, "gen1"
		if activeGenToServe == 2 {
			commit, marker = orderCommit2, "gen2"
		}
		_, std := makeBundlePair(deliveryID, deviceID, activeGenToServe, cfgVer, masterSha, commit, sha256Hex([]byte("cn-"+marker)), sha256Hex([]byte("sn-"+marker)), marker)
		if badTargetInject {
			std.Files[0].IntendedTargetPath = "/usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft"
		}
		_ = json.NewEncoder(w).Encode(std)
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/staged-ack", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&lastStagedAck)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/standard-ack", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&lastStdAck)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	srv, caPath, spkiPin := makePinnedTLSServer(t, mux)
	targetRoot := mustMkPrivateTempDir(t, "nsp-go-target-")
	tokenDir := mustMkPrivateTempDir(t, "nsp-go-tok-")
	tokenFile := filepath.Join(tokenDir, "device.token")
	if err := os.WriteFile(tokenFile, []byte(tokenRaw), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	cmdLog := filepath.Join(tokenDir, "commands.log")

	actuatorDir, rcEventsLog, procdStateDir, _ := setupOpenWrtTestDoubles(t, targetRoot)

	// Pre-populate PROTECTED Tailscale/LuCI/01-ts-xr30.nft sentinels + a foreign file inside isolated targetRoot!
	protectedFiles := map[string]string{
		"etc/tailscale/tailscaled.state":                        "live-tailscale-state-untouched\n",
		"etc/init.d/tailscale":                                  "#!/bin/sh /etc/rc.common\n# running tailscale\n",
		"etc/config/tailscale":                                  "config config 'settings'\n\toption enabled '0'\n",
		"usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft":   "iifname \"tailscale0\" accept\n",
		"usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft": "iifname \"tailscale0\" accept\n",
		"etc/nsp-master/foreign-keep.txt":                       "foreign-byte-exact\n",
	}
	for rel, body := range protectedFiles {
		full := filepath.Join(targetRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir sentinel: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
	}

	secretsDir := filepath.Join(targetRoot, defaultSecretsRelDir)
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	for _, kf := range []string{"wg0.key", "wg_probe.key", "wg1.key"} {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		b64 := base64.StdEncoding.EncodeToString(k.Bytes()) + "\n"
		if err := os.WriteFile(filepath.Join(secretsDir, kf), []byte(b64), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
	}

	baseCfg := agentConfig{
		AuthURL:         srv.URL,
		ConnectIP:       "127.0.0.1",
		CACertPath:      caPath,
		LeafPin:         spkiPin,
		DeliveryID:      deliveryID,
		DeviceID:        deviceID,
		Generation:      1,
		ConfigVersion:   cfgVer,
		TokenFile:       tokenFile,
		TargetRoot:      targetRoot,
		TestActuatorDir: actuatorDir,
		CommandLogFile:  cmdLog,
	}

	// 1) Wrong SPKI pin fails closed.
	badPinCfg := baseCfg
	badPinCfg.Mode = "claim-pop"
	badPinCfg.LeafPin = "sha256//" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := executeAgent(badPinCfg); err == nil {
		t.Fatalf("expected SPKI pin mismatch error")
	}

	// 2) Real pinned TLS 1.3 claim-pop succeeds.
	claimCfg := baseCfg
	claimCfg.Mode = "claim-pop"
	claimRes, err := executeAgent(claimCfg)
	if err != nil || claimRes["preflightReported"] != true || !lastPreflightOK {
		t.Fatalf("claim-pop failed: res=%v err=%v", claimRes, err)
	}

	// 3) Per-service boot bypass symlink (/etc/rc.d/S95sing-box-live) MUST be rejected fail-closed!
	bypassLink := filepath.Join(targetRoot, "etc/rc.d/S95sing-box-live")
	if err := os.Symlink("../init.d/sing-box-live", bypassLink); err != nil {
		t.Fatalf("symlink bypass: %v", err)
	}
	syncCfg := baseCfg
	syncCfg.Mode = "sync-apply"
	if _, err := executeAgent(syncCfg); err == nil || !strings.Contains(err.Error(), "per_service_boot_bypass_symlink_forbidden") {
		t.Fatalf("expected per-service boot bypass symlink refusal, got err=%v", err)
	}
	_ = os.Remove(bypassLink)

	// 3b) Foreign S94nsp-xr30-standard symlink pointing elsewhere MUST fail closed without mutation!
	foreignS94 := filepath.Join(targetRoot, "etc/rc.d/S94nsp-xr30-standard")
	if err := os.Symlink("../init.d/foreign-other", foreignS94); err != nil {
		t.Fatalf("symlink foreign S94: %v", err)
	}
	if _, err := executeAgent(syncCfg); err == nil || !strings.Contains(err.Error(), "foreign_boot_symlink_collision") {
		t.Fatalf("expected foreign S94 boot symlink refusal, got err=%v", err)
	}
	if stillForeign, err := os.Readlink(foreignS94); err != nil || stillForeign != "../init.d/foreign-other" {
		t.Fatalf("foreign S94 symlink was mutated: target=%q err=%v", stillForeign, err)
	}
	_ = os.Remove(foreignS94)

	// 4) Protected path injection MUST fail closed.
	badTargetInject = true
	if _, err := executeAgent(syncCfg); err == nil {
		t.Fatalf("expected protected target path rejection")
	}
	badTargetInject = false

	// 5) Real sync-apply WITHOUT WLAN PSK and WITHOUT alert/recorder authorization:
	//    - Runs real POSIX rc.common -> creates ONLY S94nsp-xr30-standard (ZERO per-service S* links!)
	//    - Follows exact data-chain ordering: sing-box-live start -> ifup wg0/wg_probe/wg1/lan_live -> cake -> wg-roam-ctl -> wg-roam start -> oom
	//    - Keeps PassWall2 inert/pending, alert OFF, recorder OFF!
	syncRes1, err := executeAgent(syncCfg)
	if err != nil {
		t.Fatalf("sync-apply failed: %v", err)
	}
	if syncRes1["status"] != "applied_pending_local_secrets" || syncRes1["activated"] != false || syncRes1["rebootVerifiedByField"] != false {
		t.Fatalf("unexpected syncRes1: %v", syncRes1)
	}
	if lastStagedAck["outcome"] != "applied_local_verified" || lastStagedAck["systemUntouched"] != true {
		t.Fatalf("unexpected staged ack: %v", lastStagedAck)
	}
	// Verify ONLY S94nsp-xr30-standard symlink was created and resolves to ../init.d/nsp-xr30-standard!
	s94Target, err := os.Readlink(filepath.Join(targetRoot, "etc/rc.d/S94nsp-xr30-standard"))
	if err != nil || s94Target != "../init.d/nsp-xr30-standard" {
		t.Fatalf("expected S94nsp-xr30-standard -> ../init.d/nsp-xr30-standard, got target=%q err=%v", s94Target, err)
	}
	// Verify alert & recorder did NOT start without explicit persisted authorization!
	if _, err := os.Stat(filepath.Join(procdStateDir, "wg-roam-alert.running")); !os.IsNotExist(err) {
		t.Fatalf("wg-roam-alert must stay OFF without explicit authorization")
	}
	if _, err := os.Stat(filepath.Join(procdStateDir, "live-rec.running")); !os.IsNotExist(err) {
		t.Fatalf("live-rec must stay OFF without explicit authorization")
	}
	// Verify sing-box-live and wg-roam ACTUALLY ran start_service() through rc.common!
	if _, err := os.Stat(filepath.Join(procdStateDir, "sing-box-live.running")); err != nil {
		t.Fatalf("sing-box-live did not execute start_service through rc.common: %v", err)
	}
	if _, err := os.Stat(filepath.Join(procdStateDir, "wg-roam.running")); err != nil {
		t.Fatalf("wg-roam did not execute start_service through rc.common: %v", err)
	}
	// Verify exact data-chain ordering in rcEventsLog: sing-box-live BEFORE ifup wg0/wg_probe/wg1/lan_live BEFORE wg-roam!
	rcLogBytes, _ := os.ReadFile(rcEventsLog)
	rcLog := string(rcLogBytes)
	idxSing := strings.Index(rcLog, "procd_start sing-box-live tunnel")
	idxWg0 := strings.Index(rcLog, "ifup wg0")
	idxWgProbe := strings.Index(rcLog, "ifup wg_probe")
	idxWg1 := strings.Index(rcLog, "ifup wg1")
	idxLanLive := strings.Index(rcLog, "ifup lan_live")
	idxRoam := strings.Index(rcLog, "procd_start wg-roam main")
	if !(idxSing >= 0 && idxSing < idxWg0 && idxWg0 < idxWgProbe && idxWgProbe < idxWg1 && idxWg1 < idxLanLive && idxLanLive < idxRoam) {
		t.Fatalf("data-chain ordering violated in rc events:\n%s", rcLog)
	}
	// Verify pending functions explicitly keep PassWall2, alert, and recorder pending!
	pendingSlice, _ := syncRes1["pendingLocalSecretFunctions"].([]string)
	pendingJoined := strings.Join(pendingSlice, ",")
	for _, want := range []string{"5.8_passwall2_global_selection_pending", "5.7_alert_authorization_pending", "5.10_recorder_authorization_pending"} {
		if !strings.Contains(pendingJoined, want) {
			t.Fatalf("missing expected pending function %q in %v", want, pendingSlice)
		}
	}

	// 6) Add local 0600 WLAN PSK + webhook + explicit persisted alert & recorder authorization ->
	//    proves procd receives NSP_ALERT_ENABLED=1 env and both authorized services start cleanly!
	_ = os.WriteFile(filepath.Join(secretsDir, "live-wlan-psk.env"), []byte("LIVE_PSK=syn1\nDAILY_PSK=syn2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(secretsDir, "wg-roam-alert.webhook"), []byte("https://example.invalid/syn-hook\n"), 0o600)
	syncAuthCfg := syncCfg
	syncAuthCfg.AuthorizeAlert = true
	syncAuthCfg.AuthorizeRecorder = true
	syncRes1b, err := executeAgent(syncAuthCfg)
	if err != nil {
		t.Fatalf("sync-apply durable authorized failed: %v", err)
	}
	if syncRes1b["status"] != "applied_durable_ready_pending_independent_six" || syncRes1b["bootAutonomousWithoutMac"] != true {
		t.Fatalf("unexpected syncRes1b: %v", syncRes1b)
	}
	if _, err := os.Stat(filepath.Join(procdStateDir, "wg-roam-alert.running")); err != nil {
		t.Fatalf("expected wg-roam-alert running when explicitly authorized + webhook present")
	}
	if _, err := os.Stat(filepath.Join(procdStateDir, "live-rec.running")); err != nil {
		t.Fatalf("expected live-rec running when explicitly authorized")
	}
	rcLogBytes2, _ := os.ReadFile(rcEventsLog)
	if !strings.Contains(string(rcLogBytes2), "procd_env wg-roam-alert NSP_ALERT_ENABLED=1") {
		t.Fatalf("expected procd_set_param env NSP_ALERT_ENABLED=1 on wg-roam-alert:\n%s", string(rcLogBytes2))
	}

	// 7) Offline boot-recover (NO Auth URL, NO token) -> verifies same-gen state FIRST, runs data-chain order via rc.common!
	//    First test non-executable script refusal (chmod 0600 on sing-box-live -> MUST fail closed!).
	singPath := filepath.Join(targetRoot, "etc/init.d/sing-box-live")
	_ = os.Chmod(singPath, 0o600)
	if _, err := executeAgent(agentConfig{Mode: "boot-recover", TargetRoot: targetRoot, TestActuatorDir: actuatorDir}); err == nil || !strings.Contains(err.Error(), "boot_init_script_invalid") {
		t.Fatalf("expected non-executable rc.common script refusal at boot-recover, got err=%v", err)
	}
	_ = os.Chmod(singPath, 0o700)

	bootRes, err := executeAgent(agentConfig{Mode: "boot-recover", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, CommandLogFile: cmdLog})
	if err != nil || bootRes["ok"] != true || bootRes["rebootVerifiedByField"] != false || bootRes["passwall2GlobalState"] != "inert_pending_scoped_selection" {
		t.Fatalf("boot-recover failed: res=%v err=%v", bootRes, err)
	}

	// 8) Generation 2 sync-apply with injected fault -> atomically reverts files, S94 symlink, and persisted auth flags to Gen 1!
	gen1Tunnel, _ := os.ReadFile(filepath.Join(targetRoot, "etc/xray-live/live-tunnel.json"))
	activeGenToServe = 2
	syncGen2 := baseCfg
	syncGen2.Mode = "sync-apply"
	syncGen2.Generation = 2
	syncGen2.InjectFault = "during_exec"
	failRes, err := executeAgent(syncGen2)
	if err != nil || failRes["status"] != "failed_reverted" || failRes["rolledBack"] != true {
		t.Fatalf("expected failed_reverted on gen2 fault: res=%v err=%v", failRes, err)
	}
	afterGen2Tunnel, _ := os.ReadFile(filepath.Join(targetRoot, "etc/xray-live/live-tunnel.json"))
	if string(afterGen2Tunnel) != string(gen1Tunnel) {
		t.Fatalf("gen1 live-tunnel.json was not restored byte-for-byte")
	}
	// Preexisting Gen 1 S94 symlink MUST still be restored & intact!
	if target, err := os.Readlink(filepath.Join(targetRoot, "etc/rc.d/S94nsp-xr30-standard")); err != nil || target != "../init.d/nsp-xr30-standard" {
		t.Fatalf("expected Gen 1 S94nsp-xr30-standard restored after Gen 2 fault: target=%q err=%v", target, err)
	}

	// 9) Clean rollback refuses wrong commitment, then removes ONLY owned files + S94 symlink + stops services, preserving S99tailscale!
	if _, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit2}); err == nil {
		t.Fatalf("expected rollback commitment mismatch error")
	}
	rbRes, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit1, CommandLogFile: cmdLog})
	if err != nil || rbRes["status"] != "rolled_back_clean_owned_only" {
		t.Fatalf("expected clean rollback: res=%v err=%v", rbRes, err)
	}
	if _, err := os.Lstat(filepath.Join(targetRoot, "etc/rc.d/S94nsp-xr30-standard")); !os.IsNotExist(err) {
		t.Fatalf("expected owned S94nsp-xr30-standard symlink removed on clean rollback")
	}
	// Preexisting S99tailscale symlink MUST survive untouched!
	if tsLink, err := os.Readlink(filepath.Join(targetRoot, "etc/rc.d/S99tailscale")); err != nil || tsLink != "../init.d/tailscale" {
		t.Fatalf("preexisting S99tailscale symlink was altered: target=%q err=%v", tsLink, err)
	}

	// 10) Every protected Tailscale/LuCI/01-ts-xr30.nft sentinel and foreign file stayed 100% byte-for-byte untouched!
	for rel, expected := range protectedFiles {
		got, err := os.ReadFile(filepath.Join(targetRoot, rel))
		if err != nil || string(got) != expected {
			t.Fatalf("protected/foreign file %s changed: err=%v got=%q", rel, err, string(got))
		}
	}
	logBytes, _ := os.ReadFile(cmdLog)
	logStr := string(logBytes)
	if !strings.Contains(logStr, "enable_boot_owner nsp-xr30-standard") || !strings.Contains(logStr, "ifup_owned_iface wg0") || strings.Contains(logStr, "tailscale") || strings.Contains(logStr, "nginx") {
		t.Fatalf("unexpected command log:\n%s", logStr)
	}
}

// ---- Test-Only Deterministic OpenWrt `uci` Test Double (Reuses Real Go UCI Parser) ----

type uciStagedOp struct {
	Op      string `json:"op"` // "set_sec" | "set_opt" | "add_list" | "del_sec" | "del_opt"
	Section string `json:"section"`
	Key     string `json:"key,omitempty"`
	Value   string `json:"value,omitempty"`
}

func uciSingleQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func serializeUciDoc(doc uciPackageDoc) []byte {
	var b strings.Builder
	for idx, sec := range doc.Sections {
		if idx > 0 {
			b.WriteByte('\n')
		}
		if sec.Anonymous {
			b.WriteString("config ")
			b.WriteString(sec.Type)
			b.WriteByte('\n')
		} else {
			b.WriteString("config ")
			b.WriteString(sec.Type)
			b.WriteByte(' ')
			b.WriteString(uciSingleQuote(sec.Name))
			b.WriteByte('\n')
		}
		optKeys := make([]string, 0, len(sec.Options))
		for k := range sec.Options {
			optKeys = append(optKeys, k)
		}
		sort.Strings(optKeys)
		for _, k := range optKeys {
			b.WriteString("\toption ")
			b.WriteString(k)
			b.WriteByte(' ')
			b.WriteString(uciSingleQuote(sec.Options[k]))
			b.WriteByte('\n')
		}
		listKeys := make([]string, 0, len(sec.Lists))
		for k := range sec.Lists {
			listKeys = append(listKeys, k)
		}
		sort.Strings(listKeys)
		for _, k := range listKeys {
			for _, v := range sec.Lists[k] {
				b.WriteString("\tlist ")
				b.WriteString(k)
				b.WriteByte(' ')
				b.WriteString(uciSingleQuote(v))
				b.WriteByte('\n')
			}
		}
	}
	return []byte(b.String())
}

func findUciSectionIndex(doc uciPackageDoc, selector string) int {
	if strings.HasPrefix(selector, "@") && strings.HasSuffix(selector, "]") {
		lb := strings.IndexByte(selector, '[')
		if lb > 1 {
			secType := selector[1:lb]
			idx, err := strconv.Atoi(selector[lb+1 : len(selector)-1])
			if err == nil && idx >= 0 {
				count := 0
				for i, s := range doc.Sections {
					if s.Type == secType {
						if count == idx {
							return i
						}
						count++
					}
				}
			}
		}
		return -1
	}
	for i, s := range doc.Sections {
		if !s.Anonymous && s.Name == selector {
			return i
		}
	}
	return -1
}

func applyUciOps(doc uciPackageDoc, ops []uciStagedOp) uciPackageDoc {
	for _, op := range ops {
		switch op.Op {
		case "set_sec":
			if idx := findUciSectionIndex(doc, op.Section); idx >= 0 {
				doc.Sections[idx].Type = op.Value
			} else {
				doc.Sections = append(doc.Sections, uciSection{
					Type:    op.Value,
					Name:    op.Section,
					Options: make(map[string]string),
					Lists:   make(map[string][]string),
				})
			}
		case "set_opt":
			if idx := findUciSectionIndex(doc, op.Section); idx >= 0 {
				doc.Sections[idx].Options[op.Key] = op.Value
				delete(doc.Sections[idx].Lists, op.Key)
			}
		case "add_list":
			if idx := findUciSectionIndex(doc, op.Section); idx >= 0 {
				delete(doc.Sections[idx].Options, op.Key)
				doc.Sections[idx].Lists[op.Key] = append(doc.Sections[idx].Lists[op.Key], op.Value)
			}
		case "del_opt":
			if idx := findUciSectionIndex(doc, op.Section); idx >= 0 {
				delete(doc.Sections[idx].Options, op.Key)
				delete(doc.Sections[idx].Lists, op.Key)
			}
		case "del_sec":
			if idx := findUciSectionIndex(doc, op.Section); idx >= 0 {
				doc.Sections = append(doc.Sections[:idx], doc.Sections[idx+1:]...)
			}
		}
	}
	doc.Exists = true
	return doc
}

func TestUciHelperProcess(t *testing.T) {
	if os.Getenv("NSP_UCI_HELPER") != "1" {
		return
	}
	root := os.Getenv("NSP_TEST_ROOT")
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	for len(args) > 0 && args[0] == "-q" {
		args = args[1:]
	}
	if root == "" || len(args) < 2 {
		os.Exit(1)
	}
	cmd := args[0]
	arg := args[1]
	stageDir := filepath.Join(root, "tmp/.uci")
	loadOps := func(pkg string) []uciStagedOp {
		raw, err := os.ReadFile(filepath.Join(stageDir, pkg))
		if err != nil {
			return nil
		}
		var ops []uciStagedOp
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var op uciStagedOp
			if json.Unmarshal([]byte(line), &op) == nil {
				ops = append(ops, op)
			}
		}
		return ops
	}
	appendOp := func(pkg string, op uciStagedOp) {
		_ = os.MkdirAll(stageDir, 0o700)
		b, _ := json.Marshal(op)
		f, err := os.OpenFile(filepath.Join(stageDir, pkg), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			os.Exit(1)
		}
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}

	switch cmd {
	case "changes":
		raw, err := os.ReadFile(filepath.Join(stageDir, arg))
		if err == nil && strings.TrimSpace(string(raw)) != "" {
			fmt.Print(string(raw))
		}
		os.Exit(0)
	case "commit":
		pkg := arg
		ops := loadOps(pkg)
		if len(ops) == 0 {
			_ = os.Remove(filepath.Join(stageDir, pkg))
			os.Exit(0)
		}
		doc, err := readCommittedUciPackage(root, pkg)
		if err != nil {
			os.Exit(1)
		}
		updated := applyUciOps(doc, ops)
		cfgDir := filepath.Join(root, "etc/config")
		_ = os.MkdirAll(cfgDir, 0o700)
		if err := os.WriteFile(filepath.Join(cfgDir, pkg), serializeUciDoc(updated), 0o600); err != nil {
			os.Exit(1)
		}
		_ = os.Remove(filepath.Join(stageDir, pkg))
		os.Exit(0)
	case "revert":
		_ = os.Remove(filepath.Join(stageDir, arg))
		os.Exit(0)
	case "show":
		doc, err := readCommittedUciPackage(root, arg)
		if err != nil {
			os.Exit(1)
		}
		eff := applyUciOps(doc, loadOps(arg))
		typeCounts := map[string]int{}
		for _, sec := range eff.Sections {
			id := sec.Name
			if sec.Anonymous {
				idx := typeCounts[sec.Type]
				id = fmt.Sprintf("@%s[%d]", sec.Type, idx)
			}
			typeCounts[sec.Type]++
			fmt.Printf("%s.%s=%s\n", arg, id, sec.Type)
			optKeys := make([]string, 0, len(sec.Options))
			for k := range sec.Options {
				optKeys = append(optKeys, k)
			}
			sort.Strings(optKeys)
			for _, k := range optKeys {
				fmt.Printf("%s.%s.%s=%s\n", arg, id, k, uciSingleQuote(sec.Options[k]))
			}
			listKeys := make([]string, 0, len(sec.Lists))
			for k := range sec.Lists {
				listKeys = append(listKeys, k)
			}
			sort.Strings(listKeys)
			for _, k := range listKeys {
				fmt.Printf("%s.%s.%s=%s\n", arg, id, k, uciSingleQuote(strings.Join(sec.Lists[k], " ")))
			}
		}
		os.Exit(0)
	case "get":
		parts := strings.Split(arg, ".")
		if len(parts) < 2 || len(parts) > 3 {
			os.Exit(1)
		}
		doc, err := readCommittedUciPackage(root, parts[0])
		if err != nil {
			os.Exit(1)
		}
		eff := applyUciOps(doc, loadOps(parts[0]))
		idx := findUciSectionIndex(eff, parts[1])
		if idx >= 0 {
			sec := eff.Sections[idx]
			if len(parts) == 2 {
				fmt.Println(sec.Type)
				os.Exit(0)
			}
			if v, ok := sec.Options[parts[2]]; ok {
				fmt.Println(v)
				os.Exit(0)
			}
			if vs, ok := sec.Lists[parts[2]]; ok {
				fmt.Println(strings.Join(vs, " "))
				os.Exit(0)
			}
			os.Exit(1)
		}
		os.Exit(1)
	case "set":
		eq := strings.IndexByte(arg, '=')
		if eq < 0 {
			os.Exit(1)
		}
		lhs, val := arg[:eq], arg[eq+1:]
		parts := strings.Split(lhs, ".")
		if len(parts) == 2 {
			appendOp(parts[0], uciStagedOp{Op: "set_sec", Section: parts[1], Value: val})
			os.Exit(0)
		}
		if len(parts) == 3 {
			appendOp(parts[0], uciStagedOp{Op: "set_opt", Section: parts[1], Key: parts[2], Value: val})
			os.Exit(0)
		}
		os.Exit(1)
	case "add_list":
		eq := strings.IndexByte(arg, '=')
		if eq < 0 {
			os.Exit(1)
		}
		lhs, val := arg[:eq], arg[eq+1:]
		parts := strings.Split(lhs, ".")
		if len(parts) != 3 {
			os.Exit(1)
		}
		appendOp(parts[0], uciStagedOp{Op: "add_list", Section: parts[1], Key: parts[2], Value: val})
		os.Exit(0)
	case "delete":
		parts := strings.Split(arg, ".")
		if len(parts) == 2 {
			appendOp(parts[0], uciStagedOp{Op: "del_sec", Section: parts[1]})
			os.Exit(0)
		}
		if len(parts) == 3 {
			appendOp(parts[0], uciStagedOp{Op: "del_opt", Section: parts[1], Key: parts[2]})
			os.Exit(0)
		}
		os.Exit(1)
	default:
		os.Exit(2)
	}
}

func installUciAndUbusTestDoubles(t *testing.T, actuatorDir, rcEventsLog string) (netifdStateFile, ubusBlockFile string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	uciWrapper := "#!/bin/sh\nNSP_UCI_HELPER=1 exec \"" + exe + "\" -test.run=^TestUciHelperProcess$ -- \"$@\"\n"
	if err := os.WriteFile(filepath.Join(actuatorDir, "uci"), []byte(uciWrapper), 0o700); err != nil {
		t.Fatalf("write uci wrapper: %v", err)
	}

	netifdStateFile = filepath.Join(actuatorDir, "netifd-ifaces.txt")
	ubusBlockFile = filepath.Join(actuatorDir, "ubus-block-reload")
	if err := os.WriteFile(netifdStateFile, []byte("loopback\nlan\nwan\n"), 0o600); err != nil {
		t.Fatalf("write netifd state: %v", err)
	}

	// Realistic OpenWrt ubus test double:
	// - `ubus list network.interface.<name>` returns registered interfaces from netifdStateFile.
	// - `ubus call network reload` parses committed $NSP_TEST_ROOT/etc/config/network for `config interface '<name>'`
	//   and updates netifdStateFile (unless ubusBlockFile exists to simulate unregistered interfaces).
	ubusScript := `#!/bin/sh
STATE="` + netifdStateFile + `"
BLOCK="` + ubusBlockFile + `"
LOG="` + rcEventsLog + `"
case "$1" in
	list)
		TARGET="${2:-}"
		IFACE="${TARGET#network.interface.}"
		if grep -qx "$IFACE" "$STATE" 2>/dev/null; then
			printf '%s\n' "$TARGET"
		fi
		exit 0
		;;
	call)
		if [ "${2:-}" = "network" ] && [ "${3:-}" = "reload" ]; then
			echo "ubus_network_reload" >> "$LOG"
			if [ ! -f "$BLOCK" ] && [ -f "$NSP_TEST_ROOT/etc/config/network" ]; then
				awk '/^config interface /{ gsub(/\047/, "", $3); print $3 }' "$NSP_TEST_ROOT/etc/config/network" > "$STATE"
			fi
			exit 0
		fi
		exit 1
		;;
esac
exit 1
`
	if err := os.WriteFile(filepath.Join(actuatorDir, "ubus"), []byte(ubusScript), 0o700); err != nil {
		t.Fatalf("write ubus double: %v", err)
	}
	return netifdStateFile, ubusBlockFile
}

func makeRealisticScopedUciScripts(scope51, scope52, scope58, secretsDir string, bypassGuard51 bool) (s51, s52, s58 string) {
	guardBody := `assert_owned_or_absent() {
	local target="$1" existing owned scope
	existing=$(uci -q get "$target" 2>/dev/null || true)
	if [ -n "$existing" ]; then
		owned=$(uci -q get "${target}.nsp_managed" 2>/dev/null || true)
		scope=$(uci -q get "${target}.nsp_owner_scope" 2>/dev/null || true)
		if [ "$owned" != "1" ] || [ "$scope" != "$OWNER_SCOPE" ]; then
			exit 1
		fi
	fi
}
preflight_all_owned_or_absent() {
	for sec in "$@"; do assert_owned_or_absent "$sec"; done
}
delete_owned_only() {
	local target="$1" existing owned scope
	existing=$(uci -q get "$target" 2>/dev/null || true)
	[ -n "$existing" ] || return 0
	owned=$(uci -q get "${target}.nsp_managed" 2>/dev/null || true)
	scope=$(uci -q get "${target}.nsp_owner_scope" 2>/dev/null || true)
	if [ "$owned" != "1" ] || [ "$scope" != "$OWNER_SCOPE" ]; then exit 1; fi
	reconcile_uci delete "$target"
}
`
	preflight51 := "preflight_all_owned_or_absent $OWNED_SECTIONS"
	if bypassGuard51 {
		preflight51 = ":"
	}
	s51 = `#!/bin/sh
set -eu
ACTION="${1:-dry-run}"
APPLY_ALLOWED="${NSP_MASTER_APPLY_EXPLICIT:-0}"
OWNER_SCOPE="` + scope51 + `"
WG0_KEY_FILE="` + filepath.Join(secretsDir, "wg0.key") + `"
OWNED_SECTIONS="network.wg0 network.nsp_peer_wg0 network.wg_probe network.nsp_peer_wg_probe network.wg1 network.nsp_peer_wg1 network.nsp_rule_e1_t101 network.nsp_rule_e2_t102 network.nsp_rule_live_dns_t100 network.nsp_rule_live_src_t100 network.nsp_live_blackhole_t100"
reconcile_uci() { [ "$ACTION" != "dry-run" ] && [ "$APPLY_ALLOWED" = "1" ] && uci "$@"; }
` + guardBody + `
case "$ACTION" in
	apply)
		` + preflight51 + `
		reconcile_uci set network.wg0=interface
		reconcile_uci set network.wg0.nsp_managed='1'
		reconcile_uci set network.wg0.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.wg0.proto='wireguard'
		reconcile_uci set network.wg0.auto='0'
		uci set "network.wg0.private_key=$(tr -d '\r\n' < "$WG0_KEY_FILE")"
		reconcile_uci set network.nsp_peer_wg0=wireguard_wg0
		reconcile_uci set network.nsp_peer_wg0.nsp_managed='1'
		reconcile_uci set network.nsp_peer_wg0.nsp_owner_scope='` + scope51 + `'
		reconcile_uci add_list network.nsp_peer_wg0.allowed_ips='0.0.0.0/0'
		reconcile_uci set network.wg_probe=interface
		reconcile_uci set network.wg_probe.nsp_managed='1'
		reconcile_uci set network.wg_probe.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.wg_probe.auto='0'
		reconcile_uci set network.nsp_peer_wg_probe=wireguard_wg_probe
		reconcile_uci set network.nsp_peer_wg_probe.nsp_managed='1'
		reconcile_uci set network.nsp_peer_wg_probe.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.wg1=interface
		reconcile_uci set network.wg1.nsp_managed='1'
		reconcile_uci set network.wg1.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.wg1.auto='0'
		reconcile_uci set network.nsp_peer_wg1=wireguard_wg1
		reconcile_uci set network.nsp_peer_wg1.nsp_managed='1'
		reconcile_uci set network.nsp_peer_wg1.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.nsp_rule_e1_t101=rule
		reconcile_uci set network.nsp_rule_e1_t101.nsp_managed='1'
		reconcile_uci set network.nsp_rule_e1_t101.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.nsp_rule_e2_t102=rule
		reconcile_uci set network.nsp_rule_e2_t102.nsp_managed='1'
		reconcile_uci set network.nsp_rule_e2_t102.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.nsp_rule_live_dns_t100=rule
		reconcile_uci set network.nsp_rule_live_dns_t100.nsp_managed='1'
		reconcile_uci set network.nsp_rule_live_dns_t100.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.nsp_rule_live_src_t100=rule
		reconcile_uci set network.nsp_rule_live_src_t100.nsp_managed='1'
		reconcile_uci set network.nsp_rule_live_src_t100.nsp_owner_scope='` + scope51 + `'
		reconcile_uci set network.nsp_live_blackhole_t100=route
		reconcile_uci set network.nsp_live_blackhole_t100.nsp_managed='1'
		reconcile_uci set network.nsp_live_blackhole_t100.nsp_owner_scope='` + scope51 + `'
		reconcile_uci commit network
		;;
	rollback|stop)
		for sec in $OWNED_SECTIONS; do delete_owned_only "$sec"; done
		reconcile_uci commit network
		;;
esac
`
	s52 = `#!/bin/sh
set -eu
ACTION="${1:-dry-run}"
APPLY_ALLOWED="${NSP_MASTER_FRESH_DEVICE_APPLY:-0}"
OWNER_SCOPE="` + scope52 + `"
OWNED_NET="network.nsp_br_live network.lan_live"
OWNED_DHCP="dhcp.lan_live"
OWNED_WIFI="wireless.nsp_live_5g wireless.nsp_daily_5g"
OWNED_FW="firewall.nsp_zone_lan_live firewall.nsp_zone_live_wg firewall.nsp_fwd_live_to_wg firewall.nsp_rule_live_dhcp67 firewall.nsp_redirect_live_dns53 firewall.nsp_rule_live_reject_dot853 firewall.nsp_rule_live_reject_ipv6"
reconcile_uci() { [ "$ACTION" != "dry-run" ] && [ "$APPLY_ALLOWED" = "1" ] && uci "$@"; }
` + guardBody + `
case "$ACTION" in
	apply)
		preflight_all_owned_or_absent $OWNED_NET $OWNED_DHCP $OWNED_WIFI $OWNED_FW
		reconcile_uci set network.nsp_br_live=device
		reconcile_uci set network.nsp_br_live.nsp_managed='1'
		reconcile_uci set network.nsp_br_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set network.lan_live=interface
		reconcile_uci set network.lan_live.nsp_managed='1'
		reconcile_uci set network.lan_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set network.lan_live.auto='0'
		reconcile_uci set dhcp.lan_live=dhcp
		reconcile_uci set dhcp.lan_live.nsp_managed='1'
		reconcile_uci set dhcp.lan_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set wireless.nsp_live_5g=wifi-iface
		reconcile_uci set wireless.nsp_live_5g.nsp_managed='1'
		reconcile_uci set wireless.nsp_live_5g.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set wireless.nsp_live_5g.device='radio1'
		reconcile_uci set wireless.nsp_live_5g.disabled='1'
		reconcile_uci set wireless.nsp_daily_5g=wifi-iface
		reconcile_uci set wireless.nsp_daily_5g.nsp_managed='1'
		reconcile_uci set wireless.nsp_daily_5g.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set wireless.nsp_daily_5g.device='radio1'
		reconcile_uci set wireless.nsp_daily_5g.disabled='1'
		reconcile_uci set firewall.nsp_zone_lan_live=zone
		reconcile_uci set firewall.nsp_zone_lan_live.nsp_managed='1'
		reconcile_uci set firewall.nsp_zone_lan_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_zone_live_wg=zone
		reconcile_uci set firewall.nsp_zone_live_wg.nsp_managed='1'
		reconcile_uci set firewall.nsp_zone_live_wg.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_fwd_live_to_wg=forwarding
		reconcile_uci set firewall.nsp_fwd_live_to_wg.nsp_managed='1'
		reconcile_uci set firewall.nsp_fwd_live_to_wg.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_rule_live_dhcp67=rule
		reconcile_uci set firewall.nsp_rule_live_dhcp67.nsp_managed='1'
		reconcile_uci set firewall.nsp_rule_live_dhcp67.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_redirect_live_dns53=redirect
		reconcile_uci set firewall.nsp_redirect_live_dns53.nsp_managed='1'
		reconcile_uci set firewall.nsp_redirect_live_dns53.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_rule_live_reject_dot853=rule
		reconcile_uci set firewall.nsp_rule_live_reject_dot853.nsp_managed='1'
		reconcile_uci set firewall.nsp_rule_live_reject_dot853.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_rule_live_reject_ipv6=rule
		reconcile_uci set firewall.nsp_rule_live_reject_ipv6.nsp_managed='1'
		reconcile_uci set firewall.nsp_rule_live_reject_ipv6.nsp_owner_scope='` + scope52 + `'
		reconcile_uci commit network
		reconcile_uci commit dhcp
		reconcile_uci commit wireless
		reconcile_uci commit firewall
		;;
	rollback|stop)
		for sec in $OWNED_FW; do delete_owned_only "$sec"; done
		for sec in $OWNED_WIFI; do delete_owned_only "$sec"; done
		for sec in $OWNED_DHCP; do delete_owned_only "$sec"; done
		for sec in $OWNED_NET; do delete_owned_only "$sec"; done
		reconcile_uci commit firewall
		reconcile_uci commit wireless
		reconcile_uci commit dhcp
		reconcile_uci commit network
		;;
esac
`
	s58 = `#!/bin/sh
set -eu
ACTION="${1:-dry-run}"
APPLY_ALLOWED="${NSP_PASSWALL2_DAILY_APPLY:-0}"
OWNER_SCOPE="` + scope58 + `"
OWNED_SECTIONS="passwall2.nsp_app_e1_r2 passwall2.nsp_app_e1_r1 passwall2.nsp_pw_ha passwall2.nsp_shunt_live_relay_direct passwall2.nsp_shunt_china_direct passwall2.nsp_pw_shunt passwall2.nsp_acl_live_bypass"
reconcile_uci() { [ "$ACTION" != "dry-run" ] && [ "$APPLY_ALLOWED" = "1" ] && uci "$@"; }
` + guardBody + `
case "$ACTION" in
	apply)
		preflight_all_owned_or_absent $OWNED_SECTIONS
		reconcile_uci set passwall2.nsp_app_e1_r2=nodes
		reconcile_uci set passwall2.nsp_app_e1_r2.nsp_managed='1'
		reconcile_uci set passwall2.nsp_app_e1_r2.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_app_e1_r1=nodes
		reconcile_uci set passwall2.nsp_app_e1_r1.nsp_managed='1'
		reconcile_uci set passwall2.nsp_app_e1_r1.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_pw_ha=nodes
		reconcile_uci set passwall2.nsp_pw_ha.nsp_managed='1'
		reconcile_uci set passwall2.nsp_pw_ha.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_shunt_live_relay_direct=shunt_rules
		reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_managed='1'
		reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_shunt_china_direct=shunt_rules
		reconcile_uci set passwall2.nsp_shunt_china_direct.nsp_managed='1'
		reconcile_uci set passwall2.nsp_shunt_china_direct.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_pw_shunt=nodes
		reconcile_uci set passwall2.nsp_pw_shunt.nsp_managed='1'
		reconcile_uci set passwall2.nsp_pw_shunt.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_acl_live_bypass=acl_rule
		reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_managed='1'
		reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_owner_scope='` + scope58 + `'
		reconcile_uci commit passwall2
		;;
	rollback|stop)
		for sec in $OWNED_SECTIONS; do delete_owned_only "$sec"; done
		reconcile_uci commit passwall2
		;;
esac
`
	return s51, s52, s58
}

func makeBundlePairWithCustomScripts(
	deliveryID, deviceID string,
	generation int,
	cfgVersion, masterSha, orderCommit, marker, s51, s52, s58 string,
) (coreDeliveryBundle, stdDeliveryBundle) {
	core, std := makeBundlePair(deliveryID, deviceID, generation, cfgVersion, masterSha, orderCommit, sha256Hex([]byte("cn-"+marker)), sha256Hex([]byte("sn-"+marker)), marker)
	overrides := map[string]string{
		"master-supplement/5.1-wireguard/reconcile-wg-interfaces.sh":   s51,
		"master-supplement/5.2-live-wlan/reconcile-br-live.sh":         s52,
		"master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh": s58,
	}
	var manifestEntries []map[string]string
	for i := range std.Files {
		if std.Files[i].RelativePath == stdSupplementManifest {
			continue
		}
		if body, ok := overrides[std.Files[i].RelativePath]; ok {
			std.Files[i].Content = body
			std.Files[i].Sha256 = sha256Hex([]byte(body))
		}
		manifestEntries = append(manifestEntries, map[string]string{
			"relativePath": std.Files[i].RelativePath,
			"sha256":       std.Files[i].Sha256,
		})
	}
	suppManifestObj := map[string]any{
		"kind":                   stdSupplementKind,
		"orderBindingCommitment": orderCommit,
		"supplementBundleSha256": std.SupplementBundleSha256,
		"masterProvenance":       map[string]string{"masterSha256": masterSha},
		"files":                  manifestEntries,
	}
	suppManifestBytes, _ := json.Marshal(suppManifestObj)
	for i := range std.Files {
		if std.Files[i].RelativePath == stdSupplementManifest {
			std.Files[i].Content = string(suppManifestBytes)
			std.Files[i].Sha256 = sha256Hex(suppManifestBytes)
		}
	}
	return core, std
}

func TestScopedUciCommitOrderingNetifdAndRollback(t *testing.T) {
	const (
		deliveryID = "33333333-3333-4333-8333-333333333333"
		deviceID   = "44444444-4444-4444-8444-444444444444"
	)
	cfgVer := sha256Hex([]byte("cfg-uci-v1"))
	masterSha := sha256Hex([]byte("master-uci-v1"))
	orderCommit := sha256Hex([]byte("order-commit-uci-v1"))
	tokenRaw := sha256Hex([]byte("synth-token-uci-v1"))
	scope51 := "nsp51-" + sha256Hex([]byte("scope-51-v1"))[:32]
	scope52 := "nsp52-" + sha256Hex([]byte("scope-52-v1"))[:32]
	scope58 := "nsp58-" + sha256Hex([]byte("scope-58-v1"))[:32]

	targetRoot := mustMkPrivateTempDir(t, "nsp-go-uci-root-")
	tokenDir := mustMkPrivateTempDir(t, "nsp-go-uci-tok-")
	tokenFile := filepath.Join(tokenDir, "device.token")
	if err := os.WriteFile(tokenFile, []byte(tokenRaw), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	cmdLog := filepath.Join(tokenDir, "commands.log")

	actuatorDir, rcEventsLog, _, _ := setupOpenWrtTestDoubles(t, targetRoot)
	netifdStateFile, ubusBlockFile := installUciAndUbusTestDoubles(t, actuatorDir, rcEventsLog)

	secretsDir := filepath.Join(targetRoot, defaultSecretsRelDir)
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	for _, kf := range []string{"wg0.key", "wg_probe.key", "wg1.key"} {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		b64 := base64.StdEncoding.EncodeToString(k.Bytes()) + "\n"
		if err := os.WriteFile(filepath.Join(secretsDir, kf), []byte(b64), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
	}

	// Seed immutable Tailscale/nft/LuCI sentinels + realistic pre-existing OpenWrt UCI files.
	immutableSentinels := map[string]string{
		"etc/tailscale/tailscaled.state":                        "tailscale-state-exact-v1\n",
		"etc/init.d/tailscale":                                  "#!/bin/sh /etc/rc.common\n# running tailscale\n",
		"etc/config/tailscale":                                  "config config 'settings'\n\toption enabled '1'\n",
		"usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft":   "iifname \"tailscale0\" accept\n",
		"usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft": "iifname \"tailscale0\" accept\n",
		"etc/init.d/nginx":                                      "#!/bin/sh /etc/rc.common\n# nginx\n",
		"etc/init.d/dropbear":                                   "#!/bin/sh /etc/rc.common\n# dropbear\n",
	}
	for rel, body := range immutableSentinels {
		full := filepath.Join(targetRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir immutable: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write immutable: %v", err)
		}
	}

	initialUciFiles := map[string]string{
		"network": `config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'

config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'
	list ports 'lan2'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'

config interface 'wan'
	option device 'eth1'
	option proto 'dhcp'

config interface 'nsp_custom_keep'
	option proto 'none'
	option nsp_managed '1'
	option nsp_owner_scope 'foreign-other-scope'
`,
		"wireless": `config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'

config wifi-iface 'default_radio1'
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ssid 'ExistingOwner5G'
	option encryption 'psk2'
	option key 'owner-existing-secret-never-logged'
`,
		"dhcp": `config dnsmasq
	option domainneeded '1'
	option boguspriv '1'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
`,
		"firewall": `config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	option masq '1'

config rule
	option name 'Allow-DHCP-Renew'
	option src 'wan'
	option proto 'udp'
	option dest_port '68'
	option target 'ACCEPT'

config rule
	option name 'Allow-Ping'
	option src 'wan'
	option proto 'icmp'
	option target 'ACCEPT'
`,
		"passwall2": `config global
	option enabled '0'
	option node_socks_port '1070'
	option localhost_proxy '1'
	option client_proxy '1'
	option socks_enabled '0'
	option acl_enabled '0'

config nodes 'old_node_1'
	option remarks 'OldNodeOne'
	option protocol 'vless'

config nodes 'old_node_2'
	option remarks 'OldNodeTwo'
	option protocol 'vless'
`,
	}
	writeInitialUci := func() {
		cfgDir := filepath.Join(targetRoot, "etc/config")
		_ = os.MkdirAll(cfgDir, 0o700)
		for pkg, body := range initialUciFiles {
			if err := os.WriteFile(filepath.Join(cfgDir, pkg), []byte(body), 0o600); err != nil {
				t.Fatalf("write initial uci %s: %v", pkg, err)
			}
		}
		_ = os.RemoveAll(filepath.Join(targetRoot, "tmp/.uci"))
		_ = os.WriteFile(netifdStateFile, []byte("loopback\nlan\nwan\n"), 0o600)
	}
	writeInitialUci()

	assertImmutableIntact := func(label string) {
		t.Helper()
		for rel, want := range immutableSentinels {
			got, err := os.ReadFile(filepath.Join(targetRoot, rel))
			if err != nil || string(got) != want {
				t.Fatalf("%s: immutable sentinel %s drifted: err=%v", label, rel, err)
			}
		}
	}

	s51Good, s52Good, s58Good := makeRealisticScopedUciScripts(scope51, scope52, scope58, secretsDir, false)
	s51BypassGuard, _, _ := makeRealisticScopedUciScripts(scope51, scope52, scope58, secretsDir, true)
	curS51, curS52, curS58 := s51Good, s52Good, s58Good
	failStandardAckSuccess := false
	successStagedAckCount := 0
	var lastFailureStdAck map[string]any

	mux := http.NewServeMux()
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/staged-bundle", func(w http.ResponseWriter, r *http.Request) {
		core, _ := makeBundlePairWithCustomScripts(deliveryID, deviceID, 1, cfgVer, masterSha, orderCommit, "uci-ok", curS51, curS52, curS58)
		_ = json.NewEncoder(w).Encode(core)
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/standard-bundle", func(w http.ResponseWriter, r *http.Request) {
		_, std := makeBundlePairWithCustomScripts(deliveryID, deviceID, 1, cfgVer, masterSha, orderCommit, "uci-ok", curS51, curS52, curS58)
		_ = json.NewEncoder(w).Encode(std)
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/staged-ack", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["outcome"] == "applied_local_verified" {
			successStagedAckCount++
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/standard-ack", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if failStandardAckSuccess && body["outcome"] != "failed_reverted" && body["outcome"] != "apply_failed" {
			w.WriteHeader(500)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "injected_ack_500"})
			return
		}
		if body["outcome"] == "failed_reverted" || body["outcome"] == "apply_failed" {
			lastFailureStdAck = body
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	srv, caPath, spkiPin := makePinnedTLSServer(t, mux)
	syncCfg := agentConfig{
		Mode:            "sync-apply",
		AuthURL:         srv.URL,
		ConnectIP:       "127.0.0.1",
		CACertPath:      caPath,
		LeafPin:         spkiPin,
		DeliveryID:      deliveryID,
		DeviceID:        deviceID,
		Generation:      1,
		ConfigVersion:   cfgVer,
		TokenFile:       tokenFile,
		TargetRoot:      targetRoot,
		TestActuatorDir: actuatorDir,
		CommandLogFile:  cmdLog,
	}

	// 1) Pre-existing uncommitted UCI changes MUST fail closed BEFORE touching disk!
	_ = os.MkdirAll(filepath.Join(targetRoot, "tmp/.uci"), 0o700)
	_ = os.WriteFile(filepath.Join(targetRoot, "tmp/.uci/network"), []byte(`{"op":"set_opt","section":"wan","key":"metric","value":"99"}`+"\n"), 0o600)
	if _, err := executeAgent(syncCfg); err == nil || !strings.Contains(err.Error(), "uncommitted_uci_changes_present:network") {
		t.Fatalf("expected uncommitted UCI preflight refusal, got err=%v", err)
	}
	_ = os.RemoveAll(filepath.Join(targetRoot, "tmp/.uci"))

	// 2) First-device sync-apply: real 5.1/5.2/5.8 UCI commits change all 5 UCI files,
	//    ubus call network reload registers wg0/wg_probe/wg1/lan_live before ifup,
	//    non-owned UCI (including foreign nsp_custom_keep, radio1 AP, passwall2 @global[0]=0 & old nodes)
	//    and immutable Tailscale/nft sentinels stay untouched!
	resOK, err := executeAgent(syncCfg)
	if err != nil || resOK["ok"] != true || resOK["protectedPathsUntouched"] != true || resOK["tailscaleAndNftUntouched"] != true {
		t.Fatalf("scoped UCI sync-apply failed: res=%v err=%v", resOK, err)
	}
	assertImmutableIntact("after-sync-apply")
	rcLogBytes, _ := os.ReadFile(rcEventsLog)
	rcLog := string(rcLogBytes)
	idxReload := strings.Index(rcLog, "ubus_network_reload")
	idxIfupWg0 := strings.Index(rcLog, "ifup wg0")
	if idxReload < 0 || idxIfupWg0 < 0 || idxReload >= idxIfupWg0 {
		t.Fatalf("expected ubus network reload before ifup wg0:\n%s", rcLog)
	}
	if strings.Contains(rcLog, "/etc/init.d/network") {
		t.Fatalf("forbidden full network restart logged:\n%s", rcLog)
	}
	pwDoc, err := readCommittedUciPackage(targetRoot, "passwall2")
	if err != nil || len(pwDoc.Sections) < 10 || pwDoc.Sections[0].Options["enabled"] != "0" {
		t.Fatalf("expected passwall2 @global[0] kept enabled=0 plus staged nsp_* sections: err=%v doc=%+v", err, pwDoc)
	}
	// Clean rollback removes ONLY owned sections + files and preserves non-owned UCI & Tailscale sentinels!
	rbRes, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit, CommandLogFile: cmdLog})
	if err != nil || rbRes["status"] != "rolled_back_clean_owned_only" {
		t.Fatalf("clean UCI rollback failed: res=%v err=%v", rbRes, err)
	}
	assertImmutableIntact("after-clean-rollback")
	netAfterRb, err := readCommittedUciPackage(targetRoot, "network")
	if err != nil || len(netAfterRb.Sections) != 5 {
		t.Fatalf("expected exactly 5 original network sections after clean rollback, got %d err=%v", len(netAfterRb.Sections), err)
	}

	// 3) Failed standard-ack (HTTP 500) -> rolls back owned files, symlinks, AND owned UCI sections cleanly,
	//    verifies protected state & clears journal ONLY after verified rollback!
	writeInitialUci()
	failStandardAckSuccess = true
	lastFailureStdAck = nil
	resAckFail, err := executeAgent(syncCfg)
	failStandardAckSuccess = false
	if err != nil || resAckFail["ok"] != false || resAckFail["status"] != "failed_reverted" ||
		resAckFail["rolledBack"] != true || resAckFail["journalRetained"] != false ||
		resAckFail["protectedPathsUntouched"] != true || resAckFail["tailscaleAndNftUntouched"] != true ||
		resAckFail["failureCode"] != "standard_ack_http_500" {
		t.Fatalf("expected clean rollback on failed standard-ack: res=%v err=%v", resAckFail, err)
	}
	assertImmutableIntact("after-failed-ack-rollback")
	for _, shouldBeAbsent := range []string{
		filepath.Join(targetRoot, stateDirRel, activeGenFilename),
		filepath.Join(targetRoot, stateDirRel, bootManifestFilename),
		filepath.Join(targetRoot, stateDirRel, txnJournalFilename),
		filepath.Join(targetRoot, "etc/rc.d/S94nsp-xr30-standard"),
	} {
		if _, err := os.Lstat(shouldBeAbsent); !os.IsNotExist(err) {
			t.Fatalf("expected %s absent after failed-ACK rollback", shouldBeAbsent)
		}
	}
	netAfterAckFail, err := readCommittedUciPackage(targetRoot, "network")
	if err != nil || len(netAfterAckFail.Sections) != 5 {
		t.Fatalf("expected owned network sections reverted after failed ACK, got %d err=%v", len(netAfterAckFail.Sections), err)
	}

	// 4) Foreign same-name `network.wg0` (different nsp_owner_scope!) overwritten by a misbehaving script:
	//    MUST fail closed BEFORE writing boot/active or sending success ACK, roll back owned files WITHOUT
	//    restoring whole UCI file, RETAIN journal (state=rollback_unverified), and preserve Tailscale sentinels!
	writeInitialUci()
	foreignWg0 := initialUciFiles["network"] + "\nconfig interface 'wg0'\n\toption proto 'wireguard'\n\toption nsp_managed '1'\n\toption nsp_owner_scope 'nsp51-deadbeefdeadbeefdeadbeefdeadbeef'\n"
	if err := os.WriteFile(filepath.Join(targetRoot, "etc/config/network"), []byte(foreignWg0), 0o600); err != nil {
		t.Fatalf("write foreign wg0: %v", err)
	}
	curS51 = s51BypassGuard
	successStagedAckCount = 0
	lastFailureStdAck = nil
	resForeign, err := executeAgent(syncCfg)
	curS51 = s51Good
	if err != nil || resForeign["ok"] != false || resForeign["status"] != "apply_failed" ||
		resForeign["rolledBack"] != false || resForeign["journalRetained"] != true ||
		resForeign["protectedPathsUntouched"] != false || resForeign["tailscaleAndNftUntouched"] != true {
		t.Fatalf("expected fail-closed unverified rollback + retained journal on foreign wg0 overwrite: res=%v err=%v", resForeign, err)
	}
	if successStagedAckCount != 0 {
		t.Fatalf("success staged-ack MUST NOT be sent when protected UCI verification fails (got %d)", successStagedAckCount)
	}
	if lastFailureStdAck == nil || lastFailureStdAck["rolledBack"] != false || lastFailureStdAck["tailscaleAndNftUntouched"] != true {
		t.Fatalf("unexpected failure standard-ack: %v", lastFailureStdAck)
	}
	assertImmutableIntact("after-foreign-wg0-mutation")
	if _, err := os.Stat(filepath.Join(targetRoot, stateDirRel, activeGenFilename)); !os.IsNotExist(err) {
		t.Fatalf("active-generation.json must NOT be written when pre-commit UCI check fails")
	}
	if _, err := os.Stat(filepath.Join(targetRoot, stateDirRel, bootManifestFilename)); !os.IsNotExist(err) {
		t.Fatalf("boot-manifest.json must NOT be written when pre-commit UCI check fails")
	}
	jRaw, err := os.ReadFile(filepath.Join(targetRoot, stateDirRel, txnJournalFilename))
	if err != nil || !strings.Contains(string(jRaw), `"rollback_unverified"`) {
		t.Fatalf("expected retained rollback_unverified journal, err=%v raw=%q", err, string(jRaw))
	}
	// Subsequent sync-apply MUST refuse while rollback_unverified journal remains!
	if _, err := executeAgent(syncCfg); err == nil || !strings.Contains(err.Error(), "previous_rollback_unverified") {
		t.Fatalf("expected previous_rollback_unverified refusal, got err=%v", err)
	}
	_ = os.Remove(filepath.Join(targetRoot, stateDirRel, txnJournalFilename))

	// 4b) Direct canonical UCI verifier checks: anonymous firewall rule reorder, passwall2 @global[0] mutation,
	//     and unallowlisted generic nsp_* section MUST all be rejected!
	writeInitialUci()
	snapBefore, err := snapshotProtectedState(targetRoot)
	if err != nil {
		t.Fatalf("snapshotProtectedState: %v", err)
	}
	allow51, err := extractVerifiedUciAllowlist(
		map[string][]byte{"/usr/local/bin/nsp-reconcile-wg-interfaces.sh": []byte(s51Good)},
		map[string]bool{"/usr/local/bin/nsp-reconcile-wg-interfaces.sh": true},
	)
	if err != nil {
		t.Fatalf("extractVerifiedUciAllowlist: %v", err)
	}
	// Generic nsp_rogue section carrying valid scope MUST STILL be rejected!
	rogueNet := initialUciFiles["network"] + "\nconfig interface 'nsp_rogue'\n\toption nsp_managed '1'\n\toption nsp_owner_scope '" + scope51 + "'\n"
	_ = os.WriteFile(filepath.Join(targetRoot, "etc/config/network"), []byte(rogueNet), 0o600)
	if err := verifyScopedUciConfigs(targetRoot, snapBefore.Uci, allow51, false); err == nil || !strings.Contains(err.Error(), "protected_uci_nonowned_mutated:network") {
		t.Fatalf("expected generic nsp_rogue rejection, got err=%v", err)
	}
	writeInitialUci()
	// Reordering two anonymous firewall rules MUST be rejected!
	reorderedFw := strings.Replace(initialUciFiles["firewall"],
		"config rule\n\toption name 'Allow-DHCP-Renew'\n\toption src 'wan'\n\toption proto 'udp'\n\toption dest_port '68'\n\toption target 'ACCEPT'\n\nconfig rule\n\toption name 'Allow-Ping'\n\toption src 'wan'\n\toption proto 'icmp'\n\toption target 'ACCEPT'",
		"config rule\n\toption name 'Allow-Ping'\n\toption src 'wan'\n\toption proto 'icmp'\n\toption target 'ACCEPT'\n\nconfig rule\n\toption name 'Allow-DHCP-Renew'\n\toption src 'wan'\n\toption proto 'udp'\n\toption dest_port '68'\n\toption target 'ACCEPT'",
		1,
	)
	_ = os.WriteFile(filepath.Join(targetRoot, "etc/config/firewall"), []byte(reorderedFw), 0o600)
	if err := verifyScopedUciConfigs(targetRoot, snapBefore.Uci, allow51, false); err == nil || !strings.Contains(err.Error(), "protected_uci_nonowned_mutated:firewall") {
		t.Fatalf("expected reordered anonymous firewall rule rejection, got err=%v", err)
	}
	writeInitialUci()
	// Mutating passwall2 @global[0].enabled to '1' MUST be rejected!
	mutatedPw := strings.Replace(initialUciFiles["passwall2"], "option enabled '0'", "option enabled '1'", 1)
	_ = os.WriteFile(filepath.Join(targetRoot, "etc/config/passwall2"), []byte(mutatedPw), 0o600)
	if err := verifyScopedUciConfigs(targetRoot, snapBefore.Uci, allow51, false); err == nil || !strings.Contains(err.Error(), "protected_uci_nonowned_mutated:passwall2") {
		t.Fatalf("expected passwall2 @global[0] mutation rejection, got err=%v", err)
	}

	// 5) When netifd cannot register new interfaces after `ubus call network reload`,
	//    agent MUST NOT blindly run ifup or restart /etc/init.d/network; keeps live bring-up explicitly pending!
	writeInitialUci()
	_ = os.WriteFile(rcEventsLog, nil, 0o600)
	_ = os.WriteFile(ubusBlockFile, []byte("block\n"), 0o600)
	resPending, err := executeAgent(syncCfg)
	_ = os.Remove(ubusBlockFile)
	if err != nil || resPending["ok"] != true || resPending["status"] != "applied_pending_local_secrets" || resPending["bootAutonomousWithoutMac"] != false {
		t.Fatalf("expected pending live ifup when netifd does not register new interfaces: res=%v err=%v", resPending, err)
	}
	pendingList, _ := resPending["pendingLocalSecretFunctions"].([]string)
	if !strings.Contains(strings.Join(pendingList, ","), "5.1_netifd_ifup_pending_netifd_interfaces_unregistered_after_reload") {
		t.Fatalf("expected explicit netifd pending marker, got %v", pendingList)
	}
	pendingRcLog, _ := os.ReadFile(rcEventsLog)
	if strings.Contains(string(pendingRcLog), "ifup ") {
		t.Fatalf("must not invoke ifup when netifd did not register interfaces:\n%s", string(pendingRcLog))
	}
	assertImmutableIntact("after-netifd-pending")
}

func TestEnsureWgRoamRuntimeDirGuards(t *testing.T) {
	actDir := mustMkPrivateTempDir(t, "nsp-rt-act-")

	// 1) Creates private 0700 <root>/var/run/nsp-wg-roam when absent; idempotent when already present.
	root1 := mustMkPrivateTempDir(t, "nsp-rt-plain-")
	cfg := agentConfig{TestActuatorDir: actDir}
	if err := ensureWgRoamRuntimeDir(cfg, root1, false); err != nil {
		t.Fatalf("plain runtime dir create failed: %v", err)
	}
	leaf1 := filepath.Join(root1, wgRoamRuntimeRelDir)
	st, err := os.Lstat(leaf1)
	if err != nil || !st.IsDir() || (st.Mode()&os.ModeSymlink) != 0 || st.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 real dir at %s, got err=%v mode=%v", leaf1, err, st)
	}
	if err := ensureWgRoamRuntimeDir(cfg, root1, false); err != nil {
		t.Fatalf("idempotent runtime dir check failed: %v", err)
	}

	// 2) Preserves OpenWrt-style /var/run -> ../tmp/run symlink parent when canonical target is owned 0700 dir.
	root2 := mustMkPrivateTempDir(t, "nsp-rt-owrt-")
	if err := os.MkdirAll(filepath.Join(root2, "tmp/run"), 0o700); err != nil {
		t.Fatalf("mkdir tmp/run: %v", err)
	}
	_ = os.Chmod(filepath.Join(root2, "tmp"), 0o700)
	_ = os.Chmod(filepath.Join(root2, "tmp/run"), 0o700)
	if err := os.Mkdir(filepath.Join(root2, "var"), 0o700); err != nil {
		t.Fatalf("mkdir var: %v", err)
	}
	if err := os.Symlink("../tmp/run", filepath.Join(root2, "var/run")); err != nil {
		t.Fatalf("symlink var/run: %v", err)
	}
	if err := ensureWgRoamRuntimeDir(cfg, root2, false); err != nil {
		t.Fatalf("openwrt symlink parent failed: %v", err)
	}
	leaf2 := filepath.Join(root2, "tmp/run/nsp-wg-roam")
	if st2, err := os.Lstat(leaf2); err != nil || !st2.IsDir() || st2.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 dir at %s, got err=%v", leaf2, err)
	}

	// 3) Preserves OpenWrt-style /var -> tmp symlink parent when /tmp/run is owned 0700 dir.
	root2b := mustMkPrivateTempDir(t, "nsp-rt-owrt-var-")
	if err := os.MkdirAll(filepath.Join(root2b, "tmp/run"), 0o700); err != nil {
		t.Fatalf("mkdir tmp/run: %v", err)
	}
	_ = os.Chmod(filepath.Join(root2b, "tmp"), 0o700)
	_ = os.Chmod(filepath.Join(root2b, "tmp/run"), 0o700)
	if err := os.Symlink("tmp", filepath.Join(root2b, "var")); err != nil {
		t.Fatalf("symlink var: %v", err)
	}
	if err := ensureWgRoamRuntimeDir(cfg, root2b, false); err != nil {
		t.Fatalf("openwrt /var->tmp parent failed: %v", err)
	}
	if st2b, err := os.Lstat(filepath.Join(root2b, "tmp/run/nsp-wg-roam")); err != nil || !st2b.IsDir() || st2b.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 dir under /tmp/run for /var->tmp layout, err=%v", err)
	}

	// 4) Refuses foreign parent symlink escaping root.
	root3 := mustMkPrivateTempDir(t, "nsp-rt-badparent-")
	outside := mustMkPrivateTempDir(t, "nsp-rt-outside-")
	_ = os.Mkdir(filepath.Join(root3, "var"), 0o700)
	_ = os.Symlink(outside, filepath.Join(root3, "var/run"))
	if err := ensureWgRoamRuntimeDir(cfg, root3, false); err == nil || !strings.Contains(err.Error(), "wg_roam_runtime_parent_untrusted") {
		t.Fatalf("expected foreign parent symlink refusal, got err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, wgRoamRuntimeLeafName)); !os.IsNotExist(err) {
		t.Fatalf("outside symlink target was mutated")
	}

	// 5) Refuses symlink leaf and regular-file conflict at /var/run/nsp-wg-roam without mutating target.
	root4 := mustMkPrivateTempDir(t, "nsp-rt-badleaf-")
	_ = os.MkdirAll(filepath.Join(root4, "var/run"), 0o700)
	_ = os.Chmod(filepath.Join(root4, "var"), 0o700)
	_ = os.Chmod(filepath.Join(root4, "var/run"), 0o700)
	_ = os.Symlink(outside, filepath.Join(root4, wgRoamRuntimeRelDir))
	if err := ensureWgRoamRuntimeDir(cfg, root4, false); err == nil || !strings.Contains(err.Error(), "wg_roam_runtime_dir_symlink_or_conflict") {
		t.Fatalf("expected symlink leaf refusal, got err=%v", err)
	}
	_ = os.Remove(filepath.Join(root4, wgRoamRuntimeRelDir))
	_ = os.WriteFile(filepath.Join(root4, wgRoamRuntimeRelDir), []byte("not-a-dir\n"), 0o600)
	if err := ensureWgRoamRuntimeDir(cfg, root4, false); err == nil || !strings.Contains(err.Error(), "wg_roam_runtime_dir_symlink_or_conflict") {
		t.Fatalf("expected file conflict refusal, got err=%v", err)
	}

	// 6) Refuses symlink lock file inside /var/run/nsp-wg-roam.
	_ = os.Symlink(filepath.Join(outside, "victim"), filepath.Join(leaf1, wgRoamLockFilename))
	if err := ensureWgRoamRuntimeDir(cfg, root1, false); err == nil || !strings.Contains(err.Error(), "wg_roam_runtime_lock_conflict") {
		t.Fatalf("expected symlink lock refusal, got err=%v", err)
	}
}

func TestBootRecoverCake56WaitingIdempotenceForeignAndPartial(t *testing.T) {
	// 0) Direct template spec parser negatives: reject non-wg0/wg1 loop, bad BW, or missing fixed CAKE template.
	if _, _, err := parseVerifiedCakeOwnedCtlSpec([]byte("#!/bin/sh\nBW=\"21mbit;rm\"\nfor dev in wg0 wg1; do\nroot cake bandwidth \"$BW\" rtt 200ms diffserv4 nat\ndone\n")); err == nil {
		t.Fatalf("expected injection BW rejection")
	}
	if _, _, err := parseVerifiedCakeOwnedCtlSpec([]byte("#!/bin/sh\nBW=\"21mbit\"\nfor dev in wg0 wg_probe wg1; do\nroot cake bandwidth \"$BW\" rtt 200ms diffserv4 nat\ndone\n")); err == nil {
		t.Fatalf("expected wg_probe scope rejection")
	}
	if _, _, err := parseVerifiedCakeOwnedCtlSpec([]byte("#!/bin/sh\nBW=\"21mbit\"\nfor dev in wg0 wg1; do\necho noop\ndone\n")); err == nil {
		t.Fatalf("expected missing fixed CAKE template rejection")
	}

	targetRoot := mustMkPrivateTempDir(t, "nsp-cake-boot-root-")
	actuatorDir, _, _, _ := setupOpenWrtTestDoubles(t, targetRoot)
	cmdLog := filepath.Join(actuatorDir, "cake-commands.log")
	tcLog := filepath.Join(actuatorDir, "tc-calls.log")
	qdiscDir := filepath.Join(actuatorDir, "qdisc")
	ubusStateDir := filepath.Join(actuatorDir, "ubus-status")
	if err := os.MkdirAll(qdiscDir, 0o700); err != nil {
		t.Fatalf("mkdir qdisc: %v", err)
	}
	if err := os.MkdirAll(ubusStateDir, 0o700); err != nil {
		t.Fatalf("mkdir ubus-status: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(targetRoot, "sys/class/net"), 0o700); err != nil {
		t.Fatalf("mkdir sys/class/net: %v", err)
	}
	// Seed wg_probe netdev + noqueue qdisc: MUST NEVER be touched by §5.6 CAKE recovery!
	if err := os.MkdirAll(filepath.Join(targetRoot, "sys/class/net/wg_probe"), 0o700); err != nil {
		t.Fatalf("mkdir wg_probe: %v", err)
	}
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg_probe"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)

	// Realistic ubus test double:
	// - `ubus list network.interface.<if>` always lists wg0, wg_probe, wg1, lan_live.
	// - `ubus call network.interface.<if> status` reads $ubusStateDir/<if> (or simulates delayed creation on poll 3!).
	delayCountFile := filepath.Join(actuatorDir, "delay-polls")
	hangUbusPrefix := filepath.Join(actuatorDir, "hang-ubus-")
	ubusDouble := `#!/bin/sh
set -eu
STATE_DIR="` + ubusStateDir + `"
DELAY_FILE="` + delayCountFile + `"
HANG_PFX="` + hangUbusPrefix + `"
case "${1:-}" in
	list)
		case "${2:-}" in
			network.interface.wg0|network.interface.wg_probe|network.interface.wg1|network.interface.lan_live)
				printf '%s\n' "$2"
				;;
		esac
		exit 0
		;;
	call)
		OBJ="${2:-}"
		METH="${3:-}"
		if [ "$METH" = "status" ]; then
			IFACE="${OBJ#network.interface.}"
			if [ -f "${HANG_PFX}${IFACE}" ]; then
				exec sleep 5
			fi
			if [ -f "$DELAY_FILE" ]; then
				N=$(cat "$DELAY_FILE" 2>/dev/null || echo 0)
				if [ "$N" -gt 1 ]; then
					printf '%s\n' "$((N - 1))" > "$DELAY_FILE"
					printf '{"up":false,"available":false}\n'
					exit 0
				else
					rm -f "$DELAY_FILE"
					printf '{"up":true,"available":true}\n' > "$STATE_DIR/wg0"
					printf '{"up":true,"available":true}\n' > "$STATE_DIR/wg1"
				fi
			fi
			if [ -f "$STATE_DIR/$IFACE" ]; then
				cat "$STATE_DIR/$IFACE"
				exit 0
			fi
			printf '{"up":false,"available":false}\n'
			exit 0
		fi
		exit 1
		;;
esac
exit 1
`
	if err := os.WriteFile(filepath.Join(actuatorDir, "ubus"), []byte(ubusDouble), 0o700); err != nil {
		t.Fatalf("write ubus double: %v", err)
	}

	// Realistic tc test double supporting show/replace + failure & silent-noop fault injection.
	failReplacePrefix := filepath.Join(actuatorDir, "fail-replace-")
	noopReplacePrefix := filepath.Join(actuatorDir, "noop-replace-")
	tcDouble := `#!/bin/sh
set -eu
QDISC_DIR="` + qdiscDir + `"
TC_LOG="` + tcLog + `"
FAIL_PFX="` + failReplacePrefix + `"
NOOP_PFX="` + noopReplacePrefix + `"
printf '%s\n' "$*" >> "$TC_LOG"
if [ "${1:-}" = "qdisc" ] && [ "${2:-}" = "show" ] && [ "${3:-}" = "dev" ]; then
	DEV="${4:-}"
	[ -f "$QDISC_DIR/$DEV" ] || { echo "Cannot find device \"$DEV\"" >&2; exit 1; }
	cat "$QDISC_DIR/$DEV"
	exit 0
fi
if [ "${1:-}" = "qdisc" ] && [ "${2:-}" = "replace" ] && [ "${3:-}" = "dev" ]; then
	DEV="${4:-}"
	if [ -f "${FAIL_PFX}${DEV}" ]; then
		echo "RTNETLINK answers: Operation not supported" >&2
		exit 2
	fi
	if [ -f "${NOOP_PFX}${DEV}" ]; then
		exit 0
	fi
	# Expect exact fixed argv: qdisc replace dev <dev> root cake bandwidth <bw> rtt 200ms diffserv4 nat
	if [ "${5:-}" != "root" ] || [ "${6:-}" != "cake" ] || [ "${7:-}" != "bandwidth" ] || \
		[ "${9:-}" != "rtt" ] || [ "${10:-}" != "200ms" ] || [ "${11:-}" != "diffserv4" ] || [ "${12:-}" != "nat" ]; then
		echo "unexpected tc args: $*" >&2
		exit 3
	fi
	BW_CAP=$(printf '%s' "${8:-}" | sed 's/mbit$/Mbit/; s/kbit$/Kbit/; s/gbit$/Gbit/')
	printf 'qdisc cake 8001: root refcnt 2 bandwidth %s diffserv4 triple-isolate nat nowash rtt 200.0ms noatm overhead 0\n' "$BW_CAP" > "$QDISC_DIR/$DEV"
	exit 0
fi
exit 4
`
	if err := os.WriteFile(filepath.Join(actuatorDir, "tc"), []byte(tcDouble), 0o700); err != nil {
		t.Fatalf("write tc double: %v", err)
	}

	// Seed verified same-generation active-generation.json + boot-manifest.json + exact real §5.6 script body!
	realCake56Body := strings.Join([]string{
		"#!/bin/sh",
		"# Section 5.6 — Owned-only CAKE apply/stop/rollback helper strictly scoped to wg0 and wg1.",
		"set -eu",
		`BW="21mbit"`,
		`TC_BIN="/usr/libexec/tc-full"`,
		`[ -x "$TC_BIN" ] || TC_BIN="/sbin/tc"`,
		`ACTION="${1:-dry-run}"`,
		"for dev in wg0 wg1; do",
		`    case "$ACTION" in`,
		"        apply)",
		`            [ "${NSP_CAKE_HOTPLUG_ENABLED:-0}" = "1" ] || { echo 'cake apply disabled by default' >&2; exit 0; }`,
		`            [ -d "/sys/class/net/$dev" ] && "$TC_BIN" qdisc replace dev "$dev" root cake bandwidth "$BW" rtt 200ms diffserv4 nat 2>/dev/null || true`,
		"            ;;",
		"    esac",
		"done",
		"",
	}, "\n")
	singBoxInit := "#!/bin/sh /etc/rc.common\nSTART=95\nUSE_PROCD=1\nstart_service() {\n\tprocd_open_instance tunnel\n\tprocd_close_instance\n}\n"
	wgRoamInit := "#!/bin/sh /etc/rc.common\nSTART=99\nSTOP=10\nUSE_PROCD=1\nstart_service() {\n\tprocd_open_instance main\n\tprocd_close_instance\n}\n"
	wgRoamCtl := "#!/bin/sh\nexit 0\n"

	ownedBodies := map[string]struct {
		target, mode, body string
	}{
		"init.d/sing-box-live":                     {"/etc/init.d/sing-box-live", "0700", singBoxInit},
		"bin/wg-roam-ctl.sh":                       {"/usr/local/bin/wg-roam-ctl.sh", "0700", wgRoamCtl},
		"init.d/wg-roam":                           {"/etc/init.d/wg-roam", "0700", wgRoamInit},
		"master-supplement/5.6-cake/cake-owned-ctl.sh": {"/usr/local/bin/nsp-cake-owned-ctl.sh", "0700", realCake56Body},
	}
	ownedMeta := map[string]ownedFileMeta{}
	for rel, spec := range ownedBodies {
		full := filepath.Join(targetRoot, strings.TrimPrefix(spec.target, "/"))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(spec.body), 0o700); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		ownedMeta[rel] = ownedFileMeta{
			IntendedTargetPath: spec.target,
			Mode:               spec.mode,
			Sha256:             sha256Hex([]byte(spec.body)),
		}
	}

	secretsDir := filepath.Join(targetRoot, defaultSecretsRelDir)
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	for _, kf := range []string{"wg0.key", "wg_probe.key", "wg1.key"} {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		_ = os.WriteFile(filepath.Join(secretsDir, kf), []byte(base64.StdEncoding.EncodeToString(k.Bytes())+"\n"), 0o600)
	}

	commit := sha256Hex([]byte("cake-boot-order-commit-1"))
	stateDir := filepath.Join(targetRoot, stateDirRel)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	activeDoc := activeDurableState{
		SchemaVersion:            1,
		DeliveryID:               "55555555-5555-4555-8555-555555555555",
		DeviceID:                 "66666666-6666-4666-8666-666666666666",
		Generation:               1,
		ConfigurationVersion:     sha256Hex([]byte("cake-cfg-v1")),
		OrderBindingCommitment:   commit,
		BootAutonomousWithoutMac: true,
		BootOwnerService:         bootOwnerServiceName,
		OwnedInterfaces:          []string{"wg0", "wg_probe", "wg1"},
		OwnedFiles:               ownedMeta,
		AppliedAt:                "2026-12-16T05:00:00Z",
	}
	bootDoc := bootManifestDoc{
		SchemaVersion:            1,
		BootAutonomousWithoutMac: true,
		BootOwnerService:         bootOwnerServiceName,
		Generation:               1,
		OrderBindingCommitment:   commit,
		OwnedInterfaces:          []string{"wg0", "wg_probe", "wg1"},
		WrittenAt:                "2026-12-16T05:00:00Z",
	}
	activeBytes, _ := json.MarshalIndent(activeDoc, "", "  ")
	bootBytes, _ := json.MarshalIndent(bootDoc, "", "  ")
	_ = os.WriteFile(filepath.Join(stateDir, activeGenFilename), append(activeBytes, '\n'), 0o600)
	_ = os.WriteFile(filepath.Join(stateDir, bootManifestFilename), append(bootBytes, '\n'), 0o600)

	bootCfg := agentConfig{
		Mode:            "boot-recover",
		TargetRoot:      targetRoot,
		TestActuatorDir: actuatorDir,
		CommandLogFile:  cmdLog,
	}

	// 1) Delayed async wg0/wg1 creation: netdevs appear 40ms after boot-recover starts AND ubus
	//    reports up=false for 2 polls before up=true; boot-recover waits boundedly, attaches fixed
	//    CAKE to wg0 & wg1, verifies real readback, and NEVER touches wg_probe!
	_ = os.WriteFile(delayCountFile, []byte("2\n"), 0o600)
	asyncNetdevDone := make(chan struct{})
	time.AfterFunc(40*time.Millisecond, func() {
		_ = os.MkdirAll(filepath.Join(targetRoot, "sys/class/net/wg0"), 0o700)
		_ = os.MkdirAll(filepath.Join(targetRoot, "sys/class/net/wg1"), 0o700)
		_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
		_ = os.WriteFile(filepath.Join(qdiscDir, "wg1"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
		close(asyncNetdevDone)
	})
	res1, err := executeAgent(bootCfg)
	<-asyncNetdevDone
	if err != nil {
		t.Fatalf("case 1 boot-recover error: %v", err)
	}
	if res1["ok"] != true {
		t.Fatalf("case 1 expected ok=true, got %+v", res1)
	}
	rep1, ok := res1["cakeRecovery"].(*bootCakeRecoveryReport)
	if !ok || rep1.OverallStatus != "verified_both" || rep1.Bandwidth != "21mbit" || !rep1.ProbeUntouched ||
		rep1.Interfaces["wg0"].Status != "applied_verified" || rep1.Interfaces["wg1"].Status != "applied_verified" {
		t.Fatalf("case 1 unexpected cakeRecovery: %+v", rep1)
	}
	tcLogBytes1, _ := os.ReadFile(tcLog)
	if strings.Contains(string(tcLogBytes1), "wg_probe") {
		t.Fatalf("wg_probe MUST NEVER be touched by tc:\n%s", string(tcLogBytes1))
	}
	if probeQ, _ := os.ReadFile(filepath.Join(qdiscDir, "wg_probe")); !strings.Contains(string(probeQ), "qdisc noqueue") {
		t.Fatalf("wg_probe qdisc mutated: %q", string(probeQ))
	}

	// 2) Manual/existing matching CAKE already attached -> idempotent keep, ZERO `tc replace` calls!
	_ = os.WriteFile(tcLog, nil, 0o600)
	res2, err := executeAgent(bootCfg)
	if err != nil || res2["ok"] != true {
		t.Fatalf("case 2 idempotent boot-recover failed: res=%+v err=%v", res2, err)
	}
	rep2 := res2["cakeRecovery"].(*bootCakeRecoveryReport)
	if rep2.OverallStatus != "verified_both" ||
		rep2.Interfaces["wg0"].Status != "already_matching_idempotent" ||
		rep2.Interfaces["wg1"].Status != "already_matching_idempotent" {
		t.Fatalf("case 2 expected already_matching_idempotent on both, got %+v", rep2)
	}
	tcLogBytes2, _ := os.ReadFile(tcLog)
	if strings.Contains(string(tcLogBytes2), "replace") {
		t.Fatalf("case 2 idempotent match MUST NOT call tc replace:\n%s", string(tcLogBytes2))
	}

	// 3) Foreign root qdisc (fq_codel & mismatched CAKE) on wg1 while wg0 is noqueue ->
	//    applies wg0, REFUSES to overwrite wg1, reports explicit partial error (ok=false)!
	for _, foreignQ := range []string{
		"qdisc fq_codel 8002: root refcnt 2 limit 10240p\n",
		"qdisc cake 8003: root refcnt 2 bandwidth 10Mbit diffserv4 triple-isolate nonat rtt 100ms\n",
	} {
		_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
		_ = os.WriteFile(filepath.Join(qdiscDir, "wg1"), []byte(foreignQ), 0o600)
		res3, err := executeAgent(bootCfg)
		if err != nil {
			t.Fatalf("case 3 unexpected hard err: %v", err)
		}
		if res3["ok"] != false || res3["errorCode"] != "boot_cake_56_partial" {
			t.Fatalf("case 3 expected ok=false boot_cake_56_partial, got %+v", res3)
		}
		rep3 := res3["cakeRecovery"].(*bootCakeRecoveryReport)
		if rep3.OverallStatus != "partial" ||
			rep3.Interfaces["wg0"].Status != "applied_verified" ||
			rep3.Interfaces["wg1"].Status != "skipped_foreign_qdisc" ||
			rep3.Interfaces["wg1"].ErrorCode != "foreign_or_unknown_root_qdisc" {
			t.Fatalf("case 3 unexpected partial report: %+v", rep3)
		}
		gotWg1Q, _ := os.ReadFile(filepath.Join(qdiscDir, "wg1"))
		if string(gotWg1Q) != foreignQ {
			t.Fatalf("case 3 foreign wg1 qdisc was overwritten: got=%q want=%q", string(gotWg1Q), foreignQ)
		}
	}

	// 4) Bounded timeout when wg1 netdev never appears -> applies wg0, reports partial timeout (no hang)!
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.RemoveAll(filepath.Join(targetRoot, "sys/class/net/wg1"))
	res4, err := executeAgent(bootCfg)
	if err != nil || res4["ok"] != false || res4["errorCode"] != "boot_cake_56_partial" {
		t.Fatalf("case 4 expected partial timeout, got res=%+v err=%v", res4, err)
	}
	rep4 := res4["cakeRecovery"].(*bootCakeRecoveryReport)
	if rep4.Interfaces["wg0"].Status != "applied_verified" || rep4.Interfaces["wg1"].ErrorCode != "netdev_not_present_timeout" {
		t.Fatalf("case 4 unexpected timeout report: %+v", rep4)
	}
	_ = os.MkdirAll(filepath.Join(targetRoot, "sys/class/net/wg1"), 0o700)

	// 5a) tc replace failure on wg0 -> explicit tc_qdisc_replace_failed (never swallowed)!
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg1"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(failReplacePrefix+"wg0", []byte("1"), 0o600)
	res5a, err := executeAgent(bootCfg)
	_ = os.Remove(failReplacePrefix + "wg0")
	if err != nil || res5a["ok"] != false || res5a["errorCode"] != "boot_cake_56_partial" {
		t.Fatalf("case 5a expected partial on tc replace failure, got res=%+v err=%v", res5a, err)
	}
	rep5a := res5a["cakeRecovery"].(*bootCakeRecoveryReport)
	if rep5a.Interfaces["wg0"].ErrorCode != "tc_qdisc_replace_failed" || rep5a.Interfaces["wg1"].Status != "applied_verified" {
		t.Fatalf("case 5a unexpected report: %+v", rep5a)
	}

	// 5b) Silent no-op tc replace (exit 0 but readback stays noqueue) -> caught by real readback as cake_readback_mismatch!
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(noopReplacePrefix+"wg0", []byte("1"), 0o600)
	res5b, err := executeAgent(bootCfg)
	_ = os.Remove(noopReplacePrefix + "wg0")
	if err != nil || res5b["ok"] != false || res5b["errorCode"] != "boot_cake_56_partial" {
		t.Fatalf("case 5b expected partial on readback mismatch, got res=%+v err=%v", res5b, err)
	}
	rep5b := res5b["cakeRecovery"].(*bootCakeRecoveryReport)
	if rep5b.Interfaces["wg0"].ErrorCode != "cake_readback_mismatch" || rep5b.Interfaces["wg1"].Status != "already_matching_idempotent" {
		t.Fatalf("case 5b unexpected report: %+v", rep5b)
	}

	// 6) Blocking ubus status call on wg0 (exec sleep 5) while wg1 is healthy noqueue ->
	//    bounded by shared overall deadline (<1.2s, never 5s!), wg1 STILL succeeds without misclassification!
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg1"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(hangUbusPrefix+"wg0", []byte("1"), 0o600)
	startHang := time.Now()
	res6, err := executeAgent(bootCfg)
	elapsedHang := time.Since(startHang)
	_ = os.Remove(hangUbusPrefix + "wg0")
	if err != nil || res6["ok"] != false || res6["errorCode"] != "boot_cake_56_partial" {
		t.Fatalf("case 6 expected bounded partial failure on hanging wg0 ubus, got res=%+v err=%v", res6, err)
	}
	if elapsedHang > 1200*time.Millisecond {
		t.Fatalf("case 6 wait exceeded shared overall deadline: elapsed=%v", elapsedHang)
	}
	rep6 := res6["cakeRecovery"].(*bootCakeRecoveryReport)
	if rep6.OverallStatus != "partial" ||
		rep6.Interfaces["wg0"].ErrorCode != "ubus_interface_status_failed_timeout" ||
		rep6.Interfaces["wg1"].Status != "applied_verified" {
		t.Fatalf("case 6 unexpected report: %+v", rep6)
	}

	// 7) Missing ubus binary on executing tc path MUST NOT assume up from sysfs alone!
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg0"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(qdiscDir, "wg1"), []byte("qdisc noqueue 0: root refcnt 2\n"), 0o600)
	_ = os.WriteFile(tcLog, nil, 0o600)
	ubusBackup := filepath.Join(actuatorDir, "ubus.bak")
	if err := os.Rename(filepath.Join(actuatorDir, "ubus"), ubusBackup); err != nil {
		t.Fatalf("rename ubus: %v", err)
	}
	defer func() { _ = os.Rename(ubusBackup, filepath.Join(actuatorDir, "ubus")) }()
	res7, err := executeAgent(bootCfg)
	if err != nil || res7["ok"] != false || res7["errorCode"] != "boot_cake_56_failed" {
		t.Fatalf("case 7 expected fail-closed when ubus is missing on executing tc path, got res=%+v err=%v", res7, err)
	}
	rep7 := res7["cakeRecovery"].(*bootCakeRecoveryReport)
	if rep7.OverallStatus != "failed" ||
		rep7.Interfaces["wg0"].ErrorCode != "ubus_binary_missing" ||
		rep7.Interfaces["wg1"].ErrorCode != "ubus_binary_missing" {
		t.Fatalf("case 7 unexpected missing-ubus report: %+v", rep7)
	}
	if tcBytes7, _ := os.ReadFile(tcLog); len(strings.TrimSpace(string(tcBytes7))) != 0 {
		t.Fatalf("case 7 must not run tc when ubus is missing:\n%s", string(tcBytes7))
	}
}

func TestSection58OptInSharedLanBundleAndUciProtection(t *testing.T) {
	scopeOptIn := "nsp58-abcdef0123456789abcdef0123456789"
	scopeOther := "nsp58-99999999999999999999999999999999"

	legacyReconcile58 := strings.Join([]string{
		"#!/bin/sh",
		`OWNER_SCOPE="` + scopeOptIn + `"`,
		"reconcile_uci set passwall2.nsp_app_e1_r2=nodes",
		"reconcile_uci set passwall2.nsp_app_e1_r2.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_app_e1_r2.nsp_owner_scope='" + scopeOptIn + "'",
		"reconcile_uci set passwall2.nsp_pw_shunt=nodes",
		"reconcile_uci set passwall2.nsp_pw_shunt.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_pw_shunt.nsp_owner_scope='" + scopeOptIn + "'",
		"reconcile_uci set passwall2.nsp_acl_live_bypass=acl_rule",
		"reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_owner_scope='" + scopeOptIn + "'",
	}, "\n") + "\n"

	optInReconcile58 := strings.Join([]string{
		"#!/bin/sh",
		`OWNER_SCOPE="` + scopeOptIn + `"`,
		"reconcile_uci set passwall2.nsp_shunt_live_relay_direct=shunt_rules",
		"reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_owner_scope='" + scopeOptIn + "'",
		"reconcile_uci set passwall2.nsp_shunt_private_direct=shunt_rules",
		"reconcile_uci set passwall2.nsp_shunt_private_direct.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_shunt_private_direct.nsp_owner_scope='" + scopeOptIn + "'",
		"reconcile_uci set passwall2.nsp_pw_shunt=nodes",
		"reconcile_uci set passwall2.nsp_pw_shunt.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_pw_shunt.nsp_owner_scope='" + scopeOptIn + "'",
		"reconcile_uci set passwall2.nsp_pw_shunt.enable_geoview_ip='0'",
		"reconcile_uci set passwall2.nsp_acl_live_bypass=acl_rule",
		"reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_owner_scope='" + scopeOptIn + "'",
		"reconcile_uci set passwall2.nsp_acl_live_src=acl_rule",
		"reconcile_uci set passwall2.nsp_acl_live_src.nsp_managed='1'",
		"reconcile_uci set passwall2.nsp_acl_live_src.nsp_owner_scope='" + scopeOptIn + "'",
	}, "\n") + "\n"

	makeEnableHelper := func(scope string) string {
		return strings.Join([]string{
			"#!/bin/sh",
			`ENABLE_ALLOWED="${NSP_PASSWALL2_SHARED_LAN_ENABLE:-0}"`,
			`OWNER_SCOPE="` + scope + `"`,
			`[ "$(uci -q get passwall2.nsp_pw_shunt.enable_geoview_ip)" = "0" ] || exit 1`,
			"uci set passwall2.@global[0].localhost_proxy='0'",
		}, "\n") + "\n"
	}

	bTrue := true
	bFalse := false
	core := &coreDeliveryBundle{
		DeliveryID:           "11111111-1111-4111-8111-111111111111",
		DeviceID:             "22222222-2222-4222-8222-222222222222",
		Generation:           3,
		ConfigurationVersion: strings.Repeat("a", 64),
		MasterSha256:         strings.Repeat("b", 64),
		StageBundleSha256:    strings.Repeat("c", 64),
	}
	buildStdRaw := func(files []stdBundleFile) []byte {
		type mEntry struct {
			RelativePath string `json:"relativePath"`
			Sha256       string `json:"sha256"`
		}
		entries := make([]mEntry, 0, len(files))
		for _, f := range files {
			entries = append(entries, mEntry{RelativePath: f.RelativePath, Sha256: f.Sha256})
		}
		suppSha := strings.Repeat("d", 64)
		commit := strings.Repeat("e", 64)
		manifestBytes, _ := json.Marshal(map[string]any{
			"kind":                   stdSupplementKind,
			"orderBindingCommitment": commit,
			"supplementBundleSha256": suppSha,
			"masterProvenance":       map[string]any{"masterSha256": core.MasterSha256},
			"files":                  entries,
		})
		allFiles := append([]stdBundleFile{}, files...)
		allFiles = append(allFiles, stdBundleFile{
			Section:            "5.10",
			RelativePath:       stdSupplementManifest,
			IntendedTargetPath: "/etc/nsp-master/supplement-manifest.json",
			Mode:               "0600",
			Syntax:             "json",
			Content:            string(manifestBytes),
			Sha256:             sha256Hex(manifestBytes),
		})
		raw, _ := json.Marshal(stdDeliveryBundle{
			Kind:                                stdBundleKind,
			SchemaVersion:                       1,
			DeliveryID:                          core.DeliveryID,
			DeviceID:                            core.DeviceID,
			Generation:                          core.Generation,
			ConfigurationVersion:                core.ConfigurationVersion,
			MasterSha256:                        core.MasterSha256,
			StageBundleSha256:                   core.StageBundleSha256,
			SupplementBundleSha256:              suppSha,
			OrderBindingCommitment:              commit,
			DeliveryNonce:                       strings.Repeat("f", 64),
			StagedOnly:                          &bTrue,
			Activated:                           &bFalse,
			DevicePrivateKeysIncluded:           &bFalse,
			IndependentSixRequiredForActivation: &bTrue,
			Files:                               allFiles,
		})
		return raw
	}

	enableOK := makeEnableHelper(scopeOptIn)
	// 1a) Opt-in 5.8 reconcile + same-scope enable-passwall2-shared-lan.sh MUST pass fixed allowlist validation.
	if _, _, err := verifyStandardBundle(buildStdRaw([]stdBundleFile{
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-reconcile-passwall2-daily.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            optInReconcile58,
			Sha256:             sha256Hex([]byte(optInReconcile58)),
		},
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            enableOK,
			Sha256:             sha256Hex([]byte(enableOK)),
		},
	}), core); err != nil {
		t.Fatalf("expected valid opt-in 5.8 bundle to verify, got err=%v", err)
	}

	// 1b) Sneaking enable-passwall2-shared-lan.sh into a legacy (non-opt-in) bundle MUST fail closed.
	if _, _, err := verifyStandardBundle(buildStdRaw([]stdBundleFile{
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-reconcile-passwall2-daily.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            legacyReconcile58,
			Sha256:             sha256Hex([]byte(legacyReconcile58)),
		},
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            enableOK,
			Sha256:             sha256Hex([]byte(enableOK)),
		},
	}), core); err == nil || !strings.Contains(err.Error(), "std_bundle_shared_lan_helper_requires_opt_in_58") {
		t.Fatalf("expected legacy bundle with shared-lan helper to fail closed, got err=%v", err)
	}

	// 1c) Mismatched OWNER_SCOPE on enable-passwall2-shared-lan.sh MUST fail closed.
	enableWrongScope := makeEnableHelper(scopeOther)
	if _, _, err := verifyStandardBundle(buildStdRaw([]stdBundleFile{
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/reconcile-passwall2-daily.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-reconcile-passwall2-daily.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            optInReconcile58,
			Sha256:             sha256Hex([]byte(optInReconcile58)),
		},
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            enableWrongScope,
			Sha256:             sha256Hex([]byte(enableWrongScope)),
		},
	}), core); err == nil || !strings.Contains(err.Error(), "std_bundle_shared_lan_helper_scope_mismatch") {
		t.Fatalf("expected mismatched-scope shared-lan helper to fail closed, got err=%v", err)
	}

	// 1d) Arbitrary unallowlisted path MUST still fail closed.
	if _, _, err := verifyStandardBundle(buildStdRaw([]stdBundleFile{
		{
			Section:            "5.8",
			RelativePath:       "master-supplement/5.8-passwall2/arbitrary-extra.sh",
			IntendedTargetPath: "/usr/local/bin/nsp-arbitrary-extra.sh",
			Mode:               "0700",
			Syntax:             "sh",
			Content:            "#!/bin/sh\nexit 0\n",
			Sha256:             sha256Hex([]byte("#!/bin/sh\nexit 0\n")),
		},
	}), core); err == nil || !strings.Contains(err.Error(), "std_bundle_file_invalid") {
		t.Fatalf("expected arbitrary file path to fail closed, got err=%v", err)
	}

	// 2) UCI parsing + protection: opt-in allows ONLY declared same-scope nsp_shunt_private_direct & nsp_acl_live_src;
	//    legacy script rejects them, wrong scope rejects them, and @global[0] stays 100% protected!
	root := mustMkPrivateTempDir(t, "nsp-go-58-uci-")
	cfgDir := filepath.Join(root, "etc/config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	basePw2 := strings.Join([]string{
		"config global",
		"\toption enabled '0'",
		"\toption acl_enable '0'",
		"\toption localhost_proxy '0'",
		"",
		"config nodes 'existing_user_node'",
		"\toption remarks 'KeepMe'",
		"",
	}, "\n")
	pw2Path := filepath.Join(cfgDir, "passwall2")
	if err := os.WriteFile(pw2Path, []byte(basePw2), 0o600); err != nil {
		t.Fatalf("write base passwall2: %v", err)
	}
	beforeSnap, err := snapshotProtectedState(root)
	if err != nil {
		t.Fatalf("snapshot before: %v", err)
	}

	optInAllow, err := extractVerifiedUciAllowlist(
		map[string][]byte{"/usr/local/bin/nsp-reconcile-passwall2-daily.sh": []byte(optInReconcile58)},
		map[string]bool{"/usr/local/bin/nsp-reconcile-passwall2-daily.sh": true},
	)
	if err != nil {
		t.Fatalf("extract opt-in allowlist: %v", err)
	}
	legacyAllow, err := extractVerifiedUciAllowlist(
		map[string][]byte{"/usr/local/bin/nsp-reconcile-passwall2-daily.sh": []byte(legacyReconcile58)},
		map[string]bool{"/usr/local/bin/nsp-reconcile-passwall2-daily.sh": true},
	)
	if err != nil {
		t.Fatalf("extract legacy allowlist: %v", err)
	}

	optInCommittedPw2 := basePw2 + strings.Join([]string{
		"config shunt_rules 'nsp_shunt_live_relay_direct'",
		"\toption nsp_managed '1'",
		"\toption nsp_owner_scope '" + scopeOptIn + "'",
		"\toption ip_list '192.0.2.121/32",
		"192.0.2.122/32'",
		"",
		"config shunt_rules 'nsp_shunt_private_direct'",
		"\toption nsp_managed '1'",
		"\toption nsp_owner_scope '" + scopeOptIn + "'",
		"\toption ip_list '127.0.0.0/8",
		"100.64.0.0/10'",
		"",
		"config acl_rule 'nsp_acl_live_src'",
		"\toption nsp_managed '1'",
		"\toption nsp_owner_scope '" + scopeOptIn + "'",
		"\tlist sources '192.168.50.0/24'",
		"\toption mode '0'",
		"",
	}, "\n")
	if err := os.WriteFile(pw2Path, []byte(optInCommittedPw2), 0o600); err != nil {
		t.Fatalf("write opt-in passwall2: %v", err)
	}
	if err := verifyScopedUciConfigs(root, beforeSnap.Uci, optInAllow, false); err != nil {
		t.Fatalf("expected opt-in same-scope passwall2 UCI (with real LF ip_list & list sources) to pass, got err=%v", err)
	}
	// Legacy script allowlist MUST reject nsp_shunt_private_direct / nsp_acl_live_src!
	if err := verifyScopedUciConfigs(root, beforeSnap.Uci, legacyAllow, false); err == nil {
		t.Fatalf("expected legacy allowlist to reject undeclared nsp_shunt_private_direct/nsp_acl_live_src")
	}
	// Wrong owner scope on nsp_acl_live_src MUST be rejected even with opt-in allowlist!
	wrongScopePw2 := strings.Replace(optInCommittedPw2, "\toption nsp_owner_scope '"+scopeOptIn+"'\n\tlist sources", "\toption nsp_owner_scope '"+scopeOther+"'\n\tlist sources", 1)
	_ = os.WriteFile(pw2Path, []byte(wrongScopePw2), 0o600)
	if err := verifyScopedUciConfigs(root, beforeSnap.Uci, optInAllow, false); err == nil {
		t.Fatalf("expected wrong-scope nsp_acl_live_src to fail closed")
	}
	// Mutating passwall2.@global[0] MUST ALWAYS fail closed even with opt-in allowlist!
	globalMutatedPw2 := strings.Replace(optInCommittedPw2, "\toption enabled '0'", "\toption enabled '1'", 1)
	_ = os.WriteFile(pw2Path, []byte(globalMutatedPw2), 0o600)
	if err := verifyScopedUciConfigs(root, beforeSnap.Uci, optInAllow, false); err == nil {
		t.Fatalf("expected passwall2.@global[0] mutation to fail closed")
	}
}

func TestWorkerKexPoPV1AndWorkerConfigSupplementTarget(t *testing.T) {
	devPrivRaw, err := decodeCanonicalKey32("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=")
	if err != nil {
		t.Fatalf("decode devPriv: %v", err)
	}
	devPriv, err := ecdh.X25519().NewPrivateKey(devPrivRaw)
	if err != nil {
		t.Fatalf("new x25519 key: %v", err)
	}
	pubB64, proofHex, err := computeWorkerKexPoPHex(
		devPriv,
		"WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns=",
		"11111111-2222-4333-8444-555555555555",
		"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		1,
		strings.Repeat("a", 64),
		strings.Repeat("b", 64),
		strings.Repeat("c", 64),
		strings.Repeat("d", 64),
	)
	if err != nil {
		t.Fatalf("computeWorkerKexPoPHex: %v", err)
	}
	if pubB64 != "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=" {
		t.Fatalf("worker pub mismatch: got %s", pubB64)
	}
	if proofHex != "d019f124ce132f753a6af6888da6b8df8a1c98f3ddbb30ece9e0acaceb422dc4" {
		t.Fatalf("worker PoP proof mismatch: got %s", proofHex)
	}
	for rel, wantTarget := range map[string]string{
		"master-supplement/5.10-observability/worker-config.json":        "/etc/nsp-speedtest/worker.json",
		"master-supplement/5.10-observability/xr30-idle-speedtest.sh":    "/etc/nsp-speedtest/xr30-idle-speedtest.sh",
		"master-supplement/5.10-observability/xr30-live-rec-readonly.sh": "/etc/nsp-speedtest/xr30-live-rec-readonly.sh",
	} {
		if got := supplementTargetByRelPath[rel]; got != wantTarget {
			t.Fatalf("%s target mismatch: got %s want %s", rel, got, wantTarget)
		}
		if _, err := assertNotProtectedTarget(wantTarget); err != nil {
			t.Fatalf("%s should be allowed: %v", wantTarget, err)
		}
	}
	workerJSON := `{"schema_version":1,"kind":"xr30_speedtest_worker_config_v1","enabled":true,"auth_mode":"x25519_hkdf_v2_1","worker_private_key_file":"/etc/nsp-secrets/worker_x25519.key"}`
	if placeholderRe.MatchString(workerJSON) || privateKeyRe.MatchString(workerJSON) {
		t.Fatalf("valid non-secret worker.json falsely tripped forbidden content check")
	}
}

func makeRealAlignedFeatureScripts(scope52, scope58 string) (s52, s58OptIn, s58Enable string) {
	guardBody := `assert_owned_or_absent() {
	local target="$1" existing owned scope
	existing=$(uci -q get "$target" 2>/dev/null || true)
	if [ -n "$existing" ]; then
		owned=$(uci -q get "${target}.nsp_managed" 2>/dev/null || true)
		scope=$(uci -q get "${target}.nsp_owner_scope" 2>/dev/null || true)
		if [ "$owned" != "1" ] || [ "$scope" != "$OWNER_SCOPE" ]; then exit 1; fi
	fi
}
preflight_all_owned_or_absent() {
	for sec in "$@"; do assert_owned_or_absent "$sec"; done
}
delete_owned_only() {
	local target="$1" existing owned scope
	existing=$(uci -q get "$target" 2>/dev/null || true)
	[ -n "$existing" ] || return 0
	owned=$(uci -q get "${target}.nsp_managed" 2>/dev/null || true)
	scope=$(uci -q get "${target}.nsp_owner_scope" 2>/dev/null || true)
	if [ "$owned" != "1" ] || [ "$scope" != "$OWNER_SCOPE" ]; then exit 1; fi
	reconcile_uci delete "$target"
}
`
	s52 = `#!/bin/sh
set -eu
ACTION="${1:-dry-run}"
APPLY_ALLOWED="${NSP_MASTER_FRESH_DEVICE_APPLY:-0}"
OWNER_SCOPE="` + scope52 + `"
LOCAL_PSK_FILE="${NSP_WLAN_PSK_FILE:-/etc/nsp-secrets/live-wlan-psk.env}"
OWNED_NET="network.nsp_br_live network.lan_live"
OWNED_DHCP="dhcp.lan_live"
OWNED_WIFI="wireless.nsp_live_5g wireless.nsp_daily_5g"
OWNED_FW="firewall.nsp_zone_lan_live firewall.nsp_zone_live_wg firewall.nsp_fwd_live_to_wg firewall.nsp_rule_live_dhcp67 firewall.nsp_redirect_live_dns53 firewall.nsp_rule_live_reject_dot853 firewall.nsp_rule_live_reject_ipv6"
reconcile_uci() { [ "$ACTION" != "dry-run" ] && [ "$APPLY_ALLOWED" = "1" ] && uci "$@"; }
` + guardBody + `
case "$ACTION" in
	apply)
		LIVE_SSID_DISABLED='1'
		DAILY_SSID_DISABLED='1'
		LIVE_PSK=''
		DAILY_PSK=''
		WLAN_AUTH_FILE="${NSP_WLAN_AUTH_FILE:-/.nsp-standard-state/wlan.authorized}"
		preflight_all_owned_or_absent $OWNED_NET $OWNED_DHCP $OWNED_WIFI $OWNED_FW
		if [ -f "$LOCAL_PSK_FILE" ] && [ ! -L "$LOCAL_PSK_FILE" ]; then
			LIVE_PSK=$(awk '/^LIVE_PSK=/{sub(/^LIVE_PSK=/,""); print; exit}' "$LOCAL_PSK_FILE" 2>/dev/null | tr -d '\r\n')
			DAILY_PSK=$(awk '/^DAILY_PSK=/{sub(/^DAILY_PSK=/,""); print; exit}' "$LOCAL_PSK_FILE" 2>/dev/null | tr -d '\r\n')
		fi
		if [ "${NSP_WLAN_ENABLE_ALLOWED:-0}" = "1" ] && [ -f "$WLAN_AUTH_FILE" ] && [ ! -L "$WLAN_AUTH_FILE" ] && [ "$(tr -d '\r\n' < "$WLAN_AUTH_FILE" 2>/dev/null)" = "NSP_WLAN_AUTHORIZED=1" ] && [ "${#LIVE_PSK}" -ge 8 ] && [ "${#DAILY_PSK}" -ge 8 ]; then
			LIVE_SSID_DISABLED='0'
			DAILY_SSID_DISABLED='0'
		fi
		reconcile_uci set network.nsp_br_live=device
		reconcile_uci set network.nsp_br_live.nsp_managed='1'
		reconcile_uci set network.nsp_br_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set network.lan_live=interface
		reconcile_uci set network.lan_live.nsp_managed='1'
		reconcile_uci set network.lan_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set network.lan_live.auto='0'
		reconcile_uci set dhcp.lan_live=dhcp
		reconcile_uci set dhcp.lan_live.nsp_managed='1'
		reconcile_uci set dhcp.lan_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set wireless.nsp_live_5g=wifi-iface
		reconcile_uci set wireless.nsp_live_5g.nsp_managed='1'
		reconcile_uci set wireless.nsp_live_5g.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set wireless.nsp_live_5g.device='radio1'
		reconcile_uci set wireless.nsp_live_5g.network='lan_live'
		reconcile_uci set wireless.nsp_live_5g.encryption='psk2'
		reconcile_uci set wireless.nsp_live_5g.disabled="$LIVE_SSID_DISABLED"
		if [ -n "$LIVE_PSK" ]; then reconcile_uci set "wireless.nsp_live_5g.key=$LIVE_PSK"; fi
		reconcile_uci set wireless.nsp_daily_5g=wifi-iface
		reconcile_uci set wireless.nsp_daily_5g.nsp_managed='1'
		reconcile_uci set wireless.nsp_daily_5g.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set wireless.nsp_daily_5g.device='radio1'
		reconcile_uci set wireless.nsp_daily_5g.network='lan'
		reconcile_uci set wireless.nsp_daily_5g.encryption='psk2'
		reconcile_uci set wireless.nsp_daily_5g.disabled="$DAILY_SSID_DISABLED"
		if [ -n "$DAILY_PSK" ]; then reconcile_uci set "wireless.nsp_daily_5g.key=$DAILY_PSK"; fi
		reconcile_uci set firewall.nsp_zone_lan_live=zone
		reconcile_uci set firewall.nsp_zone_lan_live.nsp_managed='1'
		reconcile_uci set firewall.nsp_zone_lan_live.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_zone_live_wg=zone
		reconcile_uci set firewall.nsp_zone_live_wg.nsp_managed='1'
		reconcile_uci set firewall.nsp_zone_live_wg.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_fwd_live_to_wg=forwarding
		reconcile_uci set firewall.nsp_fwd_live_to_wg.nsp_managed='1'
		reconcile_uci set firewall.nsp_fwd_live_to_wg.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_rule_live_dhcp67=rule
		reconcile_uci set firewall.nsp_rule_live_dhcp67.nsp_managed='1'
		reconcile_uci set firewall.nsp_rule_live_dhcp67.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_redirect_live_dns53=redirect
		reconcile_uci set firewall.nsp_redirect_live_dns53.nsp_managed='1'
		reconcile_uci set firewall.nsp_redirect_live_dns53.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_rule_live_reject_dot853=rule
		reconcile_uci set firewall.nsp_rule_live_reject_dot853.nsp_managed='1'
		reconcile_uci set firewall.nsp_rule_live_reject_dot853.nsp_owner_scope='` + scope52 + `'
		reconcile_uci set firewall.nsp_rule_live_reject_ipv6=rule
		reconcile_uci set firewall.nsp_rule_live_reject_ipv6.nsp_managed='1'
		reconcile_uci set firewall.nsp_rule_live_reject_ipv6.nsp_owner_scope='` + scope52 + `'
		reconcile_uci commit network
		reconcile_uci commit dhcp
		reconcile_uci commit wireless
		reconcile_uci commit firewall
		;;
	rollback|stop)
		for sec in $OWNED_FW; do delete_owned_only "$sec"; done
		for sec in $OWNED_WIFI; do delete_owned_only "$sec"; done
		for sec in $OWNED_DHCP; do delete_owned_only "$sec"; done
		for sec in $OWNED_NET; do delete_owned_only "$sec"; done
		reconcile_uci commit firewall
		reconcile_uci commit wireless
		reconcile_uci commit dhcp
		reconcile_uci commit network
		;;
esac
`
	s58OptIn = `#!/bin/sh
set -eu
ACTION="${1:-dry-run}"
APPLY_ALLOWED="${NSP_PASSWALL2_DAILY_APPLY:-0}"
OWNER_SCOPE="` + scope58 + `"
OWNED_SECTIONS="passwall2.nsp_app_e1_r2 passwall2.nsp_app_e1_r1 passwall2.nsp_pw_ha passwall2.nsp_shunt_live_relay_direct passwall2.nsp_shunt_private_direct passwall2.nsp_shunt_china_direct passwall2.nsp_pw_shunt passwall2.nsp_acl_live_bypass passwall2.nsp_acl_live_src"
reconcile_uci() { [ "$ACTION" != "dry-run" ] && [ "$APPLY_ALLOWED" = "1" ] && uci "$@"; }
` + guardBody + `
case "$ACTION" in
	apply)
		preflight_all_owned_or_absent $OWNED_SECTIONS
		reconcile_uci set passwall2.nsp_app_e1_r2=nodes
		reconcile_uci set passwall2.nsp_app_e1_r2.nsp_managed='1'
		reconcile_uci set passwall2.nsp_app_e1_r2.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_app_e1_r1=nodes
		reconcile_uci set passwall2.nsp_app_e1_r1.nsp_managed='1'
		reconcile_uci set passwall2.nsp_app_e1_r1.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_pw_ha=nodes
		reconcile_uci set passwall2.nsp_pw_ha.nsp_managed='1'
		reconcile_uci set passwall2.nsp_pw_ha.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_shunt_live_relay_direct=shunt_rules
		reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_managed='1'
		reconcile_uci set passwall2.nsp_shunt_live_relay_direct.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_shunt_private_direct=shunt_rules
		reconcile_uci set passwall2.nsp_shunt_private_direct.nsp_managed='1'
		reconcile_uci set passwall2.nsp_shunt_private_direct.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_shunt_china_direct=shunt_rules
		reconcile_uci set passwall2.nsp_shunt_china_direct.nsp_managed='1'
		reconcile_uci set passwall2.nsp_shunt_china_direct.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_pw_shunt=nodes
		reconcile_uci set passwall2.nsp_pw_shunt.nsp_managed='1'
		reconcile_uci set passwall2.nsp_pw_shunt.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_pw_shunt.enable_geoview_ip='0'
		reconcile_uci set passwall2.nsp_pw_shunt.default_node='nsp_pw_ha'
		reconcile_uci set passwall2.nsp_acl_live_bypass=acl_rule
		reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_managed='1'
		reconcile_uci set passwall2.nsp_acl_live_bypass.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_acl_live_bypass.enabled='1'
		reconcile_uci set passwall2.nsp_acl_live_bypass.interface='lan_live'
		reconcile_uci set passwall2.nsp_acl_live_bypass.mode='0'
		reconcile_uci set passwall2.nsp_acl_live_src=acl_rule
		reconcile_uci set passwall2.nsp_acl_live_src.nsp_managed='1'
		reconcile_uci set passwall2.nsp_acl_live_src.nsp_owner_scope='` + scope58 + `'
		reconcile_uci set passwall2.nsp_acl_live_src.enabled='1'
		reconcile_uci delete passwall2.nsp_acl_live_src.sources 2>/dev/null || true
		reconcile_uci add_list passwall2.nsp_acl_live_src.sources='192.168.50.0/24'
		reconcile_uci set passwall2.nsp_acl_live_src.mode='0'
		reconcile_uci commit passwall2
		;;
	rollback|stop)
		for sec in $OWNED_SECTIONS; do delete_owned_only "$sec"; done
		reconcile_uci commit passwall2
		;;
esac
`
	s58Enable = `#!/bin/sh
set -eu
umask 077
ACTION="${1:-dry-run}"
SNAP_DIR_ARG="${2:-}"
ENABLE_ALLOWED="${NSP_PASSWALL2_SHARED_LAN_ENABLE:-0}"
AUTH_FILE="${NSP_PASSWALL2_AUTH_FILE:-}"
OWNER_SCOPE="` + scope58 + `"
LIVE_IF="lan_live"
LIVE_CIDR="192.168.50.0/24"
SNAP_PARENT="${NSP_PW2_SNAP_PARENT:-/tmp}"
PASSWALL2_CFG="${NSP_PW2_CONFIG_PATH:-/etc/config/passwall2}"
PASSWALL2_INIT="${NSP_PW2_INIT_SCRIPT:-/etc/init.d/passwall2}"
SKIP_SERVICE="${NSP_PW2_SKIP_SERVICE_CONTROL:-0}"
sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
	elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}';
	else return 1; fi
}
read_meta_kv() {
	KV_KEY="$1" awk -F= 'BEGIN{k=ENVIRON["KV_KEY"]} $1==k{v=substr($0,length(k)+2); sub(/\r$/,"",v); val=v; c++} END{if(c==1) print val; else exit 1}' "$2"
}
assert_owned_present() {
	local sec="$1" exp_type="$2" t m s
	t=$(uci -q get "$sec" 2>/dev/null || true)
	m=$(uci -q get "${sec}.nsp_managed" 2>/dev/null || true)
	s=$(uci -q get "${sec}.nsp_owner_scope" 2>/dev/null || true)
	[ "$t" = "$exp_type" ] && [ "$m" = "1" ] && [ "$s" = "$OWNER_SCOPE" ] || exit 1
}
verify_snapshot_strict() {
	local sd="$1" em am ec ac sv sc os
	[ -d "$sd" ] && [ ! -L "$sd" ] || return 1
	em=$(tr -d ' \t\r\n' < "${sd}/meta.sha256")
	am=$(sha256_file "${sd}/meta.env") || return 1
	[ "$am" = "$em" ] || return 1
	ec=$(tr -d ' \t\r\n' < "${sd}/passwall2.orig.sha256")
	ac=$(sha256_file "${sd}/passwall2.orig") || return 1
	[ "$ac" = "$ec" ] || return 1
	sv=$(read_meta_kv SNAPSHOT_VERSION "${sd}/meta.env") || return 1
	sc=$(read_meta_kv OWNER_SCOPE "${sd}/meta.env") || return 1
	os=$(read_meta_kv ORIG_PASSWALL2_SHA256 "${sd}/meta.env") || return 1
	[ "$sv" = "1" ] && [ "$sc" = "$OWNER_SCOPE" ] && [ "$os" = "$ec" ]
}
restore_exact_cfg() {
	local sd="$1" orig_sha cfg_dir tmp_cfg
	verify_snapshot_strict "$sd" || return 1
	orig_sha=$(read_meta_kv ORIG_PASSWALL2_SHA256 "${sd}/meta.env") || return 1
	if [ "$SKIP_SERVICE" != "1" ] && [ -x "$PASSWALL2_INIT" ]; then "$PASSWALL2_INIT" stop >/dev/null 2>&1 || true; fi
	cfg_dir=$(dirname -- "$PASSWALL2_CFG")
	tmp_cfg="${cfg_dir}/.passwall2.nsp-restore.$$"
	cat "${sd}/passwall2.orig" > "$tmp_cfg"
	chmod 0600 "$tmp_cfg"
	[ "$(sha256_file "$tmp_cfg")" = "$orig_sha" ] || { rm -f "$tmp_cfg"; return 1; }
	mv -f "$tmp_cfg" "$PASSWALL2_CFG"
	uci revert passwall2 >/dev/null 2>&1 || true
	[ "$(sha256_file "$PASSWALL2_CFG")" = "$orig_sha" ]
}
case "$ACTION" in
	apply)
		[ "$ENABLE_ALLOWED" = "1" ] || exit 1
		if [ -n "$AUTH_FILE" ]; then
			[ -f "$AUTH_FILE" ] && [ ! -L "$AUTH_FILE" ] && [ "$(tr -d '\r\n' < "$AUTH_FILE" 2>/dev/null)" = "NSP_PASSWALL2_GLOBAL_AUTHORIZED=1" ] || exit 1
		fi
		assert_owned_present passwall2.nsp_app_e1_r2 nodes
		assert_owned_present passwall2.nsp_app_e1_r1 nodes
		assert_owned_present passwall2.nsp_pw_ha nodes
		assert_owned_present passwall2.nsp_shunt_live_relay_direct shunt_rules
		assert_owned_present passwall2.nsp_shunt_private_direct shunt_rules
		assert_owned_present passwall2.nsp_shunt_china_direct shunt_rules
		assert_owned_present passwall2.nsp_pw_shunt nodes
		assert_owned_present passwall2.nsp_acl_live_bypass acl_rule
		assert_owned_present passwall2.nsp_acl_live_src acl_rule
		[ "$(uci -q get passwall2.nsp_pw_shunt.enable_geoview_ip 2>/dev/null || true)" = "0" ] || exit 1
		[ "$(uci -q get passwall2.nsp_acl_live_bypass.interface 2>/dev/null || true)" = "$LIVE_IF" ] || exit 1
		[ "$(uci -q get passwall2.nsp_acl_live_src.sources 2>/dev/null || true)" = "$LIVE_CIDR" ] || exit 1
		PW2_SHOW=$(uci show passwall2 2>/dev/null)
		for acl_sec in $(printf '%s\n' "$PW2_SHOW" | sed -n 's/^passwall2\.\([^.=]*\)=acl_rule$/\1/p'); do
			case "$acl_sec" in
				nsp_acl_live_bypass|nsp_acl_live_src) ;;
				*) [ "$(uci -q get "passwall2.${acl_sec}.enabled" 2>/dev/null || true)" != "1" ] || exit 1 ;;
			esac
		done
		SNAP_DIR=$(mktemp -d "${SNAP_PARENT%/}/nsp-pw2-shared-lan.XXXXXX")
		chmod 0700 "$SNAP_DIR"
		cat "$PASSWALL2_CFG" > "${SNAP_DIR}/passwall2.orig"
		chmod 0600 "${SNAP_DIR}/passwall2.orig"
		ORIG_SHA=$(sha256_file "${SNAP_DIR}/passwall2.orig")
		printf '%s\n' "$ORIG_SHA" > "${SNAP_DIR}/passwall2.orig.sha256"
		printf 'SNAPSHOT_VERSION=1\nOWNER_SCOPE=%s\nORIG_PASSWALL2_SHA256=%s\n' "$OWNER_SCOPE" "$ORIG_SHA" > "${SNAP_DIR}/meta.env"
		chmod 0600 "${SNAP_DIR}/passwall2.orig.sha256" "${SNAP_DIR}/meta.env"
		sha256_file "${SNAP_DIR}/meta.env" > "${SNAP_DIR}/meta.sha256"
		chmod 0600 "${SNAP_DIR}/meta.sha256"
		uci set passwall2.@global[0].acl_enable='1'
		uci set passwall2.@global[0].localhost_proxy='0'
		uci set passwall2.@global[0].client_proxy='1'
		uci set passwall2.@global[0].node='nsp_pw_shunt'
		uci set passwall2.@global[0].enabled='1'
		uci commit passwall2
		if [ "$SKIP_SERVICE" != "1" ] && [ -x "$PASSWALL2_INIT" ]; then "$PASSWALL2_INIT" start >/dev/null 2>&1; fi
		printf 'shared_lan_enabled=1 localhost_proxy=0 geoview=0 snapshot_dir=%s\n' "$SNAP_DIR"
		;;
	rollback)
		[ "$ENABLE_ALLOWED" = "1" ] || exit 1
		verify_snapshot_strict "$SNAP_DIR_ARG" || exit 1
		restore_exact_cfg "$SNAP_DIR_ARG" || exit 1
		printf 'shared_lan_rolled_back=1 snapshot_dir=%s\n' "$SNAP_DIR_ARG"
		;;
esac
`
	return s52, s58OptIn, s58Enable
}

func TestTenantFeatureAuthorizationsRealScriptsReadbackAndRollback(t *testing.T) {
	const (
		deliveryID = "77777777-7777-4777-8777-777777777777"
		deviceID   = "88888888-8888-4888-8888-888888888888"
	)
	cfgVer := sha256Hex([]byte("cfg-authz-v1"))
	masterSha := sha256Hex([]byte("master-authz-v1"))
	orderCommit := sha256Hex([]byte("order-commit-authz-v1"))
	tokenRaw := sha256Hex([]byte("synth-token-authz-v1"))
	scope51 := "nsp51-" + sha256Hex([]byte("scope-authz-51"))[:32]
	scope52 := "nsp52-" + sha256Hex([]byte("scope-authz-52"))[:32]
	scope58 := "nsp58-" + sha256Hex([]byte("scope-authz-58"))[:32]

	targetRoot := mustMkPrivateTempDir(t, "nsp-go-authz-root-")
	tokenDir := mustMkPrivateTempDir(t, "nsp-go-authz-tok-")
	tokenFile := filepath.Join(tokenDir, "device.token")
	if err := os.WriteFile(tokenFile, []byte(tokenRaw), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	cmdLog := filepath.Join(tokenDir, "commands.log")

	actuatorDir, rcEventsLog, procdStateDir, _ := setupOpenWrtTestDoubles(t, targetRoot)
	netifdStateFile, _ := installUciAndUbusTestDoubles(t, actuatorDir, rcEventsLog)

	// Install realistic executable /etc/init.d/passwall2 double inside isolated targetRoot.
	pw2InitLog := filepath.Join(actuatorDir, "passwall2-init.log")
	pw2InitScript := "#!/bin/sh\necho \"$1\" >> \"" + pw2InitLog + "\"\n"
	if err := os.WriteFile(filepath.Join(targetRoot, "etc/init.d/passwall2"), []byte(pw2InitScript), 0o700); err != nil {
		t.Fatalf("write passwall2 init double: %v", err)
	}

	secretsDir := filepath.Join(targetRoot, defaultSecretsRelDir)
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	for _, kf := range []string{"wg0.key", "wg_probe.key", "wg1.key"} {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		if err := os.WriteFile(filepath.Join(secretsDir, kf), []byte(base64.StdEncoding.EncodeToString(k.Bytes())+"\n"), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
	}

	// Load the real pinned 5.10 scripts from source tree to verify 5.10 installation + exact SHA-256 on targetRoot.
	liveGuardianDir := filepath.Clean(filepath.Join("..", "..", "..", "..", "..", "live-guardian", "XR30"))
	idleSpeedBytes, err := os.ReadFile(filepath.Join(liveGuardianDir, "xr30-idle-speedtest.sh"))
	if err != nil {
		t.Fatalf("read xr30-idle-speedtest.sh: %v", err)
	}
	liveRecRoBytes, err := os.ReadFile(filepath.Join(liveGuardianDir, "xr30-live-rec-readonly.sh"))
	if err != nil {
		t.Fatalf("read xr30-live-rec-readonly.sh: %v", err)
	}
	if sha256Hex(idleSpeedBytes) != "f03293ee788902053f107a8ef225020b40834e3395cd226dc8030f4b9f99830e" ||
		sha256Hex(liveRecRoBytes) != "b0bf1ed90779ea1c56c796a2a92f06f8e2c3178c39e3ea8b24078a386d61a156" {
		t.Fatalf("pinned 5.10 scripts SHA-256 mismatch")
	}

	immutableSentinels := map[string]string{
		"etc/tailscale/tailscaled.state":                        "tailscale-state-authz-v1\n",
		"usr/share/nftables.d/chain-pre/input/01-ts-xr30.nft":   "iifname \"tailscale0\" accept\n",
		"usr/share/nftables.d/chain-pre/forward/01-ts-xr30.nft": "iifname \"tailscale0\" accept\n",
	}
	for rel, body := range immutableSentinels {
		full := filepath.Join(targetRoot, rel)
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		_ = os.WriteFile(full, []byte(body), 0o600)
	}

	initialUci := map[string]string{
		"network": "config interface 'loopback'\n\toption device 'lo'\n\nconfig interface 'lan'\n\toption device 'br-lan'\n\nconfig interface 'wan'\n\toption device 'eth1'\n",
		"wireless": "config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\nconfig wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption network 'lan'\n\toption ssid 'ExistingOwner5G'\n\toption encryption 'psk2'\n\toption key 'owner-existing-secret'\n",
		"dhcp": "config dhcp 'lan'\n\toption interface 'lan'\n",
		"firewall": "config defaults\n\toption input 'REJECT'\n\toption output 'ACCEPT'\n\toption forward 'REJECT'\n",
		"passwall2": "config global\n\toption enabled '0'\n\toption node_socks_port '1070'\n\toption localhost_proxy '1'\n\toption client_proxy '1'\n\toption acl_enable '0'\n\nconfig nodes 'old_node_1'\n\toption remarks 'KeepExistingNode'\n",
	}
	resetUci := func() {
		cfgDir := filepath.Join(targetRoot, "etc/config")
		_ = os.MkdirAll(cfgDir, 0o700)
		for pkg, body := range initialUci {
			_ = os.WriteFile(filepath.Join(cfgDir, pkg), []byte(body), 0o600)
		}
		_ = os.RemoveAll(filepath.Join(targetRoot, "tmp/.uci"))
		_ = os.WriteFile(netifdStateFile, []byte("loopback\nlan\nwan\n"), 0o600)
		_ = os.WriteFile(pw2InitLog, nil, 0o600)
		_ = os.Remove(filepath.Join(procdStateDir, "wg-roam-alert.running"))
		_ = os.Remove(filepath.Join(procdStateDir, "live-rec.running"))
	}
	resetUci()

	s51Good, _, s58Legacy := makeRealisticScopedUciScripts(scope51, scope52, scope58, secretsDir, false)
	s52Real, s58OptIn, s58Enable := makeRealAlignedFeatureScripts(scope52, scope58)

	var curAuthz *tenantFeatureAuthorizations
	includeSharedLanHelper := true
	curS58 := s58OptIn
	curS58Enable := s58Enable
	var lastStdAck map[string]any

	buildStd := func() (coreDeliveryBundle, stdDeliveryBundle) {
		core, std := makeBundlePairWithCustomScripts(deliveryID, deviceID, 1, cfgVer, masterSha, orderCommit, "authz-real", s51Good, s52Real, curS58)
		extraFiles := []stdBundleFile{
			{
				Section:            "5.10",
				RelativePath:       "master-supplement/5.10-observability/xr30-idle-speedtest.sh",
				IntendedTargetPath: "/etc/nsp-speedtest/xr30-idle-speedtest.sh",
				Mode:               "0700",
				Syntax:             "sh",
				Content:            string(idleSpeedBytes),
				Sha256:             sha256Hex(idleSpeedBytes),
			},
			{
				Section:            "5.10",
				RelativePath:       "master-supplement/5.10-observability/xr30-live-rec-readonly.sh",
				IntendedTargetPath: "/etc/nsp-speedtest/xr30-live-rec-readonly.sh",
				Mode:               "0700",
				Syntax:             "sh",
				Content:            string(liveRecRoBytes),
				Sha256:             sha256Hex(liveRecRoBytes),
			},
		}
		if includeSharedLanHelper {
			extraFiles = append(extraFiles, stdBundleFile{
				Section:            "5.8",
				RelativePath:       "master-supplement/5.8-passwall2/enable-passwall2-shared-lan.sh",
				IntendedTargetPath: "/usr/local/bin/nsp-enable-passwall2-shared-lan.sh",
				Mode:               "0700",
				Syntax:             "sh",
				Content:            curS58Enable,
				Sha256:             sha256Hex([]byte(curS58Enable)),
			})
		}
		var newFiles []stdBundleFile
		var manifestEntries []map[string]string
		for _, f := range std.Files {
			if f.RelativePath == stdSupplementManifest {
				continue
			}
			newFiles = append(newFiles, f)
			manifestEntries = append(manifestEntries, map[string]string{"relativePath": f.RelativePath, "sha256": f.Sha256})
		}
		for _, ef := range extraFiles {
			newFiles = append(newFiles, ef)
			manifestEntries = append(manifestEntries, map[string]string{"relativePath": ef.RelativePath, "sha256": ef.Sha256})
		}
		manifestBytes, _ := json.Marshal(map[string]any{
			"kind":                   stdSupplementKind,
			"orderBindingCommitment": orderCommit,
			"supplementBundleSha256": std.SupplementBundleSha256,
			"masterProvenance":       map[string]string{"masterSha256": masterSha},
			"files":                  manifestEntries,
		})
		newFiles = append(newFiles, stdBundleFile{
			Section:            "5.10",
			RelativePath:       stdSupplementManifest,
			IntendedTargetPath: "/etc/nsp-master/supplement-manifest.json",
			Mode:               "0600",
			Syntax:             "json",
			Content:            string(manifestBytes),
			Sha256:             sha256Hex(manifestBytes),
		})
		std.Files = newFiles
		std.TenantFeatureAuthorizations = curAuthz
		return core, std
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/staged-bundle", func(w http.ResponseWriter, r *http.Request) {
		core, _ := buildStd()
		_ = json.NewEncoder(w).Encode(core)
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/standard-bundle", func(w http.ResponseWriter, r *http.Request) {
		_, std := buildStd()
		_ = json.NewEncoder(w).Encode(std)
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/staged-ack", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/router-deliveries/"+deliveryID+"/standard-ack", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&lastStdAck)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	srv, caPath, spkiPin := makePinnedTLSServer(t, mux)
	syncCfg := agentConfig{
		Mode:            "sync-apply",
		AuthURL:         srv.URL,
		ConnectIP:       "127.0.0.1",
		CACertPath:      caPath,
		LeafPin:         spkiPin,
		DeliveryID:      deliveryID,
		DeviceID:        deviceID,
		Generation:      1,
		ConfigVersion:   cfgVer,
		TokenFile:       tokenFile,
		TargetRoot:      targetRoot,
		TestActuatorDir: actuatorDir,
		CommandLogFile:  cmdLog,
	}

	// Case 1: Default OFF (all authorizations false, no WLAN PSK/webhook) -> all 5 pending items preserved, zero features enabled.
	curAuthz = &tenantFeatureAuthorizations{}
	resOff, err := executeAgent(syncCfg)
	if err != nil || resOff["ok"] != true {
		t.Fatalf("case 1 sync failed: res=%v err=%v", resOff, err)
	}
	pend1 := strings.Join(resOff["pendingLocalSecretFunctions"].([]string), ",")
	for _, want := range []string{
		"5.2_wlan_psk_ssids_disabled",
		"5.7_alert_webhook_inert",
		"5.7_alert_authorization_pending",
		"5.8_passwall2_global_selection_pending",
		"5.10_recorder_authorization_pending",
	} {
		if !strings.Contains(pend1, want) {
			t.Fatalf("case 1 missing pending %q in %s", want, pend1)
		}
	}
	pw1, _ := readCommittedUciPackage(targetRoot, "passwall2")
	if pw1.Sections[0].Options["enabled"] != "0" {
		t.Fatalf("case 1 passwall2 @global[0] must stay enabled=0")
	}
	if _, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit}); err != nil {
		t.Fatalf("case 1 rollback: %v", err)
	}

	// Case 2: Authorized true BUT invalid short PSK (<8 chars) & invalid webhook -> Wi-Fi stays disabled + pending, Alert stays OFF + pending.
	resetUci()
	_ = os.WriteFile(filepath.Join(secretsDir, "live-wlan-psk.env"), []byte("LIVE_PSK=short\nDAILY_PSK=tiny\n"), 0o600)
	_ = os.WriteFile(filepath.Join(secretsDir, "wg-roam-alert.webhook"), []byte("not-a-valid-url\n"), 0o600)
	curAuthz = &tenantFeatureAuthorizations{WlanEnable: true, Alert: true, Passwall2GlobalSelection: false, Recorder: true}
	resBadSec, err := executeAgent(syncCfg)
	if err != nil || resBadSec["ok"] != true {
		t.Fatalf("case 2 sync failed: res=%v err=%v", resBadSec, err)
	}
	pend2 := strings.Join(resBadSec["pendingLocalSecretFunctions"].([]string), ",")
	for _, want := range []string{"5.2_wlan_psk_ssids_disabled", "5.7_alert_webhook_inert", "5.8_passwall2_global_selection_pending"} {
		if !strings.Contains(pend2, want) {
			t.Fatalf("case 2 missing pending %q in %s", want, pend2)
		}
	}
	wl2, _ := readCommittedUciPackage(targetRoot, "wireless")
	for _, s := range wl2.Sections {
		if (s.Name == "nsp_live_5g" || s.Name == "nsp_daily_5g") && s.Options["disabled"] != "1" {
			t.Fatalf("case 2 invalid short PSK must keep %s disabled=1", s.Name)
		}
	}
	if _, err := os.Stat(filepath.Join(procdStateDir, "wg-roam-alert.running")); !os.IsNotExist(err) {
		t.Fatalf("case 2 invalid webhook must not start wg-roam-alert")
	}
	if _, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit}); err != nil {
		t.Fatalf("case 2 rollback: %v", err)
	}

	// Case 3: PassWall2 authorized WITHOUT opt-in shared-LAN helper -> MUST NOT expand shared LAN, stays pending!
	resetUci()
	_ = os.WriteFile(filepath.Join(secretsDir, "live-wlan-psk.env"), []byte("LIVE_PSK=SynLivePass2026!\nDAILY_PSK=SynDailyPass2026!\n"), 0o600)
	_ = os.WriteFile(filepath.Join(secretsDir, "wg-roam-alert.webhook"), []byte("http://127.0.0.1:19876/alert\n"), 0o600)
	includeSharedLanHelper = false
	curS58 = s58Legacy
	curAuthz = &tenantFeatureAuthorizations{WlanEnable: true, Alert: true, Passwall2GlobalSelection: true, Recorder: true}
	resNoHelper, err := executeAgent(syncCfg)
	if err != nil || resNoHelper["ok"] != true {
		t.Fatalf("case 3 sync failed: res=%v err=%v", resNoHelper, err)
	}
	pend3 := resNoHelper["pendingLocalSecretFunctions"].([]string)
	if len(pend3) != 1 || pend3[0] != "5.8_passwall2_global_selection_pending" {
		t.Fatalf("case 3 expected ONLY 5.8_passwall2_global_selection_pending when shared-LAN helper absent, got %v", pend3)
	}
	pw3, _ := readCommittedUciPackage(targetRoot, "passwall2")
	if pw3.Sections[0].Options["enabled"] != "0" {
		t.Fatalf("case 3 must NOT enable passwall2 @global[0] without opt-in shared-LAN helper")
	}
	if _, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit}); err != nil {
		t.Fatalf("case 3 rollback: %v", err)
	}

	// Case 4: Full authorized + valid 0600 secrets + opt-in shared-LAN helper ->
	//   real 5.2/5.7/5.8/5.10 execution & UCI/procd readback, pendingLocalSecretFunctions==[],
	//   boot-recover verifies selected_shared_lan_verified, and clean rollback restores @global[0].enabled='0'!
	resetUci()
	includeSharedLanHelper = true
	curS58 = s58OptIn
	curS58Enable = s58Enable
	curAuthz = &tenantFeatureAuthorizations{WlanEnable: true, Alert: true, Passwall2GlobalSelection: true, Recorder: true}
	resFull, err := executeAgent(syncCfg)
	if err != nil || resFull["ok"] != true {
		t.Fatalf("case 4 full authorized sync failed: res=%v err=%v", resFull, err)
	}
	if resFull["status"] != "applied_durable_ready_pending_independent_six" || resFull["activated"] != false {
		t.Fatalf("case 4 unexpected status: %v", resFull)
	}
	if pend4 := resFull["pendingLocalSecretFunctions"].([]string); len(pend4) != 0 {
		t.Fatalf("case 4 expected EMPTY pendingLocalSecretFunctions, got %v", pend4)
	}
	// Verify real committed /etc/config/wireless readback (both SSIDs disabled=0 + keys written; existing owner AP untouched).
	wl4, err := readCommittedUciPackage(targetRoot, "wireless")
	if err != nil {
		t.Fatalf("case 4 read wireless: %v", err)
	}
	foundLive, foundDaily, foundOwner := false, false, false
	for _, s := range wl4.Sections {
		switch s.Name {
		case "nsp_live_5g":
			foundLive = s.Options["disabled"] == "0" && s.Options["key"] == "SynLivePass2026!"
		case "nsp_daily_5g":
			foundDaily = s.Options["disabled"] == "0" && s.Options["key"] == "SynDailyPass2026!"
		case "default_radio1":
			foundOwner = s.Options["ssid"] == "ExistingOwner5G"
		}
	}
	if !foundLive || !foundDaily || !foundOwner {
		t.Fatalf("case 4 wireless readback mismatch: live=%v daily=%v owner=%v", foundLive, foundDaily, foundOwner)
	}
	// Verify real committed /etc/config/passwall2 readback (@global[0] exact 5 switches, localhost_proxy=0, old node untouched, passwall2 start ran).
	pw4, err := readCommittedUciPackage(targetRoot, "passwall2")
	if err != nil {
		t.Fatalf("case 4 read passwall2: %v", err)
	}
	g4 := pw4.Sections[0]
	if g4.Options["enabled"] != "1" || g4.Options["acl_enable"] != "1" || g4.Options["client_proxy"] != "1" ||
		g4.Options["localhost_proxy"] != "0" || g4.Options["node"] != "nsp_pw_shunt" || g4.Options["node_socks_port"] != "1070" {
		t.Fatalf("case 4 passwall2 @global[0] mismatch: %+v", g4.Options)
	}
	pwInitBytes, _ := os.ReadFile(pw2InitLog)
	if strings.TrimSpace(string(pwInitBytes)) != "start" {
		t.Fatalf("case 4 expected passwall2 init start, got %q", string(pwInitBytes))
	}
	// Verify alert & recorder started via rc.common AND 2 pinned 5.10 scripts landed on disk with exact SHA-256!
	for _, svc := range []string{"sing-box-live", "wg-roam", "wg-roam-alert", "live-rec"} {
		if _, err := os.Stat(filepath.Join(procdStateDir, svc+".running")); err != nil {
			t.Fatalf("case 4 expected %s running: %v", svc, err)
		}
	}
	for rel, wantSha := range map[string]string{
		"etc/nsp-speedtest/xr30-idle-speedtest.sh":    "f03293ee788902053f107a8ef225020b40834e3395cd226dc8030f4b9f99830e",
		"etc/nsp-speedtest/xr30-live-rec-readonly.sh": "b0bf1ed90779ea1c56c796a2a92f06f8e2c3178c39e3ea8b24078a386d61a156",
	} {
		raw, err := assertExecutableRegularFile(filepath.Join(targetRoot, rel))
		if err != nil || sha256Hex(raw) != wantSha {
			t.Fatalf("case 4 5.10 script %s verification failed: err=%v", rel, err)
		}
	}
	// Verify standard-ack reported empty pendingLocalSecretFunctions & all 3 secrets present!
	if ackPend, ok := lastStdAck["pendingLocalSecretFunctions"].([]any); !ok || len(ackPend) != 0 {
		t.Fatalf("case 4 standard-ack pendingLocalSecretFunctions must be empty, got %+v", lastStdAck["pendingLocalSecretFunctions"])
	}
	// Verify offline boot-recover reads back all 4 persisted authorizations & selected PassWall2 without mutating UCI!
	boot4, err := executeAgent(agentConfig{Mode: "boot-recover", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, CommandLogFile: cmdLog})
	if err != nil || boot4["ok"] != true || boot4["passwall2GlobalState"] != "selected_shared_lan_verified" ||
		boot4["wlanReadbackEnabled"] != true || boot4["passwall2ReadbackActive"] != true ||
		boot4["alertAuthorizedPersisted"] != true || boot4["recorderAuthorizedPersisted"] != true || boot4["activated"] != false {
		t.Fatalf("case 4 boot-recover mismatch: res=%+v err=%v", boot4, err)
	}
	// Verify clean rollback restores passwall2.@global[0] back to enabled=0, stops passwall2, removes owned sections & auth markers!
	rb4, err := executeAgent(agentConfig{Mode: "rollback", TargetRoot: targetRoot, TestActuatorDir: actuatorDir, ExpectedCommitment: orderCommit, CommandLogFile: cmdLog})
	if err != nil || rb4["status"] != "rolled_back_clean_owned_only" {
		t.Fatalf("case 4 clean rollback failed: res=%+v err=%v", rb4, err)
	}
	pwAfterRb, err := readCommittedUciPackage(targetRoot, "passwall2")
	if err != nil || len(pwAfterRb.Sections) != 2 || pwAfterRb.Sections[0].Options["enabled"] != "0" || pwAfterRb.Sections[1].Name != "old_node_1" {
		t.Fatalf("case 4 passwall2 not restored cleanly after rollback: err=%v doc=%+v", err, pwAfterRb)
	}
	pwInitAfterRb, _ := os.ReadFile(pw2InitLog)
	if strings.TrimSpace(string(pwInitAfterRb)) != "start\nstop" {
		t.Fatalf("case 4 expected passwall2 init start+stop, got %q", string(pwInitAfterRb))
	}
	for _, fn := range []string{wlanAuthFilename, alertAuthFilename, passwall2AuthFilename, recorderAuthFilename} {
		if _, err := os.Stat(filepath.Join(targetRoot, stateDirRel, fn)); !os.IsNotExist(err) {
			t.Fatalf("case 4 auth marker %s must be removed after rollback", fn)
		}
	}

	// Case 5: Security negative — verifyPasswall2GlobalSelectionTransition MUST reject localhost_proxy='1' or foreign node!
	beforeGlobal := uciSection{
		Type: "global", Anonymous: true,
		Options: map[string]string{"enabled": "0", "node_socks_port": "1070", "localhost_proxy": "1", "client_proxy": "1", "acl_enable": "0"},
		Lists:   map[string][]string{},
	}
	badLocalhost := uciSection{
		Type: "global", Anonymous: true,
		Options: map[string]string{"enabled": "1", "node_socks_port": "1070", "localhost_proxy": "1", "client_proxy": "1", "acl_enable": "1", "node": "nsp_pw_shunt"},
		Lists:   map[string][]string{},
	}
	badNode := uciSection{
		Type: "global", Anonymous: true,
		Options: map[string]string{"enabled": "1", "node_socks_port": "1070", "localhost_proxy": "0", "client_proxy": "1", "acl_enable": "1", "node": "evil_foreign_node"},
		Lists:   map[string][]string{},
	}
	if verifyPasswall2GlobalSelectionTransition(beforeGlobal, badLocalhost) {
		t.Fatalf("case 5 must reject localhost_proxy='1'")
	}
	if verifyPasswall2GlobalSelectionTransition(beforeGlobal, badNode) {
		t.Fatalf("case 5 must reject foreign node selection")
	}
}
