package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const originalDownloadProfile = "original_4x50mb_9s"

const (
	legacyClientID            = "xr30-fsx"
	authModeV21               = "x25519_hkdf_v2_1"
	authModeLegacy            = "legacy_hmac_file_v1"
	kdfProtocolLabelV21       = "nsp-xr30-worker-kdf-v2.1"
	kdfSaltPrefixV21          = "nsp-xr30-worker-salt-v2.1\x00"
	expectedFnOSPort          = 28462
	maxControlPayloadBytes    = 16 * 1024
	maxRespBytes              = 32 * 1024
	maxScriptStdoutBytes      = 32 * 1024
	hardMaxDownBytes     = 50000000
	hardMaxUpBytes       = 12000000
	hardMaxStreams       = 4
	hardMaxCurlSec       = 9
	hardMaxTotalCapKbps  = 30000
	hardMaxDurationSec   = 45
	defaultPollInterval       = 3 * time.Second
	heartbeatInterval         = 2 * time.Second
	pgidTermGrace             = 3 * time.Second
	defaultPassiveRecInterval = 30
	minPassiveRecInterval     = 15
	maxPassiveRecInterval     = 300
	defaultPassiveRecMaxRows  = 360
	minPassiveRecMaxRows      = 30
	maxPassiveRecMaxRows      = 600
	maxPassiveRecStdoutBytes  = 4*1024*1024 + 64*1024
	maxPassiveRecPayloadBytes = 96 * 1024
	passiveRecExecTimeout        = 5 * time.Second
	passiveRecResendMaxAge       = 300 * time.Second
	passiveRecPayloadKind        = "xr30_passive_rec_status_v1"
	liveRecFixedDir              = "/root/live-rec"
	maxLocalRoamFileBytes        = 4 * 1024 * 1024
	defaultPassiveRoamMaxEvents        = 100
	maxPassiveRoamEventsLimit          = 500
	roamCorroborateWindowSec           = 15
	defaultPassiveRecWitnessPollMs     = 200
	minPassiveRecWitnessPollMs         = 100
	maxPassiveRecWitnessPollMs         = 500
	defaultPassiveRecWitnessMaxEntries = 2048
	minPassiveRecWitnessMaxEntries     = 256
	maxPassiveRecWitnessMaxEntries     = 8192
	maxWitnessStateFileBytes           = 4096
	maxWitnessAppendReadBytes          = 256 * 1024
	witnessCmdTimeout                  = 1500 * time.Millisecond
)

var (
	reClientID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	reEnv      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	reReceiver = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{1,63}$`)
	reUUID     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHex24   = regexp.MustCompile(`^[0-9a-f]{24}$`)
	reNonce   = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
	reSafeIf  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	reLeak    = regexp.MustCompile(`(\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b|oc_[A-Za-z0-9_-]{8,}|cli_[A-Za-z0-9]{10,}|ou_[A-Za-z0-9_-]{8,}|BEGIN [A-Z ]*PRIVATE KEY)`)
	reCST     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$`)
	reDate8   = regexp.MustCompile(`^\d{8}$`)
	reHMS         = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`)
	reTZOff       = regexp.MustCompile(`^[+-]\d{4}$`)
	reRecMode     = regexp.MustCompile(`^(?:LIVE|IDLE|STANDBY|INIT|WARMUP|live|idle|standby|init|warmup)$`)
	reRecUint     = regexp.MustCompile(`^[0-9]{1,10}$`)
	reRecWifiSig  = regexp.MustCompile(`^-[0-9]+(?:\.[0-9]+)?$`)
	reRecWifiRate = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?(?:M|Mbps|k|kbps)?$`)
	// Strict OpenWrt logread format: "Thu Dec 17 13:05:12 2026 user.notice wg-roam: <msg>"
	reLogreadRoamLine    = regexp.MustCompile(`^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])\s+(20\d{2})\s+\S+\s+wg-roam:\s+(.+)$`)
	reRoamActiveLine     = regexp.MustCompile(`^ACTIVE=(\S+)\s+PROBE=(\S+)\s+\(([^()]{1,96})\)$`)
	reRelaySwitchReason  = regexp.MustCompile(`^(?:blackhole_[0-9]+(?:\.[0-9]+)?s?|loss_[0-9]+_of_[0-9]+|degraded(?:_[a-z0-9._-]+)?|rtt_(?:spike|high)(?:_[a-z0-9._-]+)?|failover(?:_[a-z0-9._-]+)?)$`)
	reRelayFailbackReasn = regexp.MustCompile(`^(?:failback(?:_[a-z0-9._-]+)?|recover(?:ed|y)?(?:_[a-z0-9._-]+)?|primary_clean(?:_[a-z0-9._-]+)?)$`)
	reRoamIgnoreToken    = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(init|restore|both_down|both_paths_down|drill|drill_cleanup|cleanup|manual|startup|boot|noop)(?:$|[^a-z0-9])`)
)

type OrderScope struct {
	AccountID  int    `json:"account_id"`
	DeliveryID string `json:"delivery_id"`
	Generation int    `json:"generation"`
}

type WorkerConfig struct {
	SchemaVersion              int        `json:"schema_version"`
	Kind                       string     `json:"kind"`
	Enabled                    bool       `json:"enabled"`
	ClientID                   string     `json:"client_id"`
	DeviceID                   string     `json:"device_id"`
	OrderScope                 OrderScope `json:"order_scope"`
	FnOSEndpoint               string     `json:"fnos_endpoint"`
	AuthMode                   string     `json:"auth_mode,omitempty"`
	Env                        string     `json:"env,omitempty"`
	ReceiverID                 string     `json:"receiver_id,omitempty"`
	KeyVersion                 int        `json:"key_version,omitempty"`
	WorkerPrivateKeyFile       string     `json:"worker_private_key_file,omitempty"`
	DeviceWorkerPublicKey      string     `json:"device_worker_public_key,omitempty"`
	FnOSWorkerPublicKey        string     `json:"fnos_worker_public_key,omitempty"`
	HMACSecretFile             string     `json:"hmac_secret_file,omitempty"`
	SpeedtestScriptPath        string     `json:"speedtest_script_path"`
	ExpectedScriptSHA256       string     `json:"expected_script_sha256"`
	AllowedPhoneMACSHAFile     string     `json:"allowed_phone_mac_sha256_file"`
	RoamStateDir               string     `json:"roam_state_dir"`
	LiveIf                     string     `json:"live_if"`
	LanIf                      string     `json:"lan_if"`
	MgmtLanPort                string     `json:"mgmt_lan_port"`
	DailyWdev                  string     `json:"daily_wdev"`
	DailySSID                  string     `json:"daily_ssid"`
	ApprovedDownloadProfile    string     `json:"approved_download_profile,omitempty"`
	ApprovedMaxTotalDownKbps   int        `json:"approved_max_total_down_kbps"`
	ApprovedMaxTotalUpKbps     int        `json:"approved_max_total_up_kbps"`
	ApprovedDownBytesPerStream int        `json:"approved_down_bytes_per_stream"`
	ApprovedUpBytesPerStream   int        `json:"approved_up_bytes_per_stream"`
	ApprovedStreams            int        `json:"approved_streams"`
	ApprovedCurlMaxTimeSec     int        `json:"approved_curl_max_time_sec"`
	PollIntervalSec            int        `json:"poll_interval_sec"`
	PassiveRecEnabled          bool              `json:"passive_rec_enabled,omitempty"`
	PassiveRecScriptPath       string            `json:"passive_rec_script_path,omitempty"`
	ExpectedPassiveRecSHA256   string            `json:"expected_passive_rec_sha256,omitempty"`
	PassiveRecIntervalSec      int               `json:"passive_rec_interval_sec,omitempty"`
	PassiveRecMaxRows          int               `json:"passive_rec_max_rows,omitempty"`
	PassiveRoamEventsEnabled     bool              `json:"passive_roam_events_enabled,omitempty"`
	PassiveRoamMaxEvents         int               `json:"passive_roam_max_events,omitempty"`
	PassiveRecRoleWitnessEnabled bool              `json:"passive_rec_role_witness_enabled,omitempty"`
	PassiveRecWitnessPollMs      int               `json:"passive_rec_witness_poll_ms,omitempty"`
	PassiveRecWitnessMaxEntries  int               `json:"passive_rec_witness_max_entries,omitempty"`
	RelayEndpointRoles           map[string]string `json:"relay_endpoint_roles,omitempty"`
	RecRawRelayTokens            map[string]string `json:"rec_raw_relay_tokens,omitempty"`
}

type SanitizedRoamEventItem struct {
	TimeCST   string  `json:"time_cst"`
	EventType string  `json:"event_type"`
	FromRelay *string `json:"from_relay,omitempty"`
	ToRelay   *string `json:"to_relay,omitempty"`
	ExitRole  *string `json:"exit_role,omitempty"`
}

type WitnessedRowRoleItem struct {
	TimeCST   string `json:"time_cst"`
	RowSHA256 string `json:"row_sha256"`
	RelayRole string `json:"relay_role"`
	ExitIf    string `json:"exit_if"`
}

type PassiveRecStatusPayload struct {
	SchemaVersion           int                      `json:"schema_version"`
	Kind                    string                   `json:"kind"`
	ClientID                string                   `json:"client_id"`
	DeviceID                string                   `json:"device_id"`
	OrderScope              OrderScope               `json:"order_scope"`
	Status                  string                   `json:"status"`
	DateNoDash              string                   `json:"date_nodash"`
	FileBytes               int64                    `json:"file_bytes"`
	RemoteUTCEpoch          int64                    `json:"remote_utc_epoch"`
	RemoteLocalDate         string                   `json:"remote_local_date"`
	RemoteLocalHMS          string                   `json:"remote_local_hms"`
	RemoteTZOffset          string                   `json:"remote_tz_offset"`
	TimeSource              string                   `json:"time_source"`
	TotalRows               int                      `json:"total_rows"`
	ReturnedRows            int                      `json:"returned_rows"`
	TruncatedToTail         bool                     `json:"truncated_to_tail"`
	FirstRowHMS             string                   `json:"first_row_hms"`
	LatestRowHMS            string                   `json:"latest_row_hms"`
	RowsSHA256              string                   `json:"rows_sha256"`
	Rows                    []string                 `json:"rows"`
	RoamEvents              []SanitizedRoamEventItem `json:"roam_events,omitempty"`
	RoamEventsSHA256        string                   `json:"roam_events_sha256,omitempty"`
	WitnessedRowRoles       []WitnessedRowRoleItem   `json:"witnessed_row_roles,omitempty"`
	WitnessedRowRolesSHA256 string                   `json:"witnessed_row_roles_sha256,omitempty"`
}

type PollResponse struct {
	OK                bool       `json:"ok"`
	Action            string     `json:"action"`
	RequestID         string     `json:"request_id"`
	Nonce             string     `json:"nonce"`
	ClientID          string     `json:"client_id"`
	DeviceID          string     `json:"device_id"`
	OrderScope        OrderScope `json:"order_scope"`
	LeaseSeq          int        `json:"lease_seq"`
	LeaseRemainingSec float64    `json:"lease_remaining_sec"`
	MaxDurationSec    int        `json:"max_duration_sec"`
}

type ProgressResponse struct {
	OK                bool    `json:"ok"`
	Continue          bool    `json:"continue"`
	AbortReason       string  `json:"abort_reason"`
	LeaseSeq          int     `json:"lease_seq"`
	LeaseRemainingSec float64 `json:"lease_remaining_sec"`
}

type SpeedtestResultObj struct {
	UpMbps                 float64  `json:"up_mbps"`
	DnMbps                 float64  `json:"dn_mbps"`
	WgRttMs                *float64 `json:"wg_rtt_ms"`
	WgPingSent             *int     `json:"wg_ping_sent,omitempty"`
	WgPingReceived         *int     `json:"wg_ping_received,omitempty"`
	UsToTikTokRttMs        *float64 `json:"us_to_tiktok_rtt_ms"`
	PacketLossPct          string   `json:"packet_loss_pct"`
	WifiSignalDbm          string   `json:"wifi_signal_dbm"`
	ActiveExitIf           string   `json:"active_exit_if"`
	ActiveExitRole         string   `json:"active_exit_role"`
	ActiveRelayRole        string   `json:"active_relay_role"`
	RouteEndpointVerified  string   `json:"route_endpoint_verified"`
	IdlePrecheck           string   `json:"idle_precheck"`
	MidtestMonitor         string   `json:"midtest_monitor"`
	SelfUploadLiveObserved bool     `json:"self_upload_live_observed"`
	DownloadProfile        string   `json:"download_profile,omitempty"`
	HardCapDownKbps        int      `json:"hard_cap_down_kbps"`
	HardCapUpKbps          int      `json:"hard_cap_up_kbps"`
	DownOkStreams          int      `json:"down_ok_streams"`
	UpOkStreams            int      `json:"up_ok_streams"`
	DownBytesXfer          int64    `json:"down_bytes_xfer"`
	UpBytesXfer            int64    `json:"up_bytes_xfer"`
	BytesBudgetOk          bool     `json:"bytes_budget_ok"`
	StartedAtEpoch         int64    `json:"started_at_epoch"`
	StartedAtCST           string   `json:"started_at_cst"`
	EndedAtEpoch           int64    `json:"ended_at_epoch"`
	EndedAtCST             string   `json:"ended_at_cst"`
	MeasuredAtEpoch        int64    `json:"measured_at_epoch"`
	MeasuredAtCST          string   `json:"measured_at_cst"`
}

type ResultPayload struct {
	RequestID  string              `json:"request_id"`
	Nonce      string              `json:"nonce"`
	ClientID   string              `json:"client_id"`
	DeviceID   string              `json:"device_id"`
	OrderScope OrderScope          `json:"order_scope"`
	Phase      string              `json:"phase"`
	Reason     string              `json:"reason"`
	Result     *SpeedtestResultObj `json:"result,omitempty"`
}

func isTailnetIPv4(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

type workerAuthKeys struct {
	authMode      string
	reqKey        []byte
	respKey       []byte
	keyVersion    int
	verifyRespSig bool
}

var lowOrderX25519PubHexes = map[string]bool{
	"0000000000000000000000000000000000000000000000000000000000000000": true,
	"0100000000000000000000000000000000000000000000000000000000000000": true,
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800": true,
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157": true,
}

func isAllZero32(b []byte) bool {
	if len(b) != 32 {
		return true
	}
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func decodeX25519Key32(raw string, label string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("%s_empty", label)
	}
	var out []byte
	var err error
	if len(s) == 64 && reHex64.MatchString(strings.ToLower(s)) {
		out, err = hex.DecodeString(strings.ToLower(s))
		if err != nil {
			return nil, fmt.Errorf("%s_invalid_hex", label)
		}
	} else {
		if len(s) != 44 || !strings.HasSuffix(s, "=") {
			return nil, fmt.Errorf("%s_invalid_encoding", label)
		}
		out, err = base64.StdEncoding.DecodeString(s)
		if err != nil || base64.StdEncoding.EncodeToString(out) != s {
			return nil, fmt.Errorf("%s_invalid_base64", label)
		}
	}
	if len(out) != 32 || isAllZero32(out) {
		return nil, fmt.Errorf("%s_invalid_length_or_zero", label)
	}
	return out, nil
}

func x25519SharedSecretStrict(priv32, peerPub32 []byte) ([]byte, error) {
	if len(priv32) != 32 || isAllZero32(priv32) {
		return nil, errors.New("x25519_private_key_invalid")
	}
	if len(peerPub32) != 32 || isAllZero32(peerPub32) {
		return nil, errors.New("x25519_peer_public_key_invalid")
	}
	if lowOrderX25519PubHexes[hex.EncodeToString(peerPub32)] {
		return nil, errors.New("x25519_low_order_public_key_rejected")
	}
	curve := ecdh.X25519()
	pk, err := curve.NewPrivateKey(priv32)
	if err != nil {
		return nil, errors.New("x25519_private_key_parse_failed")
	}
	peerK, err := curve.NewPublicKey(peerPub32)
	if err != nil {
		return nil, errors.New("x25519_peer_public_key_parse_failed")
	}
	shared, err := pk.ECDH(peerK)
	if err != nil || len(shared) != 32 || isAllZero32(shared) {
		return nil, errors.New("x25519_shared_secret_rejected")
	}
	return shared, nil
}

func hkdfSHA256Extract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfSHA256Expand(prk, info []byte, length int) ([]byte, error) {
	if len(prk) < 32 || length < 1 || length > 255*32 {
		return nil, errors.New("hkdf_expand_args_invalid")
	}
	out := make([]byte, 0, length)
	var prev []byte
	for ctr := byte(1); len(out) < length; ctr++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{ctr})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length], nil
}

func appendLPBytes(dst []byte, raw []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, raw...)
}

func buildKDFContextV21(
	env, receiverID string,
	accountID int,
	deliveryID string,
	generation int,
	deviceID, clientID string,
	keyVersion int,
	devicePub32, fnosPub32 []byte,
) ([]byte, error) {
	if !reEnv.MatchString(env) {
		return nil, errors.New("kdf_env_invalid")
	}
	if !reReceiver.MatchString(receiverID) {
		return nil, errors.New("kdf_receiver_id_invalid")
	}
	did := strings.ToLower(strings.TrimSpace(deliveryID))
	dev := strings.ToLower(strings.TrimSpace(deviceID))
	if accountID < 1 || generation < 1 || keyVersion < 1 || !reUUID.MatchString(did) || !reUUID.MatchString(dev) || !reClientID.MatchString(clientID) {
		return nil, errors.New("kdf_scope_fields_invalid")
	}
	if len(devicePub32) != 32 || isAllZero32(devicePub32) || len(fnosPub32) != 32 || isAllZero32(fnosPub32) {
		return nil, errors.New("kdf_pubkeys_invalid")
	}
	buf := make([]byte, 0, 280)
	buf = appendLPBytes(buf, []byte(kdfProtocolLabelV21))
	buf = appendLPBytes(buf, []byte(env))
	buf = appendLPBytes(buf, []byte(receiverID))
	buf = appendLPBytes(buf, []byte(strconv.Itoa(accountID)))
	buf = appendLPBytes(buf, []byte(did))
	buf = appendLPBytes(buf, []byte(strconv.Itoa(generation)))
	buf = appendLPBytes(buf, []byte(dev))
	buf = appendLPBytes(buf, []byte(clientID))
	buf = appendLPBytes(buf, []byte(strconv.Itoa(keyVersion)))
	buf = appendLPBytes(buf, devicePub32)
	buf = appendLPBytes(buf, fnosPub32)
	return buf, nil
}

func deriveWorkerKeysV21(
	localPriv32, expectedDevicePub32, fnosPub32 []byte,
	env, receiverID string,
	accountID int,
	deliveryID string,
	generation int,
	deviceID, clientID string,
	keyVersion int,
) (kReq, kResp, ctxBytes []byte, err error) {
	if err := runV21CryptoSelfTest(); err != nil {
		return nil, nil, nil, err
	}
	pk, err := ecdh.X25519().NewPrivateKey(localPriv32)
	if err != nil {
		return nil, nil, nil, errors.New("device_worker_private_key_invalid")
	}
	devPub32 := pk.PublicKey().Bytes()
	if len(expectedDevicePub32) == 32 && !hmac.Equal(devPub32, expectedDevicePub32) {
		return nil, nil, nil, errors.New("device_worker_public_key_mismatch")
	}
	if hmac.Equal(devPub32, fnosPub32) {
		return nil, nil, nil, errors.New("peer_public_key_equals_local_public_key")
	}
	shared, err := x25519SharedSecretStrict(localPriv32, fnosPub32)
	if err != nil {
		return nil, nil, nil, err
	}
	ctxBytes, err = buildKDFContextV21(env, receiverID, accountID, deliveryID, generation, deviceID, clientID, keyVersion, devPub32, fnosPub32)
	if err != nil {
		return nil, nil, nil, err
	}
	saltInput := make([]byte, 0, len(kdfSaltPrefixV21)+len(ctxBytes))
	saltInput = append(saltInput, []byte(kdfSaltPrefixV21)...)
	saltInput = append(saltInput, ctxBytes...)
	salt := sha256.Sum256(saltInput)
	prk := hkdfSHA256Extract(salt[:], shared)
	ctxSha := sha256.Sum256(ctxBytes)

	reqInfo := append([]byte("req\x00"), ctxSha[:]...)
	respInfo := append([]byte("resp\x00"), ctxSha[:]...)
	kReq, err = hkdfSHA256Expand(prk, reqInfo, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	kResp, err = hkdfSHA256Expand(prk, respInfo, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	return kReq, kResp, ctxBytes, nil
}

var (
	v21SelfTestMu   sync.Mutex
	v21SelfTestDone bool
)

func runV21CryptoSelfTest() error {
	v21SelfTestMu.Lock()
	defer v21SelfTestMu.Unlock()
	if v21SelfTestDone {
		return nil
	}
	// 1. RFC 7748 §6.1
	alicePriv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bobPriv, _ := hex.DecodeString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	alicePK, err := ecdh.X25519().NewPrivateKey(alicePriv)
	if err != nil {
		return errors.New("selftest_alice_priv_failed")
	}
	bobPK, err := ecdh.X25519().NewPrivateKey(bobPriv)
	if err != nil {
		return errors.New("selftest_bob_priv_failed")
	}
	if hex.EncodeToString(alicePK.PublicKey().Bytes()) != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" ||
		hex.EncodeToString(bobPK.PublicKey().Bytes()) != "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f" {
		return errors.New("selftest_rfc7748_pub_mismatch")
	}
	shAB, err := x25519SharedSecretStrict(alicePriv, bobPK.PublicKey().Bytes())
	if err != nil || hex.EncodeToString(shAB) != "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" {
		return errors.New("selftest_rfc7748_shared_mismatch")
	}
	// 2. Low-order rejection
	for badHex := range lowOrderX25519PubHexes {
		badB, _ := hex.DecodeString(badHex)
		if _, errLow := x25519SharedSecretStrict(alicePriv, badB); errLow == nil {
			return errors.New("selftest_low_order_accepted")
		}
	}
	// 3. RFC 5869 Appendix A.1
	ikm, _ := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	prk := hkdfSHA256Extract(salt, ikm)
	okm, err := hkdfSHA256Expand(prk, info, 42)
	if err != nil ||
		hex.EncodeToString(prk) != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" ||
		hex.EncodeToString(okm) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		return errors.New("selftest_rfc5869_mismatch")
	}
	// 4. V2.1 fixed cross-language vector
	ctxBytes, err := buildKDFContextV21(
		"offline_test", "fnos-test-01", 5201,
		"11111111-2222-4333-8444-555555555555", 1,
		"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "xr30_acct_5201", 1,
		alicePK.PublicKey().Bytes(), bobPK.PublicKey().Bytes(),
	)
	if err != nil {
		return errors.New("selftest_v21_ctx_failed")
	}
	ctxSha := sha256.Sum256(ctxBytes)
	saltIn := append([]byte(kdfSaltPrefixV21), ctxBytes...)
	vSalt := sha256.Sum256(saltIn)
	vPrk := hkdfSHA256Extract(vSalt[:], shAB)
	vKReq, err := hkdfSHA256Expand(vPrk, append([]byte("req\x00"), ctxSha[:]...), 32)
	if err != nil {
		return errors.New("selftest_v21_kreq_failed")
	}
	vKResp, err := hkdfSHA256Expand(vPrk, append([]byte("resp\x00"), ctxSha[:]...), 32)
	if err != nil {
		return errors.New("selftest_v21_kresp_failed")
	}
	if hex.EncodeToString(ctxSha[:]) != "8a3d4475942af6bee6027d58f24796a966c5fac60f19cd29815df9b548d56d33" ||
		hex.EncodeToString(vKReq) != "7d47c7ea4b7d855f87e1292918b45fbc37df3d8a701af2644574982c9cc5cfa6" ||
		hex.EncodeToString(vKResp) != "a0e5ad8052883ee3271d517aa63d4d8d0d3bb9978175a6a6499fa3a43d847810" {
		return errors.New("selftest_v21_vector_mismatch")
	}
	v21SelfTestDone = true
	return nil
}

func validateFnOSEndpoint(raw string, allowLoopbackTest bool) (string, error) {
	return validateFnOSEndpointWithPort(raw, allowLoopbackTest, "", 0)
}

func validateFnOSEndpointWithPort(raw string, allowLoopbackTest bool, envName string, isolatedNonProdPort int) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("fnos_endpoint_parse_failed")
	}
	if u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("fnos_endpoint_invalid_parts")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", errors.New("fnos_endpoint_missing_port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", errors.New("fnos_endpoint_port_invalid")
	}
	if allowLoopbackTest && host == "127.0.0.1" {
		if port < 1024 || port > 65535 {
			return "", errors.New("fnos_endpoint_loopback_port_invalid")
		}
	} else {
		if !isTailnetIPv4(host) {
			return "", errors.New("fnos_endpoint_must_be_tailscale_ipv4")
		}
		if isolatedNonProdPort > 0 {
			envLower := strings.ToLower(strings.TrimSpace(envName))
			if envLower == "" || envLower == "prod" || envLower == "production" {
				return "", errors.New("fnos_endpoint_isolated_port_forbidden_in_prod")
			}
			if isolatedNonProdPort < 1024 || isolatedNonProdPort > 65535 ||
				isolatedNonProdPort == 18799 || isolatedNonProdPort == 28460 ||
				isolatedNonProdPort == 28461 || isolatedNonProdPort == expectedFnOSPort {
				return "", errors.New("fnos_endpoint_isolated_port_invalid")
			}
			if port != isolatedNonProdPort {
				return "", errors.New("fnos_endpoint_port_must_match_isolated_flag")
			}
		} else if port != expectedFnOSPort {
			return "", errors.New("fnos_endpoint_port_must_be_28462")
		}
	}
	canon := fmt.Sprintf("http://%s:%d", host, port)
	if raw != canon {
		return "", errors.New("fnos_endpoint_not_canonical")
	}
	return canon, nil
}

func checkPrivateDir0700(dirPath string) error {
	if !filepath.IsAbs(dirPath) || strings.Contains(dirPath, "..") {
		return errors.New("dir_path_invalid")
	}
	fi, err := os.Lstat(dirPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("dir_symlink_or_not_dir")
	}
	if fi.Mode().Perm() != 0o700 {
		return errors.New("dir_mode_must_be_0700")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("dir_owner_mismatch")
	}
	return nil
}

func readPrivateFileStrict(filePath string, allowedModes []os.FileMode, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(filePath) || strings.Contains(filePath, "..") {
		return nil, errors.New("file_path_invalid")
	}
	if err := checkPrivateDir0700(filepath.Dir(filePath)); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("file_not_regular_or_symlink")
	}
	modeOK := false
	for _, m := range allowedModes {
		if fi.Mode().Perm() == m {
			modeOK = true
			break
		}
	}
	if !modeOK {
		return nil, errors.New("file_mode_untrusted")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return nil, errors.New("file_uid_or_nlink_untrusted")
	}
	if fi.Size() <= 0 || fi.Size() > maxBytes {
		return nil, errors.New("file_size_invalid")
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("file_read_failed")
	}
	return data, nil
}

func loadConfig(cfgPath string, allowLoopbackTest bool) (*WorkerConfig, *workerAuthKeys, error) {
	return loadConfigWithOptions(cfgPath, allowLoopbackTest, 0)
}

func loadConfigWithOptions(cfgPath string, allowLoopbackTest bool, isolatedNonProdPort int) (*WorkerConfig, *workerAuthKeys, error) {
	raw, err := readPrivateFileStrict(cfgPath, []os.FileMode{0o600}, 65536)
	if err != nil {
		return nil, nil, fmt.Errorf("config_read:%w", err)
	}
	var cfg WorkerConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, nil, fmt.Errorf("config_decode:%w", err)
	}
	if cfg.SchemaVersion != 1 || cfg.Kind != "xr30_speedtest_worker_config_v1" {
		return nil, nil, errors.New("config_schema_invalid")
	}
	if !cfg.Enabled {
		return nil, nil, errors.New("worker_disabled_by_config")
	}
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if !reClientID.MatchString(cfg.ClientID) {
		return nil, nil, errors.New("client_id_invalid")
	}
	cfg.DeviceID = strings.ToLower(strings.TrimSpace(cfg.DeviceID))
	cfg.OrderScope.DeliveryID = strings.ToLower(strings.TrimSpace(cfg.OrderScope.DeliveryID))
	if !reUUID.MatchString(cfg.DeviceID) || cfg.OrderScope.AccountID < 1 || cfg.OrderScope.Generation < 1 || !reUUID.MatchString(cfg.OrderScope.DeliveryID) {
		return nil, nil, errors.New("order_scope_or_device_id_invalid")
	}
	canonEp, err := validateFnOSEndpointWithPort(strings.TrimSpace(cfg.FnOSEndpoint), allowLoopbackTest, cfg.Env, isolatedNonProdPort)
	if err != nil {
		return nil, nil, err
	}
	cfg.FnOSEndpoint = canonEp
	cfg.ExpectedScriptSHA256 = strings.ToLower(strings.TrimSpace(cfg.ExpectedScriptSHA256))
	if !reHex64.MatchString(cfg.ExpectedScriptSHA256) {
		return nil, nil, errors.New("expected_script_sha256_invalid")
	}
	if cfg.RoamStateDir == "" {
		cfg.RoamStateDir = "/var/run/nsp-wg-roam"
	}
	if !filepath.IsAbs(cfg.RoamStateDir) || strings.Contains(cfg.RoamStateDir, "..") {
		return nil, nil, errors.New("roam_state_dir_invalid")
	}
	if cfg.LiveIf == "" {
		cfg.LiveIf = "br-live"
	}
	if cfg.LanIf == "" {
		cfg.LanIf = "br-lan"
	}
	if cfg.MgmtLanPort == "" {
		cfg.MgmtLanPort = "lan1"
	}
	if cfg.MgmtLanPort != "lan1" {
		return nil, nil, errors.New("mgmt_lan_port_must_be_lan1")
	}
	if cfg.DailyWdev == "" {
		cfg.DailyWdev = "phy1-ap2"
	}
	if cfg.DailySSID == "" {
		cfg.DailySSID = "OpenWrt_5G"
	}
	for _, s := range []string{cfg.LiveIf, cfg.LanIf, cfg.MgmtLanPort, cfg.DailyWdev, cfg.DailySSID} {
		if !reSafeIf.MatchString(s) {
			return nil, nil, errors.New("interface_or_ssid_invalid")
		}
	}
	// Mandatory manager-approved local hard rate & transfer caps (NEVER injected from network!)
	validDown := cfg.ApprovedDownloadProfile == "" && cfg.ApprovedMaxTotalDownKbps >= 500 && cfg.ApprovedMaxTotalDownKbps <= hardMaxTotalCapKbps
	if cfg.ApprovedDownloadProfile == originalDownloadProfile {
		validDown = cfg.ApprovedMaxTotalDownKbps == 0 && cfg.ApprovedDownBytesPerStream == hardMaxDownBytes && cfg.ApprovedCurlMaxTimeSec == hardMaxCurlSec
	}
	if !validDown ||
		cfg.ApprovedMaxTotalUpKbps < 500 || cfg.ApprovedMaxTotalUpKbps > hardMaxTotalCapKbps ||
		cfg.ApprovedDownBytesPerStream < 1000000 || cfg.ApprovedDownBytesPerStream > hardMaxDownBytes ||
		cfg.ApprovedUpBytesPerStream < 1000000 || cfg.ApprovedUpBytesPerStream > hardMaxUpBytes ||
		cfg.ApprovedStreams < 1 || cfg.ApprovedStreams > hardMaxStreams ||
		cfg.ApprovedCurlMaxTimeSec < 5 || cfg.ApprovedCurlMaxTimeSec > hardMaxCurlSec {
		return nil, nil, errors.New("approved_local_rate_or_budget_caps_missing_or_invalid")
	}
	if cfg.PollIntervalSec < 2 || cfg.PollIntervalSec > 15 {
		cfg.PollIntervalSec = int(defaultPollInterval.Seconds())
	}
	mode := strings.TrimSpace(cfg.AuthMode)
	if mode == "" {
		if cfg.ClientID == legacyClientID && strings.TrimSpace(cfg.HMACSecretFile) != "" {
			mode = authModeLegacy
		} else {
			mode = authModeV21
		}
	}
	var authKeys *workerAuthKeys
	switch mode {
	case authModeLegacy:
		if cfg.ClientID != legacyClientID {
			return nil, nil, errors.New("legacy_hmac_mode_allowed_only_for_xr30_fsx")
		}
		secretRaw, err := readPrivateFileStrict(cfg.HMACSecretFile, []os.FileMode{0o600}, 4096)
		if err != nil {
			return nil, nil, fmt.Errorf("hmac_secret_read:%w", err)
		}
		secretKey := bytes.TrimSpace(secretRaw)
		if len(secretKey) < 32 {
			return nil, nil, errors.New("hmac_secret_too_short")
		}
		authKeys = &workerAuthKeys{
			authMode:      authModeLegacy,
			reqKey:        secretKey,
			respKey:       nil,
			keyVersion:    0,
			verifyRespSig: false,
		}
	case authModeV21:
		cfg.Env = strings.TrimSpace(cfg.Env)
		cfg.ReceiverID = strings.TrimSpace(cfg.ReceiverID)
		if !reEnv.MatchString(cfg.Env) || !reReceiver.MatchString(cfg.ReceiverID) || cfg.KeyVersion < 1 {
			return nil, nil, errors.New("v21_auth_metadata_invalid")
		}
		privPath := strings.TrimSpace(cfg.WorkerPrivateKeyFile)
		if privPath == "" {
			return nil, nil, errors.New("worker_private_key_file_required")
		}
		// Never allow reusing WireGuard interface private keys as the 4th worker key
		baseName := strings.ToLower(filepath.Base(privPath))
		if strings.HasPrefix(baseName, "wg0") || strings.HasPrefix(baseName, "wg1") || strings.HasPrefix(baseName, "wg_probe") || strings.Contains(strings.ToLower(privPath), "wireguard") {
			return nil, nil, errors.New("worker_key_cannot_reuse_wireguard_key")
		}
		privRawBytes, err := readPrivateFileStrict(privPath, []os.FileMode{0o600}, 256)
		if err != nil {
			return nil, nil, fmt.Errorf("worker_private_key_read:%w", err)
		}
		var priv32 []byte
		if len(privRawBytes) == 32 {
			priv32 = privRawBytes
		} else {
			priv32, err = decodeX25519Key32(string(privRawBytes), "worker_private_key")
			if err != nil {
				return nil, nil, err
			}
		}
		var expDevPub32 []byte
		if strings.TrimSpace(cfg.DeviceWorkerPublicKey) != "" {
			expDevPub32, err = decodeX25519Key32(cfg.DeviceWorkerPublicKey, "device_worker_public_key")
			if err != nil {
				return nil, nil, err
			}
		}
		fnosPub32, err := decodeX25519Key32(cfg.FnOSWorkerPublicKey, "fnos_worker_public_key")
		if err != nil {
			return nil, nil, err
		}
		kReq, kResp, _, err := deriveWorkerKeysV21(
			priv32, expDevPub32, fnosPub32,
			cfg.Env, cfg.ReceiverID,
			cfg.OrderScope.AccountID, cfg.OrderScope.DeliveryID, cfg.OrderScope.Generation,
			cfg.DeviceID, cfg.ClientID, cfg.KeyVersion,
		)
		if err != nil {
			return nil, nil, err
		}
		authKeys = &workerAuthKeys{
			authMode:      authModeV21,
			reqKey:        kReq,
			respKey:       kResp,
			keyVersion:    cfg.KeyVersion,
			verifyRespSig: true,
		}
	default:
		return nil, nil, errors.New("auth_mode_invalid")
	}
	cfg.AuthMode = mode
	if cfg.AllowedPhoneMACSHAFile != "" {
		shaRaw, err := readPrivateFileStrict(cfg.AllowedPhoneMACSHAFile, []os.FileMode{0o600}, 256)
		if err != nil {
			return nil, nil, fmt.Errorf("phone_sha_file:%w", err)
		}
		if !reHex64.MatchString(strings.ToLower(strings.TrimSpace(string(shaRaw)))) {
			return nil, nil, errors.New("phone_sha_invalid")
		}
	}
	if err := verifyPinnedScript(cfg.SpeedtestScriptPath, cfg.ExpectedScriptSHA256); err != nil {
		return nil, nil, err
	}
	if cfg.PassiveRecEnabled {
		cfg.ExpectedPassiveRecSHA256 = strings.ToLower(strings.TrimSpace(cfg.ExpectedPassiveRecSHA256))
		if !reHex64.MatchString(cfg.ExpectedPassiveRecSHA256) {
			return nil, nil, errors.New("expected_passive_rec_sha256_invalid")
		}
		if err := verifyPinnedScript(cfg.PassiveRecScriptPath, cfg.ExpectedPassiveRecSHA256); err != nil {
			return nil, nil, fmt.Errorf("passive_rec_script:%w", err)
		}
		if cfg.PassiveRecIntervalSec < minPassiveRecInterval || cfg.PassiveRecIntervalSec > maxPassiveRecInterval {
			cfg.PassiveRecIntervalSec = defaultPassiveRecInterval
		}
		if cfg.PassiveRecMaxRows < minPassiveRecMaxRows || cfg.PassiveRecMaxRows > maxPassiveRecMaxRows {
			cfg.PassiveRecMaxRows = defaultPassiveRecMaxRows
		}
	}
	if cfg.PassiveRoamEventsEnabled || cfg.PassiveRecRoleWitnessEnabled {
		if !cfg.PassiveRecEnabled {
			if cfg.PassiveRoamEventsEnabled {
				return nil, nil, errors.New("passive_roam_events_requires_passive_rec_enabled")
			}
			return nil, nil, errors.New("passive_rec_role_witness_requires_passive_rec_enabled")
		}
		if len(cfg.RelayEndpointRoles) < 2 || len(cfg.RelayEndpointRoles) > 8 {
			return nil, nil, errors.New("relay_endpoint_roles_required_for_roam_events")
		}
		normEp := make(map[string]string, len(cfg.RelayEndpointRoles))
		hasR1, hasR2 := false, false
		for rawK, rawV := range cfg.RelayEndpointRoles {
			k := strings.TrimSpace(rawK)
			v := strings.ToUpper(strings.TrimSpace(rawV))
			if k == "" || len(k) > 96 || strings.ContainsAny(k, " \t\r\n") || (v != "R1" && v != "R2") {
				return nil, nil, errors.New("relay_endpoint_roles_invalid")
			}
			if prev, dup := normEp[k]; dup && prev != v {
				return nil, nil, errors.New("relay_endpoint_roles_conflict")
			}
			normEp[k] = v
			if v == "R1" {
				hasR1 = true
			} else {
				hasR2 = true
			}
		}
		if !hasR1 || !hasR2 {
			return nil, nil, errors.New("relay_endpoint_roles_must_cover_r1_and_r2")
		}
		cfg.RelayEndpointRoles = normEp

		if cfg.PassiveRoamEventsEnabled {
			normTok := make(map[string]string, len(normEp)+len(cfg.RecRawRelayTokens))
			for k, v := range normEp {
				normTok[k] = v
			}
			if len(cfg.RecRawRelayTokens) > 16 {
				return nil, nil, errors.New("rec_raw_relay_tokens_too_many")
			}
			for rawK, rawV := range cfg.RecRawRelayTokens {
				k := strings.TrimSpace(rawK)
				v := strings.ToUpper(strings.TrimSpace(rawV))
				if k == "" || k == "-" || k == "?" || len(k) > 96 || strings.ContainsAny(k, " \t\r\n") || (v != "R1" && v != "R2") {
					return nil, nil, errors.New("rec_raw_relay_tokens_invalid")
				}
				if prev, dup := normTok[k]; dup && prev != v {
					return nil, nil, errors.New("rec_raw_relay_tokens_conflict")
				}
				normTok[k] = v
			}
			cfg.RecRawRelayTokens = normTok

			if cfg.PassiveRoamMaxEvents < 1 || cfg.PassiveRoamMaxEvents > maxPassiveRoamEventsLimit {
				cfg.PassiveRoamMaxEvents = defaultPassiveRoamMaxEvents
			}
		}
		if cfg.PassiveRecRoleWitnessEnabled {
			if cfg.PassiveRecWitnessPollMs < minPassiveRecWitnessPollMs || cfg.PassiveRecWitnessPollMs > maxPassiveRecWitnessPollMs {
				cfg.PassiveRecWitnessPollMs = defaultPassiveRecWitnessPollMs
			}
			if cfg.PassiveRecWitnessMaxEntries < minPassiveRecWitnessMaxEntries || cfg.PassiveRecWitnessMaxEntries > maxPassiveRecWitnessMaxEntries {
				cfg.PassiveRecWitnessMaxEntries = defaultPassiveRecWitnessMaxEntries
			}
		}
	}
	return &cfg, authKeys, nil
}

func verifyPinnedScript(scriptPath, expectedSHA string) error {
	raw, err := readPrivateFileStrict(scriptPath, []os.FileMode{0o700, 0o500}, 262144)
	if err != nil {
		return fmt.Errorf("script_untrusted:%w", err)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if !hmac.Equal([]byte(got), []byte(expectedSHA)) {
		return errors.New("script_sha256_mismatch")
	}
	return nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 6 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   4 * time.Second,
			KeepAlive: -1,
		}).DialContext,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("redirects_forbidden")
		},
	}
}

func verifyWorkerResponseSigV21(
	cfg *WorkerConfig,
	authKeys *workerAuthKeys,
	path string,
	reqNonce string,
	httpStatus int,
	respTS string,
	respSig string,
	respBytes []byte,
	now time.Time,
) error {
	if authKeys == nil || !authKeys.verifyRespSig {
		return nil
	}
	if len(authKeys.respKey) != 32 {
		return errors.New("resp_auth_key_missing")
	}
	respTS = strings.TrimSpace(respTS)
	respSig = strings.ToLower(strings.TrimSpace(respSig))
	if respTS == "" || !reHex64.MatchString(respSig) {
		return errors.New("resp_auth_headers_missing_or_invalid")
	}
	tsVal, err := strconv.ParseInt(respTS, 10, 64)
	if err != nil {
		return errors.New("resp_auth_ts_invalid")
	}
	if math.Abs(float64(now.Unix()-tsVal)) > 30.0 {
		return errors.New("resp_auth_ts_skew_exceeded")
	}
	bodySum := sha256.Sum256(respBytes)
	canon := fmt.Sprintf("RESP\n%s\n%s\n%d\n%s\n%s\n%s\n%d\n%d\n%s",
		path, reqNonce, httpStatus, respTS, cfg.ClientID, cfg.DeviceID,
		cfg.OrderScope.Generation, authKeys.keyVersion, hex.EncodeToString(bodySum[:]))
	mac := hmac.New(sha256.New, authKeys.respKey)
	mac.Write([]byte(canon))
	expSig := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(respSig), []byte(expSig)) {
		return errors.New("resp_auth_sig_mismatch")
	}
	return nil
}

func signedPostJSON(ctx context.Context, cli *http.Client, cfg *WorkerConfig, authKeys *workerAuthKeys, path string, reqObj any, outObj any) error {
	if authKeys == nil || len(authKeys.reqKey) < 32 {
		return errors.New("worker_auth_keys_invalid")
	}
	bodyBytes, err := json.Marshal(reqObj)
	if err != nil {
		return err
	}
	maxReqBytes := maxControlPayloadBytes
	if path == "/v1/xr30-speedtest/rec-status" {
		maxReqBytes = maxPassiveRecPayloadBytes
	}
	if len(bodyBytes) == 0 || len(bodyBytes) > maxReqBytes {
		return errors.New("req_body_size_exceeds_limit")
	}
	tsStr := strconv.FormatInt(time.Now().Unix(), 10)
	nonceHex, err := randomHex(16)
	if err != nil {
		return err
	}
	bodySum := sha256.Sum256(bodyBytes)
	canonical := fmt.Sprintf("POST\n%s\n%s\n%s\n%s\n%s\n%s",
		path, tsStr, nonceHex, cfg.ClientID, cfg.DeviceID, hex.EncodeToString(bodySum[:]))
	mac := hmac.New(sha256.New, authKeys.reqKey)
	mac.Write([]byte(canonical))
	sigHex := hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.FnOSEndpoint+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-NSP-Worker-Client", cfg.ClientID)
	req.Header.Set("X-NSP-Worker-Device", cfg.DeviceID)
	req.Header.Set("X-NSP-Worker-TS", tsStr)
	req.Header.Set("X-NSP-Worker-Nonce", nonceHex)
	req.Header.Set("X-NSP-Worker-Sig", sigHex)
	if authKeys.authMode == authModeV21 {
		req.Header.Set("X-NSP-Worker-Key-Ver", strconv.Itoa(authKeys.keyVersion))
	}

	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil || len(respBytes) > maxRespBytes {
		return errors.New("resp_read_failed")
	}
	// Strictly verify response authenticity BEFORE accepting status or payload (NEVER downgrade on failure!)
	if authKeys.verifyRespSig {
		if err := verifyWorkerResponseSigV21(
			cfg, authKeys, path, nonceHex, resp.StatusCode,
			resp.Header.Get("X-NSP-Worker-Resp-TS"),
			resp.Header.Get("X-NSP-Worker-Resp-Sig"),
			respBytes, time.Now(),
		); err != nil {
			return err
		}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http_status_%d", resp.StatusCode)
	}
	if outObj != nil {
		if err := json.Unmarshal(respBytes, outObj); err != nil {
			return err
		}
	}
	return nil
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func killProcessGroupAndWait(pgid int, doneCh <-chan error) error {
	return killProcessGroupAndWaitGrace(pgid, doneCh, pgidTermGrace)
}

func killProcessGroupAndWaitGrace(pgid int, doneCh <-chan error, grace time.Duration) error {
	select {
	case err := <-doneCh:
		return err
	default:
	}
	if pgid > 1 && pgid != os.Getpid() {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
	}
	if grace <= 0 {
		grace = pgidTermGrace
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case err := <-doneCh:
		return err
	case <-timer.C:
		if pgid > 1 && pgid != os.Getpid() {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
		return <-doneCh
	}
}

func parseSpeedtestFrame(rawText, expectedNonce string, cfg *WorkerConfig) (phase string, reason string, res *SpeedtestResultObj, err error) {
	if len(rawText) == 0 || len(rawText) > maxScriptStdoutBytes {
		return "failed", "frame_empty_or_oversized", nil, errors.New("frame_empty_or_oversized")
	}
	if reLeak.MatchString(rawText) {
		return "failed", "frame_leak_detected", nil, errors.New("frame_leak_detected")
	}
	lines := strings.Split(rawText, "\n")
	iBeg, iEnd := -1, -1
	for i, ln := range lines {
		s := strings.TrimSpace(ln)
		if s == "NSP_XR30_SPEEDTEST_V1_BEGIN" && iBeg == -1 {
			iBeg = i
		} else if s == "NSP_XR30_SPEEDTEST_V1_END" && iBeg != -1 {
			iEnd = i
			break
		}
	}
	if iBeg == -1 || iEnd == -1 || iEnd <= iBeg+1 {
		return "failed", "frame_markers_missing", nil, errors.New("frame_markers_missing")
	}
	kv := make(map[string]string, 24)
	for _, ln := range lines[iBeg+1 : iEnd] {
		s := strings.TrimSpace(ln)
		if s == "" {
			continue
		}
		idx := strings.IndexByte(s, '=')
		if idx <= 0 {
			return "failed", "frame_malformed", nil, errors.New("frame_malformed")
		}
		k := strings.TrimSpace(s[:idx])
		v := strings.TrimSpace(s[idx+1:])
		if _, dup := kv[k]; dup {
			return "failed", "frame_dup_key", nil, errors.New("frame_dup_key")
		}
		kv[k] = v
	}
	if !hmac.Equal([]byte(kv["NONCE"]), []byte(expectedNonce)) {
		return "failed", "frame_nonce_mismatch", nil, errors.New("frame_nonce_mismatch")
	}
	st := kv["STATUS"]
	rsn := kv["REASON"]
	if rsn == "" {
		rsn = st
	}
	switch st {
	case "busy":
		return "rejected", rsn, nil, nil
	case "aborted_mid_test":
		return "aborted", rsn, nil, nil
	case "failed":
		return "failed", rsn, nil, nil
	case "ok":
	default:
		return "failed", "frame_unknown_status", nil, errors.New("frame_unknown_status")
	}
	if kv["ROUTE_ENDPOINT_VERIFIED"] != "passed" || kv["IDLE_PRECHECK"] != "passed" ||
		kv["MIDTEST_MONITOR"] != "passed" || kv["BYTES_BUDGET_OK"] != "1" ||
		kv["ENDPOINTS"] != "speed.cloudflare.com/__down+__up" {
		return "failed", "frame_evidence_incomplete", nil, errors.New("frame_evidence_incomplete")
	}
	upV, err1 := strconv.ParseFloat(kv["UP_MBPS"], 64)
	dnV, err2 := strconv.ParseFloat(kv["DN_MBPS"], 64)
	epV, err3 := strconv.ParseInt(kv["UTC_EPOCH"], 10, 64)
	dnOk, err4 := strconv.Atoi(kv["DOWN_OK_STREAMS"])
	upOk, err5 := strconv.Atoi(kv["UP_OK_STREAMS"])
	dnB, err6 := strconv.ParseInt(kv["DOWN_BYTES_XFER"], 10, 64)
	upB, err7 := strconv.ParseInt(kv["UP_BYTES_XFER"], 10, 64)
	stEp, err8 := strconv.ParseInt(kv["RUN_STARTED_UTC_EPOCH"], 10, 64)
	enEp, err9 := strconv.ParseInt(kv["RUN_ENDED_UTC_EPOCH"], 10, 64)
	capDn, err10 := strconv.Atoi(kv["HARD_CAP_DOWN_KBPS"])
	capUp, err11 := strconv.Atoi(kv["HARD_CAP_UP_KBPS"])
	expectedProfile := "capped"
	downStreams := cfg.ApprovedStreams
	if cfg.ApprovedDownloadProfile == originalDownloadProfile {
		expectedProfile = originalDownloadProfile
		downStreams = hardMaxStreams
	}
	if kv["DOWNLOAD_PROFILE"] != expectedProfile || capDn != cfg.ApprovedMaxTotalDownKbps || capUp != cfg.ApprovedMaxTotalUpKbps ||
		dnOk > downStreams || dnB > int64(downStreams*cfg.ApprovedDownBytesPerStream) || upOk > cfg.ApprovedStreams ||
		err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil || err7 != nil ||
		err8 != nil || err9 != nil || err10 != nil || err11 != nil ||
		upV < 0.1 || upV > 2000 || dnV < 0.1 || dnV > 2000 || dnOk < 1 || upOk < 1 || dnB < 65536 || upB < 65536 ||
		stEp < 1700000000 || enEp < stEp || capUp < 500 ||
		!reCST.MatchString(kv["LOCAL_CST"]) || !reCST.MatchString(kv["RUN_STARTED_CST"]) || !reCST.MatchString(kv["RUN_ENDED_CST"]) {
		return "failed", "frame_metrics_invalid", nil, errors.New("frame_metrics_invalid")
	}
	var wgPtr *float64
	if kv["WG_RTT_MS"] != "" && kv["WG_RTT_MS"] != "UNKNOWN" {
		if wv, errW := strconv.ParseFloat(kv["WG_RTT_MS"], 64); errW == nil && wv >= 0.5 && wv <= 2000 {
			wgPtr = &wv
		}
	}
	var wgSentPtr *int
	var wgRecvPtr *int
	if kv["WG_PING_SENT"] != "" && kv["WG_PING_SENT"] != "UNKNOWN" && kv["WG_PING_RECV"] != "" && kv["WG_PING_RECV"] != "UNKNOWN" {
		sCnt, errS := strconv.Atoi(kv["WG_PING_SENT"])
		rCnt, errR := strconv.Atoi(kv["WG_PING_RECV"])
		if errS == nil && errR == nil && sCnt == 5 && rCnt >= 0 && rCnt <= sCnt {
			wgSentPtr = &sCnt
			wgRecvPtr = &rCnt
			if rCnt == 0 {
				wgPtr = nil
			}
		}
	}
	wifiOut := "UNKNOWN"
	rawWifi := strings.TrimSpace(kv["WIFI_SIGNAL_DBM"])
	if rawWifi == "NOT_CONNECTED" || strings.EqualFold(rawWifi, "nowifi") {
		wifiOut = "NOT_CONNECTED"
	} else if rawWifi != "" && rawWifi != "UNKNOWN" {
		if wDbm, errWF := strconv.Atoi(rawWifi); errWF == nil && wDbm >= -120 && wDbm <= -10 {
			wifiOut = strconv.Itoa(wDbm)
		}
	}
	return "completed", "ok", &SpeedtestResultObj{
		UpMbps:                 upV,
		DnMbps:                 dnV,
		WgRttMs:                wgPtr,
		WgPingSent:             wgSentPtr,
		WgPingReceived:         wgRecvPtr,
		UsToTikTokRttMs:        nil,
		PacketLossPct:          "UNKNOWN",
		WifiSignalDbm:          wifiOut,
		ActiveExitIf:           kv["ACTIVE_EXIT_IF"],
		ActiveExitRole:         kv["ACTIVE_EXIT_ROLE"],
		ActiveRelayRole:        kv["ACTIVE_RELAY_ROLE"],
		RouteEndpointVerified:  "passed",
		IdlePrecheck:           "passed",
		MidtestMonitor:         "passed",
		SelfUploadLiveObserved: kv["SELF_UPLOAD_LIVE_OBSERVED"] == "1",
		DownloadProfile:        expectedProfile,
		HardCapDownKbps:        capDn,
		HardCapUpKbps:          capUp,
		DownOkStreams:          dnOk,
		UpOkStreams:            upOk,
		DownBytesXfer:          dnB,
		UpBytesXfer:            upB,
		BytesBudgetOk:          true,
		StartedAtEpoch:         stEp,
		StartedAtCST:           kv["RUN_STARTED_CST"],
		EndedAtEpoch:           enEp,
		EndedAtCST:             kv["RUN_ENDED_CST"],
		MeasuredAtEpoch:        epV,
		MeasuredAtCST:          kv["LOCAL_CST"],
	}, nil
}

func runOneJob(parentCtx context.Context, cli *http.Client, cfg *WorkerConfig, authKeys *workerAuthKeys, job *PollResponse, pollStart time.Time) {
	postResult := func(phase, reason string, res *SpeedtestResultObj) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = signedPostJSON(ctx, cli, cfg, authKeys, "/v1/xr30-speedtest/result", ResultPayload{
			RequestID:  job.RequestID,
			Nonce:      job.Nonce,
			ClientID:   cfg.ClientID,
			DeviceID:   cfg.DeviceID,
			OrderScope: cfg.OrderScope,
			Phase:      phase,
			Reason:     reason,
			Result:     res,
		}, nil)
	}

	if parentCtx.Err() != nil {
		postResult("aborted", "worker_stopping", nil)
		return
	}
	if err := verifyPinnedScript(cfg.SpeedtestScriptPath, cfg.ExpectedScriptSHA256); err != nil {
		postResult("failed", "script_integrity_failed", nil)
		return
	}

	maxDur := job.MaxDurationSec
	if maxDur < 15 || maxDur > hardMaxDurationSec {
		maxDur = hardMaxDurationSec
	}
	leaseRem := job.LeaseRemainingSec
	if job.LeaseSeq < 1 || leaseRem <= 1.0 || leaseRem > 15.0 {
		postResult("rejected", "invalid_initial_lease", nil)
		return
	}

	// Anchor initial deadlines strictly to `pollStart` (never inflate with poll RTT) and verify still live BEFORE spawn!
	leaseDeadline := pollStart.Add(time.Duration(leaseRem * float64(time.Second)))
	hardDeadline := pollStart.Add(time.Duration(maxDur) * time.Second)
	if leaseDeadline.After(hardDeadline) {
		leaseDeadline = hardDeadline
	}
	if !time.Now().Add(500 * time.Millisecond).Before(leaseDeadline) {
		postResult("rejected", "initial_lease_already_expired", nil)
		return
	}
	curLeaseSeq := job.LeaseSeq

	// Strictly use local manager-approved worker.json caps & interfaces (NEVER injected by network response!)
	args := []string{
		cfg.SpeedtestScriptPath,
		"--nonce", job.Nonce,
		"--roam-state-dir", cfg.RoamStateDir,
		"--live-if", cfg.LiveIf,
		"--lan-if", cfg.LanIf,
		"--mgmt-lan-port", cfg.MgmtLanPort,
		"--daily-wdev", cfg.DailyWdev,
		"--daily-ssid", cfg.DailySSID,
		"--down-bytes", strconv.Itoa(cfg.ApprovedDownBytesPerStream),
		"--up-bytes", strconv.Itoa(cfg.ApprovedUpBytesPerStream),
		"--streams", strconv.Itoa(cfg.ApprovedStreams),
		"--curl-max-time", strconv.Itoa(cfg.ApprovedCurlMaxTimeSec),
		"--max-total-down-kbps", strconv.Itoa(cfg.ApprovedMaxTotalDownKbps),
		"--max-total-up-kbps", strconv.Itoa(cfg.ApprovedMaxTotalUpKbps),
	}
	if cfg.ApprovedDownloadProfile == originalDownloadProfile {
		args = append(args, "--original-download")
	}
	if cfg.AllowedPhoneMACSHAFile != "" {
		args = append(args, "--allowed-phone-sha-file", cfg.AllowedPhoneMACSHAFile)
	}

	cmd := exec.Command("/bin/sh", args...)
	cmd.Dir = "/tmp"
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"HOME=/root",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	outBuf := &cappedBuffer{max: maxScriptStdoutBytes + 1}
	cmd.Stdout = outBuf
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		postResult("failed", "script_spawn_failed", nil)
		return
	}
	childPgid := cmd.Process.Pid

	var (
		abortMu     sync.Mutex
		abortReason string
		doneCh      = make(chan error, 1)
	)
	abortAndWait := func(why string) error {
		abortMu.Lock()
		if abortReason == "" {
			abortReason = why
		}
		abortMu.Unlock()
		return killProcessGroupAndWait(childPgid, doneCh)
	}
	getAbort := func() string {
		abortMu.Lock()
		defer abortMu.Unlock()
		return abortReason
	}

	go func() {
		doneCh <- cmd.Wait()
	}()

	// Independent monotonic lease & hard-deadline timers + non-blocking heartbeat goroutine.
	// Heartbeat context deadline is clamped to min(leaseDeadline, hardDeadline, hbStart+4s), so a slow/hung
	// network call can NEVER delay child termination past `leaseDeadline` or inflate lease TTL with RTT.
	leaseTimer := time.NewTimer(time.Until(leaseDeadline))
	defer leaseTimer.Stop()
	hardTimer := time.NewTimer(time.Until(hardDeadline))
	defer hardTimer.Stop()
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()

	type hbReply struct {
		hbStart time.Time
		pr      ProgressResponse
		err     error
	}
	hbResCh := make(chan hbReply, 1)
	hbInFlight := false
	var hbCancel context.CancelFunc

	cancelInFlightHB := func() {
		if hbCancel != nil {
			hbCancel()
			hbCancel = nil
		}
	}
	defer cancelInFlightHB()

	resetLeaseTimer := func(newDeadline time.Time) {
		if !leaseTimer.Stop() {
			select {
			case <-leaseTimer.C:
			default:
			}
		}
		rem := time.Until(newDeadline)
		if rem <= 0 {
			rem = time.Nanosecond
		}
		leaseTimer.Reset(rem)
	}

	startHeartbeat := func() bool {
		if hbInFlight {
			return true
		}
		hbStart := time.Now()
		hbLimit := hbStart.Add(4 * time.Second)
		if leaseDeadline.Before(hbLimit) {
			hbLimit = leaseDeadline
		}
		if hardDeadline.Before(hbLimit) {
			hbLimit = hardDeadline
		}
		if !hbLimit.After(hbStart) {
			return false
		}
		var hbCtx context.Context
		hbCtx, hbCancel = context.WithDeadline(parentCtx, hbLimit)
		hbInFlight = true
		go func(ctxHB context.Context, startedAt time.Time) {
			var pr ProgressResponse
			errHB := signedPostJSON(ctxHB, cli, cfg, authKeys, "/v1/xr30-speedtest/progress", map[string]any{
				"request_id":  job.RequestID,
				"nonce":       job.Nonce,
				"client_id":   cfg.ClientID,
				"device_id":   cfg.DeviceID,
				"order_scope": cfg.OrderScope,
				"phase":       "running_worker",
			}, &pr)
			hbResCh <- hbReply{hbStart: startedAt, pr: pr, err: errHB}
		}(hbCtx, hbStart)
		return true
	}

	consecFail := 0
	var waitErr error
loop:
	for {
		select {
		case waitErr = <-doneCh:
			cancelInFlightHB()
			break loop
		case <-parentCtx.Done():
			cancelInFlightHB()
			waitErr = abortAndWait("worker_stopping")
			break loop
		case <-hardTimer.C:
			cancelInFlightHB()
			waitErr = abortAndWait("worker_max_duration_exceeded")
			break loop
		case <-leaseTimer.C:
			cancelInFlightHB()
			waitErr = abortAndWait("shared_idle_lease_expired_locally")
			break loop
		case <-ticker.C:
			if !startHeartbeat() {
				cancelInFlightHB()
				waitErr = abortAndWait("shared_idle_lease_expired_locally")
				break loop
			}
		case rep := <-hbResCh:
			hbInFlight = false
			cancelInFlightHB()
			now := time.Now()
			if !now.Before(hardDeadline) {
				waitErr = abortAndWait("worker_max_duration_exceeded")
				break loop
			}
			if !now.Before(leaseDeadline) {
				waitErr = abortAndWait("shared_idle_lease_expired_locally")
				break loop
			}
			if rep.err != nil || !rep.pr.OK {
				consecFail++
				if consecFail >= 2 {
					waitErr = abortAndWait("fnos_progress_heartbeat_lost")
					break loop
				}
				continue
			}
			consecFail = 0
			if !rep.pr.Continue {
				why := rep.pr.AbortReason
				if why == "" {
					why = "shared_idle_lease_revoked"
				}
				waitErr = abortAndWait(why)
				break loop
			}
			if rep.pr.LeaseSeq < curLeaseSeq {
				waitErr = abortAndWait("stale_lease_seq_rollback")
				break loop
			}
			if rep.pr.LeaseRemainingSec <= 0 || rep.pr.LeaseRemainingSec > 15.0 {
				waitErr = abortAndWait("invalid_heartbeat_lease_remaining")
				break loop
			}
			// Anchor renewed deadline strictly to heartbeat initiation time (`rep.hbStart`), NEVER reply arrival time!
			candDeadline := rep.hbStart.Add(time.Duration(rep.pr.LeaseRemainingSec * float64(time.Second)))
			if candDeadline.After(hardDeadline) {
				candDeadline = hardDeadline
			}
			if !candDeadline.After(now) {
				waitErr = abortAndWait("late_heartbeat_lease_already_expired")
				break loop
			}
			if rep.pr.LeaseSeq > curLeaseSeq {
				curLeaseSeq = rep.pr.LeaseSeq
				leaseDeadline = candDeadline
				resetLeaseTimer(leaseDeadline)
			} else if candDeadline.Before(leaseDeadline) {
				// Same lease_seq may only tighten, never extend, local deadline
				leaseDeadline = candDeadline
				resetLeaseTimer(leaseDeadline)
			}
		}
	}

	_ = waitErr
	if why := getAbort(); why != "" {
		postResult("aborted", why, nil)
		return
	}
	phase, reason, res, parseErr := parseSpeedtestFrame(outBuf.buf.String(), job.Nonce, cfg)
	if parseErr != nil {
		postResult("failed", reason, nil)
		return
	}
	postResult(phase, reason, res)
}

func validateSanitizedRecRow16(ln string) bool {
	if len(ln) == 0 || len(ln) > 256 || reLeak.MatchString(ln) {
		return false
	}
	f := strings.Fields(ln)
	if len(f) != 16 {
		return false
	}
	if !reHMS.MatchString(f[0]) {
		return false
	}
	if f[2] != "-" || f[3] != "-" || f[15] != "-" {
		return false
	}
	return true
}

func collectPassiveRecSnapshot(parentCtx context.Context, cfg *WorkerConfig) (*PassiveRecStatusPayload, error) {
	return collectPassiveRecSnapshotWithWitness(parentCtx, cfg, nil)
}

func collectPassiveRecSnapshotWithWitness(parentCtx context.Context, cfg *WorkerConfig, witnessStore *roleWitnessStore) (*PassiveRecStatusPayload, error) {
	if err := verifyPinnedScript(cfg.PassiveRecScriptPath, cfg.ExpectedPassiveRecSHA256); err != nil {
		return nil, err
	}
	execCtx, cancel := context.WithTimeout(parentCtx, passiveRecExecTimeout)
	defer cancel()

	// Fixed root-owned read-only script with ZERO args and closed stdin (never accepts remote options/commands)
	cmd := exec.Command("/bin/sh", cfg.PassiveRecScriptPath)
	cmd.Dir = "/tmp"
	cmd.Stdin = nil
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"TZ=CST-8",
		"HOME=/root",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	childPgid := cmd.Process.Pid
	doneWatch := make(chan struct{})
	go func() {
		select {
		case <-execCtx.Done():
			if childPgid > 1 && childPgid != os.Getpid() {
				_ = syscall.Kill(-childPgid, syscall.SIGTERM)
			}
			time.Sleep(500 * time.Millisecond)
			if childPgid > 1 && childPgid != os.Getpid() {
				_ = syscall.Kill(-childPgid, syscall.SIGKILL)
			}
		case <-doneWatch:
		}
	}()

	limReader := io.LimitReader(stdoutPipe, maxPassiveRecStdoutBytes+1)
	scanner := bufio.NewScanner(limReader)
	scanner.Buffer(make([]byte, 0, 8192), 64*1024)

	kv := make(map[string]string, 16)
	sawBegin := false
	sawEnd := false
	inRows := false
	sawRowsEnd := false
	totalBytes := 0
	maxRows := cfg.PassiveRecMaxRows
	if maxRows < minPassiveRecMaxRows || maxRows > maxPassiveRecMaxRows {
		maxRows = defaultPassiveRecMaxRows
	}
	ring := make([]string, 0, maxRows)
	ringIdx := 0
	totalRows := 0
	firstHMS := ""
	latestHMS := ""
	rowHasher := sha256.New()
	parseErr := error(nil)

	for scanner.Scan() {
		rawLn := scanner.Text()
		totalBytes += len(rawLn) + 1
		if totalBytes > maxPassiveRecStdoutBytes {
			parseErr = errors.New("passive_rec_stdout_oversized")
			break
		}
		s := strings.TrimSpace(rawLn)
		if !sawBegin {
			if s == "NSP_XR30_RO_V1_BEGIN" {
				sawBegin = true
			}
			continue
		}
		if s == "NSP_XR30_RO_V1_END" {
			sawEnd = true
			break
		}
		if inRows {
			if s == "ROWS_END" {
				inRows = false
				sawRowsEnd = true
				continue
			}
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			if !validateSanitizedRecRow16(s) {
				parseErr = errors.New("passive_rec_row_invalid")
				break
			}
			hms := s[:8]
			if firstHMS == "" {
				firstHMS = hms
			}
			latestHMS = hms
			totalRows++
			_, _ = rowHasher.Write([]byte(s))
			_, _ = rowHasher.Write([]byte{'\n'})
			if len(ring) < maxRows {
				ring = append(ring, s)
			} else {
				ring[ringIdx] = s
				ringIdx = (ringIdx + 1) % maxRows
			}
			continue
		}
		if s == "ROWS_BEGIN" {
			inRows = true
			continue
		}
		if s == "" {
			continue
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			parseErr = errors.New("passive_rec_kv_malformed")
			break
		}
		k := strings.TrimSpace(s[:eq])
		v := strings.TrimSpace(s[eq+1:])
		if _, dup := kv[k]; dup {
			parseErr = errors.New("passive_rec_kv_dup")
			break
		}
		kv[k] = v
	}
	scanErr := scanner.Err()
	if parseErr != nil {
		cancel()
		_ = stdoutPipe.Close()
	}
	waitErr := cmd.Wait()
	close(doneWatch)

	if parseErr != nil {
		return nil, parseErr
	}
	if scanErr != nil {
		return nil, scanErr
	}
	if waitErr != nil {
		return nil, waitErr
	}
	if !sawBegin || !sawEnd || inRows {
		return nil, errors.New("passive_rec_frame_incomplete")
	}
	st := kv["STATUS"]
	if st != "ok" && st != "log_not_present_yet" {
		return nil, errors.New("passive_rec_unknown_status")
	}
	if st == "ok" && !sawRowsEnd {
		return nil, errors.New("passive_rec_rows_end_missing")
	}
	dayNoDash := kv["DATE_NODASH"]
	locDate := kv["REMOTE_LOCAL_DATE"]
	locHMS := kv["REMOTE_LOCAL_HMS"]
	tzOff := kv["REMOTE_TZ_OFFSET"]
	timeSrc := kv["TIME_SOURCE"]
	utcEp, errEp := strconv.ParseInt(kv["REMOTE_UTC_EPOCH"], 10, 64)
	if !reDate8.MatchString(dayNoDash) || locDate != dayNoDash || !reHMS.MatchString(locHMS) ||
		errEp != nil || utcEp < 1700000000 {
		return nil, errors.New("passive_rec_meta_invalid")
	}
	if tzOff != "" && !reTZOff.MatchString(tzOff) {
		tzOff = ""
	}
	if timeSrc == "" || len(timeSrc) > 48 || reLeak.MatchString(timeSrc) {
		timeSrc = "openwrt_busybox_date"
	}
	var fileBytes int64
	if st == "ok" {
		fb, errFB := strconv.ParseInt(kv["FILE_BYTES"], 10, 64)
		if errFB != nil || fb < 0 || fb > 4194304 {
			return nil, errors.New("passive_rec_file_bytes_invalid")
		}
		fileBytes = fb
	}

	rowsOut := make([]string, 0, len(ring))
	if len(ring) > 0 {
		if totalRows <= maxRows {
			rowsOut = append(rowsOut, ring...)
		} else {
			rowsOut = append(rowsOut, ring[ringIdx:]...)
			rowsOut = append(rowsOut, ring[:ringIdx]...)
		}
	}

	payload := &PassiveRecStatusPayload{
		SchemaVersion:   1,
		Kind:            passiveRecPayloadKind,
		ClientID:        cfg.ClientID,
		DeviceID:        cfg.DeviceID,
		OrderScope:      cfg.OrderScope,
		Status:          st,
		DateNoDash:      dayNoDash,
		FileBytes:       fileBytes,
		RemoteUTCEpoch:  utcEp,
		RemoteLocalDate: locDate,
		RemoteLocalHMS:  locHMS,
		RemoteTZOffset:  tzOff,
		TimeSource:      timeSrc,
		TotalRows:       totalRows,
		ReturnedRows:    len(rowsOut),
		TruncatedToTail: totalRows > len(rowsOut),
		FirstRowHMS:     firstHMS,
		LatestRowHMS:    latestHMS,
		RowsSHA256:      hex.EncodeToString(rowHasher.Sum(nil)),
		Rows:            rowsOut,
	}
	if cfg.PassiveRecRoleWitnessEnabled && st == "ok" && witnessStore != nil && len(payload.Rows) > 0 {
		attachWitnessedRowRoles(payload, dayNoDash, witnessStore)
	}
	if cfg.PassiveRoamEventsEnabled && st == "ok" {
		if evs, evSHA := collectCorroboratedRoamEventsWithWitness(cfg, dayNoDash, locHMS, witnessStore); len(evs) > 0 && evSHA != "" {
			payload.RoamEvents = evs
			payload.RoamEventsSHA256 = evSHA
		}
	}
	// Strictly bound JSON payload size <= maxPassiveRecPayloadBytes (trim oldest rows from tail slice if needed)
	for len(payload.Rows) > 1 {
		b, errM := json.Marshal(payload)
		if errM == nil && len(b) <= maxPassiveRecPayloadBytes {
			break
		}
		cut := len(payload.Rows) / 4
		if cut < 1 {
			cut = 1
		}
		payload.Rows = payload.Rows[cut:]
		payload.ReturnedRows = len(payload.Rows)
		payload.TruncatedToTail = true
		if len(payload.WitnessedRowRoles) > 0 {
			pruneWitnessedRowRolesToRows(payload)
		}
	}
	// If still over budget, trim oldest witnessed row roles and recompute digest
	for len(payload.WitnessedRowRoles) > 0 {
		b, errM := json.Marshal(payload)
		if errM == nil && len(b) <= maxPassiveRecPayloadBytes {
			break
		}
		payload.WitnessedRowRoles = payload.WitnessedRowRoles[1:]
		if len(payload.WitnessedRowRoles) == 0 {
			payload.WitnessedRowRoles = nil
			payload.WitnessedRowRolesSHA256 = ""
		} else {
			payload.WitnessedRowRolesSHA256 = computeWitnessedRowRolesSHA256(payload.WitnessedRowRoles)
		}
	}
	// If still over budget even with minimal rows, trim oldest roam events and recompute digest
	for len(payload.RoamEvents) > 0 {
		b, errM := json.Marshal(payload)
		if errM == nil && len(b) <= maxPassiveRecPayloadBytes {
			break
		}
		payload.RoamEvents = payload.RoamEvents[1:]
		if len(payload.RoamEvents) == 0 {
			payload.RoamEvents = nil
			payload.RoamEventsSHA256 = ""
		} else {
			payload.RoamEventsSHA256 = computeRoamEventsSHA256(payload.RoamEvents)
		}
	}
	return payload, nil
}

type rawRecStateSample struct {
	sec       int
	relayRole string // "R1", "R2", or ""
	exitRole  string // "E1", "E2", or ""
}

func checkFixedRootOwnedDir(dirPath string) error {
	fi, err := os.Lstat(dirPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("dir_symlink_or_not_dir")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("dir_owner_mismatch")
	}
	return nil
}

func readFixedLiveRecFileStrict(baseName string, maxBytes int64) ([]byte, error) {
	if strings.Contains(baseName, "/") || strings.Contains(baseName, "..") || strings.ContainsRune(baseName, 0) {
		return nil, errors.New("live_rec_basename_invalid")
	}
	if err := checkFixedRootOwnedDir("/root"); err != nil {
		return nil, err
	}
	if err := checkFixedRootOwnedDir(liveRecFixedDir); err != nil {
		return nil, err
	}
	fullPath := filepath.Join(liveRecFixedDir, baseName)
	fi, err := os.Lstat(fullPath)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("live_rec_file_not_regular_or_symlink")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return nil, errors.New("live_rec_file_uid_or_nlink_untrusted")
	}
	if fi.Size() <= 0 || fi.Size() > maxBytes {
		return nil, errors.New("live_rec_file_size_invalid")
	}
	f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st2, ok2 := fst.Sys().(*syscall.Stat_t)
	if !ok2 || st2.Dev != st.Dev || st2.Ino != st.Ino || int(st2.Uid) != os.Geteuid() || st2.Nlink != 1 {
		return nil, errors.New("live_rec_file_changed_during_open")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("live_rec_file_read_failed")
	}
	return data, nil
}

func parseHMSToSecStrict(hms string) (int, bool) {
	if !reHMS.MatchString(hms) {
		return -1, false
	}
	hh, err1 := strconv.Atoi(hms[0:2])
	mm, err2 := strconv.Atoi(hms[3:5])
	ss, err3 := strconv.Atoi(hms[6:8])
	if err1 != nil || err2 != nil || err3 != nil {
		return -1, false
	}
	return hh*3600 + mm*60 + ss, true
}

func parseMonthAbbrStrict(m string) (time.Month, bool) {
	switch m {
	case "Jan":
		return time.January, true
	case "Feb":
		return time.February, true
	case "Mar":
		return time.March, true
	case "Apr":
		return time.April, true
	case "May":
		return time.May, true
	case "Jun":
		return time.June, true
	case "Jul":
		return time.July, true
	case "Aug":
		return time.August, true
	case "Sep":
		return time.September, true
	case "Oct":
		return time.October, true
	case "Nov":
		return time.November, true
	case "Dec":
		return time.December, true
	default:
		return 0, false
	}
}

func parseWeekdayAbbrStrict(w string) (time.Weekday, bool) {
	switch w {
	case "Sun":
		return time.Sunday, true
	case "Mon":
		return time.Monday, true
	case "Tue":
		return time.Tuesday, true
	case "Wed":
		return time.Wednesday, true
	case "Thu":
		return time.Thursday, true
	case "Fri":
		return time.Friday, true
	case "Sat":
		return time.Saturday, true
	default:
		return 0, false
	}
}

func parseRawLocalRecSamples(rawRecBytes []byte, tokenMap map[string]string) []rawRecStateSample {
	return parseRawLocalRecSamplesWithWitness(rawRecBytes, "", tokenMap, nil)
}

func parseRawLocalRecSamplesWithWitness(rawRecBytes []byte, dayNoDash string, tokenMap map[string]string, witnessStore *roleWitnessStore) []rawRecStateSample {
	samples := make([]rawRecStateSample, 0, 256)
	sc := bufio.NewScanner(bytes.NewReader(rawRecBytes))
	sc.Buffer(make([]byte, 0, 8192), 64*1024)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) != 16 {
			continue
		}
		sec, ok := parseHMSToSecStrict(f[0])
		if !ok {
			continue
		}
		rel := tokenMap[f[2]]
		ex := ""
		switch f[3] {
		case "wg0":
			ex = "E1"
		case "wg1":
			ex = "E2"
		}
		if witnessStore != nil && dayNoDash != "" {
			if canonRow, rowHMS, _, okCanon := canonicalizeRawRecRowToSanitized16(ln); okCanon {
				rSum := sha256.Sum256([]byte(canonRow))
				rSHA := hex.EncodeToString(rSum[:])
				if w, okW := witnessStore.Lookup(dayNoDash, rowHMS, rSHA); okW {
					if rel == "" {
						rel = w.RelayRole
					} else if rel != w.RelayRole {
						rel = ""
					}
					if ex == "" {
						ex = w.ExitRole
					} else if ex != w.ExitRole {
						ex = ""
					}
				}
			}
		}
		if rel == "" && ex == "" {
			continue
		}
		samples = append(samples, rawRecStateSample{sec: sec, relayRole: rel, exitRole: ex})
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i].sec < samples[j].sec })
	return samples
}

func corroborateAdjacentTransition(samples []rawRecStateSample, evSec int, isExit bool, wantFrom, wantTo string) bool {
	if wantFrom == "" || wantTo == "" || wantFrom == wantTo || len(samples) < 2 {
		return false
	}
	beforeIdx := -1
	beforeSec := -1
	// Prefer latest known sample strictly before evSec within bounded window, falling back to evSec if no earlier sample
	for i := range samples {
		s := samples[i]
		if s.sec < evSec-roamCorroborateWindowSec {
			continue
		}
		if s.sec > evSec {
			break
		}
		role := s.relayRole
		if isExit {
			role = s.exitRole
		}
		if role == "" {
			continue
		}
		if s.sec < evSec {
			beforeIdx = i
			beforeSec = s.sec
		} else if beforeIdx == -1 && role == wantFrom {
			beforeIdx = i
			beforeSec = s.sec
		}
	}
	if beforeIdx == -1 {
		return false
	}
	beforeRole := samples[beforeIdx].relayRole
	if isExit {
		beforeRole = samples[beforeIdx].exitRole
	}
	if beforeRole != wantFrom {
		return false
	}

	// Find earliest known sample strictly AFTER beforeSec within [evSec, evSec + roamCorroborateWindowSec]
	// and verify the first changed state matches wantTo (rejects uncorroborated or mismatched transitions).
	sawTarget := false
	for i := beforeIdx + 1; i < len(samples); i++ {
		s := samples[i]
		if s.sec <= beforeSec {
			continue
		}
		if s.sec > evSec+roamCorroborateWindowSec {
			break
		}
		role := s.relayRole
		if isExit {
			role = s.exitRole
		}
		if role == "" {
			continue
		}
		if s.sec < evSec {
			// Still prior to event timestamp: must remain wantFrom
			if role != wantFrom {
				return false
			}
			continue
		}
		if role == wantFrom {
			// Transition may take 1s to appear in rec; keep scanning inside bounded window
			continue
		}
		if role == wantTo {
			sawTarget = true
			break
		}
		return false
	}
	return sawTarget
}

func computeRoamEventsSHA256(events []SanitizedRoamEventItem) string {
	b, err := json.Marshal(events)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func strPtrCopy(s string) *string {
	v := s
	return &v
}

// collectCorroboratedRoamEvents parses ONLY fixed local root-owned /root/live-rec/events-YYYYMMDD.log
// and corroborates each candidate relay/exit transition against raw local /root/live-rec/rec-YYYYMMDD.log
// col3/4 before+after samples. Unknown formats, init/restore/both_down, repeated same states, or
// uncorroborated log entries are silently omitted (never guessed; raw endpoints/reasons never leave XR30).
func collectCorroboratedRoamEvents(cfg *WorkerConfig, dayNoDash, localHMS string) ([]SanitizedRoamEventItem, string) {
	return collectCorroboratedRoamEventsWithWitness(cfg, dayNoDash, localHMS, nil)
}

func collectCorroboratedRoamEventsWithWitness(cfg *WorkerConfig, dayNoDash, localHMS string, witnessStore *roleWitnessStore) ([]SanitizedRoamEventItem, string) {
	if !cfg.PassiveRoamEventsEnabled || !reDate8.MatchString(dayNoDash) {
		return nil, ""
	}
	nowSec, okNow := parseHMSToSecStrict(localHMS)
	if !okNow {
		return nil, ""
	}
	maxAllowedSec := nowSec + 60

	evRaw, errEv := readFixedLiveRecFileStrict("events-"+dayNoDash+".log", maxLocalRoamFileBytes)
	if errEv != nil || len(evRaw) == 0 {
		return nil, ""
	}
	recRaw, errRec := readFixedLiveRecFileStrict("rec-"+dayNoDash+".log", maxLocalRoamFileBytes)
	if errRec != nil || len(recRaw) == 0 {
		return nil, ""
	}
	recSamples := parseRawLocalRecSamplesWithWitness(recRaw, dayNoDash, cfg.RecRawRelayTokens, witnessStore)
	if len(recSamples) < 2 {
		return nil, ""
	}

	cstLoc := time.FixedZone("CST", 8*3600)
	seen := make(map[string]struct{}, 32)
	out := make([]SanitizedRoamEventItem, 0, 32)

	sc := bufio.NewScanner(bytes.NewReader(evRaw))
	sc.Buffer(make([]byte, 0, 8192), 64*1024)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") || len(ln) > 1024 {
			continue
		}
		m := reLogreadRoamLine.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		wd, okW := parseWeekdayAbbrStrict(m[1])
		mo, okM := parseMonthAbbrStrict(m[2])
		dayNum, errD := strconv.Atoi(m[3])
		hh, errH := strconv.Atoi(m[4])
		mm, errMi := strconv.Atoi(m[5])
		ss, errS := strconv.Atoi(m[6])
		yr, errY := strconv.Atoi(m[7])
		body := strings.TrimSpace(m[8])
		if !okW || !okM || errD != nil || errH != nil || errMi != nil || errS != nil || errY != nil {
			continue
		}
		tParsed := time.Date(yr, mo, dayNum, hh, mm, ss, 0, cstLoc)
		if tParsed.Year() != yr || tParsed.Month() != mo || tParsed.Day() != dayNum || tParsed.Weekday() != wd {
			continue
		}
		if tParsed.Format("20060102") != dayNoDash {
			continue
		}
		hms := fmt.Sprintf("%02d:%02d:%02d", hh, mm, ss)
		evSec := hh*3600 + mm*60 + ss
		if evSec > maxAllowedSec {
			continue
		}

		// Skip init/restore/both_down/manual/drill lines unconditionally
		if reRoamIgnoreToken.MatchString(body) {
			continue
		}

		// Case 1: Relay transition `ACTIVE=<active_ep> PROBE=<probe_ep> (<reason>)`
		if ma := reRoamActiveLine.FindStringSubmatch(body); ma != nil {
			actEp := ma[1]
			prbEp := ma[2]
			reasonLower := strings.ToLower(strings.TrimSpace(ma[3]))
			toRole, okAct := cfg.RelayEndpointRoles[actEp]
			fromRole, okPrb := cfg.RelayEndpointRoles[prbEp]
			if !okAct || !okPrb || toRole == fromRole {
				continue
			}
			var evType string
			if reRelaySwitchReason.MatchString(reasonLower) {
				evType = "failover_switch"
			} else if reRelayFailbackReasn.MatchString(reasonLower) && fromRole == "R2" && toRole == "R1" {
				evType = "failback_recover"
			} else {
				continue
			}
			if !corroborateAdjacentTransition(recSamples, evSec, false, fromRole, toRole) {
				continue
			}
			key := hms + "|" + evType + "|" + fromRole + "|" + toRole + "|"
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, SanitizedRoamEventItem{
				TimeCST:   hms,
				EventType: evType,
				FromRelay: strPtrCopy(fromRole),
				ToRelay:   strPtrCopy(toRole),
			})
			continue
		}

		// Case 2: Exit transition `[EXIT_FAILOVER]` (E1->E2) or `[EXIT_FAILBACK]` (E2->E1)
		hasFO := strings.Contains(body, "[EXIT_FAILOVER]")
		hasFB := strings.Contains(body, "[EXIT_FAILBACK]")
		if hasFO != hasFB {
			evType := "exit_switch"
			wantFrom, wantTo := "E1", "E2"
			if hasFB {
				evType = "exit_recover"
				wantFrom, wantTo = "E2", "E1"
			}
			if !corroborateAdjacentTransition(recSamples, evSec, true, wantFrom, wantTo) {
				continue
			}
			key := hms + "|" + evType + "|||" + wantTo
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, SanitizedRoamEventItem{
				TimeCST:   hms,
				EventType: evType,
				ExitRole:  strPtrCopy(wantTo),
			})
		}
	}

	if errScan := sc.Err(); errScan != nil || len(out) == 0 {
		return nil, ""
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TimeCST != out[j].TimeCST {
			return out[i].TimeCST < out[j].TimeCST
		}
		return out[i].EventType < out[j].EventType
	})
	maxEv := cfg.PassiveRoamMaxEvents
	if maxEv < 1 || maxEv > maxPassiveRoamEventsLimit {
		maxEv = defaultPassiveRoamMaxEvents
	}
	if len(out) > maxEv {
		out = out[len(out)-maxEv:]
	}
	return out, computeRoamEventsSHA256(out)
}

// ---------------------------------------------------------------------------
// Passive Same-Second Role Witness (Opt-In, Default OFF, Pure Read-Only)
// ---------------------------------------------------------------------------

type strictFileMeta struct {
	dev         uint64
	ino         uint64
	size        int64
	modTimeNano int64
	uid         uint32
	nlink       uint64
}

type routerRoleSnapshot struct {
	valid            bool
	capturedStart    time.Time
	capturedEnd      time.Time
	dayNoDash        string
	cstSec           int
	activeExit       string // "wg0" or "wg1"
	relayRole        string // "R1" or "R2"
	selectedEp       string
	table100Dev      string
	wgEndpointsCanon string
	exitFileMeta     strictFileMeta
	exitFileBytes    []byte
	roamStateMeta    strictFileMeta
	roamStateBytes   []byte
	e2StateMeta      strictFileMeta
	e2StateBytes     []byte
}

type witnessRowKey struct {
	dayNoDash string
	timeCST   string
	rowSHA256 string
}

type witnessedRowEntry struct {
	DayNoDash  string
	TimeCST    string
	Sec        int
	RowSHA256  string
	RelayRole  string // "R1" or "R2"
	ExitIf     string // "wg0" or "wg1"
	ExitRole   string // "E1" or "E2"
	conflicted bool
}

type roleWitnessStore struct {
	mu         sync.RWMutex
	maxEntries int
	curDay     string
	entries    map[witnessRowKey]witnessedRowEntry
	order      []witnessRowKey
}

func newRoleWitnessStore(maxEntries int) *roleWitnessStore {
	if maxEntries < minPassiveRecWitnessMaxEntries || maxEntries > maxPassiveRecWitnessMaxEntries {
		maxEntries = defaultPassiveRecWitnessMaxEntries
	}
	return &roleWitnessStore{
		maxEntries: maxEntries,
		entries:    make(map[witnessRowKey]witnessedRowEntry, 256),
		order:      make([]witnessRowKey, 0, 256),
	}
}

func exitIfToRole(exitIf string) string {
	switch exitIf {
	case "wg0":
		return "E1"
	case "wg1":
		return "E2"
	default:
		return ""
	}
}

func (s *roleWitnessStore) Record(dayNoDash, timeCST string, sec int, rowSHA256, relayRole, exitIf string) {
	exitRole := exitIfToRole(exitIf)
	if !reDate8.MatchString(dayNoDash) || !reHMS.MatchString(timeCST) || !reHex64.MatchString(rowSHA256) ||
		(relayRole != "R1" && relayRole != "R2") || exitRole == "" {
		return
	}
	key := witnessRowKey{dayNoDash: dayNoDash, timeCST: timeCST, rowSHA256: rowSHA256}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.curDay != "" && s.curDay != dayNoDash {
		s.entries = make(map[witnessRowKey]witnessedRowEntry, 256)
		s.order = s.order[:0]
	}
	s.curDay = dayNoDash
	if prev, exists := s.entries[key]; exists {
		if prev.conflicted || prev.RelayRole != relayRole || prev.ExitIf != exitIf {
			prev.conflicted = true
			prev.RelayRole = ""
			prev.ExitIf = ""
			prev.ExitRole = ""
			s.entries[key] = prev
		}
		return
	}
	for len(s.order) >= s.maxEntries {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.entries, oldest)
	}
	s.entries[key] = witnessedRowEntry{
		DayNoDash: dayNoDash,
		TimeCST:   timeCST,
		Sec:       sec,
		RowSHA256: rowSHA256,
		RelayRole: relayRole,
		ExitIf:    exitIf,
		ExitRole:  exitRole,
	}
	s.order = append(s.order, key)
}

func (s *roleWitnessStore) Lookup(dayNoDash, timeCST, rowSHA256 string) (witnessedRowEntry, bool) {
	if s == nil {
		return witnessedRowEntry{}, false
	}
	key := witnessRowKey{dayNoDash: dayNoDash, timeCST: timeCST, rowSHA256: rowSHA256}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.curDay != dayNoDash {
		return witnessedRowEntry{}, false
	}
	ent, ok := s.entries[key]
	if !ok || ent.conflicted || (ent.RelayRole != "R1" && ent.RelayRole != "R2") || (ent.ExitIf != "wg0" && ent.ExitIf != "wg1") {
		return witnessedRowEntry{}, false
	}
	return ent, true
}

func computeWitnessedRowRolesSHA256(items []WitnessedRowRoleItem) string {
	b, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func attachWitnessedRowRoles(payload *PassiveRecStatusPayload, dayNoDash string, store *roleWitnessStore) {
	if payload == nil || store == nil || len(payload.Rows) == 0 {
		return
	}
	wItems := make([]WitnessedRowRoleItem, 0, len(payload.Rows))
	seen := make(map[string]struct{}, len(payload.Rows))
	for _, rLn := range payload.Rows {
		if len(rLn) < 8 {
			continue
		}
		rHMS := rLn[:8]
		rSum := sha256.Sum256([]byte(rLn))
		rSHA := hex.EncodeToString(rSum[:])
		wk := rHMS + "|" + rSHA
		if _, dup := seen[wk]; dup {
			continue
		}
		if w, ok := store.Lookup(dayNoDash, rHMS, rSHA); ok {
			seen[wk] = struct{}{}
			wItems = append(wItems, WitnessedRowRoleItem{
				TimeCST:   rHMS,
				RowSHA256: rSHA,
				RelayRole: w.RelayRole,
				ExitIf:    w.ExitIf,
			})
		}
	}
	if len(wItems) > 0 {
		payload.WitnessedRowRoles = wItems
		payload.WitnessedRowRolesSHA256 = computeWitnessedRowRolesSHA256(wItems)
	}
}

func pruneWitnessedRowRolesToRows(payload *PassiveRecStatusPayload) {
	if payload == nil || len(payload.WitnessedRowRoles) == 0 {
		return
	}
	rowSet := make(map[string]struct{}, len(payload.Rows))
	for _, rLn := range payload.Rows {
		if len(rLn) < 8 {
			continue
		}
		rSum := sha256.Sum256([]byte(rLn))
		rowSet[rLn[:8]+"|"+hex.EncodeToString(rSum[:])] = struct{}{}
	}
	kept := make([]WitnessedRowRoleItem, 0, len(payload.WitnessedRowRoles))
	for _, it := range payload.WitnessedRowRoles {
		if _, ok := rowSet[it.TimeCST+"|"+it.RowSHA256]; ok {
			kept = append(kept, it)
		}
	}
	if len(kept) == 0 {
		payload.WitnessedRowRoles = nil
		payload.WitnessedRowRolesSHA256 = ""
		return
	}
	payload.WitnessedRowRoles = kept
	payload.WitnessedRowRolesSHA256 = computeWitnessedRowRolesSHA256(kept)
}

// canonicalizeRawRecRowToSanitized16 transforms a raw 16-column live-rec row into the exact
// sanitized 16-column row produced by xr30-live-rec-readonly.sh so witness digests match 1-to-1.
func canonicalizeRawRecRowToSanitized16(rawLn string) (string, string, int, bool) {
	ln := strings.TrimSpace(strings.TrimSuffix(rawLn, "\r"))
	if ln == "" || strings.HasPrefix(ln, "#") || len(ln) > 512 {
		return "", "", -1, false
	}
	f := strings.Fields(ln)
	if len(f) != 16 {
		return "", "", -1, false
	}
	sec, okHMS := parseHMSToSecStrict(f[0])
	if !okHMS || !reRecMode.MatchString(f[1]) {
		return "", "", -1, false
	}
	for k := 4; k <= 8; k++ {
		if f[k] != "-" && !reRecUint.MatchString(f[k]) {
			return "", "", -1, false
		}
	}
	c10 := "-"
	if f[9] == "-" || reRecUint.MatchString(f[9]) {
		c10 = f[9]
	}
	if (f[10] != "-" && !reRecUint.MatchString(f[10])) || (f[11] != "-" && !reRecUint.MatchString(f[11])) {
		return "", "", -1, false
	}
	if f[12] != "nowifi" && f[12] != "-" {
		if len(f[12]) > 7 || !reRecWifiSig.MatchString(f[12]) {
			return "", "", -1, false
		}
		sigV, errSig := strconv.ParseFloat(f[12], 64)
		if errSig != nil || sigV < -120.0 || sigV > -1.0 {
			return "", "", -1, false
		}
	}
	c14 := "-"
	if f[12] != "nowifi" && f[12] != "-" {
		if f[13] == "-" || (len(f[13]) <= 12 && reRecWifiRate.MatchString(f[13])) {
			c14 = f[13]
		}
	}
	if f[14] != "-" && !reRecUint.MatchString(f[14]) {
		return "", "", -1, false
	}
	canon := strings.Join([]string{
		f[0], f[1], "-", "-", f[4], f[5], f[6], f[7], f[8], c10, f[10], f[11], f[12], c14, f[14], "-",
	}, " ")
	if !validateSanitizedRecRow16(canon) {
		return "", "", -1, false
	}
	return canon, f[0], sec, true
}

func readRootOwnedSmallFileStrict(dirPath, baseName string, maxBytes int64) ([]byte, strictFileMeta, error) {
	if strings.Contains(baseName, "/") || strings.Contains(baseName, "..") || strings.ContainsRune(baseName, 0) {
		return nil, strictFileMeta{}, errors.New("witness_basename_invalid")
	}
	if err := checkFixedRootOwnedDir(dirPath); err != nil {
		return nil, strictFileMeta{}, err
	}
	fullPath := filepath.Join(dirPath, baseName)
	fi, err := os.Lstat(fullPath)
	if err != nil {
		return nil, strictFileMeta{}, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, strictFileMeta{}, errors.New("witness_file_not_regular_or_symlink")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return nil, strictFileMeta{}, errors.New("witness_file_uid_or_nlink_untrusted")
	}
	if fi.Size() <= 0 || fi.Size() > maxBytes {
		return nil, strictFileMeta{}, errors.New("witness_file_size_invalid")
	}
	f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, strictFileMeta{}, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, strictFileMeta{}, err
	}
	st2, ok2 := fst.Sys().(*syscall.Stat_t)
	if !ok2 || st2.Dev != st.Dev || st2.Ino != st.Ino || int(st2.Uid) != os.Geteuid() || st2.Nlink != 1 {
		return nil, strictFileMeta{}, errors.New("witness_file_changed_during_open")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes || int64(len(data)) != fst.Size() {
		return nil, strictFileMeta{}, errors.New("witness_file_read_mismatch")
	}
	meta := strictFileMeta{
		dev:         uint64(st2.Dev),
		ino:         uint64(st2.Ino),
		size:        fst.Size(),
		modTimeNano: fst.ModTime().UnixNano(),
		uid:         uint32(st2.Uid),
		nlink:       uint64(st2.Nlink),
	}
	return data, meta, nil
}

func stripMatchingQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseRoamStateFileEndpoint(raw []byte) (string, bool) {
	if len(raw) == 0 || bytes.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	activeVals := make([]string, 0, 2)
	bareVals := make([]string, 0, 2)
	sawKV := false
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.ContainsRune(ln, '=') {
			sawKV = true
			for _, tok := range strings.Fields(ln) {
				if strings.HasPrefix(tok, "ACTIVE=") {
					v := stripMatchingQuotes(strings.TrimSpace(tok[len("ACTIVE="):]))
					activeVals = append(activeVals, v)
				}
			}
		} else {
			bareVals = append(bareVals, stripMatchingQuotes(ln))
		}
	}
	if sc.Err() != nil {
		return "", false
	}
	var ep string
	if len(activeVals) > 0 {
		if len(activeVals) != 1 {
			return "", false
		}
		ep = activeVals[0]
	} else if !sawKV && len(bareVals) == 1 {
		ep = bareVals[0]
	} else {
		return "", false
	}
	if ep == "" || len(ep) > 96 || strings.ContainsAny(ep, " \t\r\n") {
		return "", false
	}
	return ep, true
}

func parseTable100DefaultDev(out string) (string, bool) {
	found := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[0] != "default" {
			continue
		}
		if found != "" {
			return "", false
		}
		dev := ""
		for i := 1; i < len(f)-1; i++ {
			if f[i] == "dev" {
				if dev != "" {
					return "", false
				}
				dev = f[i+1]
			}
		}
		if dev != "wg0" && dev != "wg1" {
			return "", false
		}
		found = dev
	}
	if sc.Err() != nil || found == "" {
		return "", false
	}
	return found, true
}

func parseWGEndpointsStrict(out string, relayEpRoles map[string]string) (string, string, bool) {
	canonLines := make([]string, 0, 4)
	matched := make([]string, 0, 2)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" {
			continue
		}
		f := strings.Fields(ln)
		if len(f) != 2 {
			return "", "", false
		}
		canonLines = append(canonLines, f[0]+"\t"+f[1])
		if f[1] != "(none)" {
			if _, ok := relayEpRoles[f[1]]; ok {
				matched = append(matched, f[1])
			}
		}
	}
	if sc.Err() != nil || len(matched) != 1 {
		return "", "", false
	}
	sort.Strings(canonLines)
	return matched[0], strings.Join(canonLines, "\n"), true
}

func runFixedSystemReadOnlyCmd(ctx context.Context, candidates []string, args ...string) (string, error) {
	binPath := ""
	for _, cand := range candidates {
		fi, err := os.Stat(cand)
		if err == nil && fi.Mode().IsRegular() && (fi.Mode().Perm()&0o111) != 0 {
			binPath = cand
			break
		}
	}
	if binPath == "" {
		return "", errors.New("fixed_system_binary_missing")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, witnessCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, binPath, args...)
	cmd.Dir = "/tmp"
	cmd.Stdin = nil
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
	}
	outBuf := &cappedBuffer{max: 16384 + 1}
	cmd.Stdout = outBuf
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if outBuf.buf.Len() > 16384 {
		return "", errors.New("fixed_system_cmd_output_oversized")
	}
	return outBuf.buf.String(), nil
}

func captureAuthoritativeRoleSnapshot(
	ctx context.Context,
	roamStateDir string,
	relayEpRoles map[string]string,
	nowFn func() time.Time,
	ipCmdFn func(context.Context, ...string) (string, error),
	wgCmdFn func(context.Context, ...string) (string, error),
) *routerRoleSnapshot {
	cstLoc := time.FixedZone("CST", 8*3600)
	tStart := nowFn().In(cstLoc)

	exitBytes, exitMeta, err := readRootOwnedSmallFileStrict(roamStateDir, "wg-active.exit", maxWitnessStateFileBytes)
	if err != nil {
		return nil
	}
	activeExit := strings.TrimSpace(string(exitBytes))
	if activeExit != "wg0" && activeExit != "wg1" {
		return nil
	}
	roamBytes, roamMeta, err := readRootOwnedSmallFileStrict(roamStateDir, "wg-roam.state", maxWitnessStateFileBytes)
	if err != nil {
		return nil
	}
	epWG0, ok0 := parseRoamStateFileEndpoint(roamBytes)
	if !ok0 {
		return nil
	}
	if _, known0 := relayEpRoles[epWG0]; !known0 {
		return nil
	}
	e2Bytes, e2Meta, err := readRootOwnedSmallFileStrict(roamStateDir, "wg-e2.state", maxWitnessStateFileBytes)
	if err != nil {
		return nil
	}
	epWG1, ok1 := parseRoamStateFileEndpoint(e2Bytes)
	if !ok1 {
		return nil
	}
	if _, known1 := relayEpRoles[epWG1]; !known1 {
		return nil
	}

	selectedEp := epWG0
	if activeExit == "wg1" {
		selectedEp = epWG1
	}
	relayRole, okRole := relayEpRoles[selectedEp]
	if !okRole || (relayRole != "R1" && relayRole != "R2") {
		return nil
	}

	ipOut, errIP := ipCmdFn(ctx, "-4", "route", "show", "table", "100")
	if errIP != nil {
		return nil
	}
	t100Dev, okT100 := parseTable100DefaultDev(ipOut)
	if !okT100 || t100Dev != activeExit {
		return nil
	}

	wgOut, errWG := wgCmdFn(ctx, "show", activeExit, "endpoints")
	if errWG != nil {
		return nil
	}
	liveEp, wgCanon, okWG := parseWGEndpointsStrict(wgOut, relayEpRoles)
	if !okWG || liveEp != selectedEp {
		return nil
	}

	tEnd := nowFn().In(cstLoc)
	if tEnd.Before(tStart) {
		return nil
	}
	dayStart := tStart.Format("20060102")
	dayEnd := tEnd.Format("20060102")
	secStart := tStart.Hour()*3600 + tStart.Minute()*60 + tStart.Second()
	secEnd := tEnd.Hour()*3600 + tEnd.Minute()*60 + tEnd.Second()
	if dayStart != dayEnd || secStart != secEnd {
		// Snapshot straddled a CST second boundary -> fail closed
		return nil
	}

	return &routerRoleSnapshot{
		valid:            true,
		capturedStart:    tStart,
		capturedEnd:      tEnd,
		dayNoDash:        dayStart,
		cstSec:           secStart,
		activeExit:       activeExit,
		relayRole:        relayRole,
		selectedEp:       selectedEp,
		table100Dev:      t100Dev,
		wgEndpointsCanon: wgCanon,
		exitFileMeta:     exitMeta,
		exitFileBytes:    exitBytes,
		roamStateMeta:    roamMeta,
		roamStateBytes:   roamBytes,
		e2StateMeta:      e2Meta,
		e2StateBytes:     e2Bytes,
	}
}

func snapshotsBracketStable(pre, post *routerRoleSnapshot, rowDay string, rowSec int) bool {
	if pre == nil || post == nil || !pre.valid || !post.valid {
		return false
	}
	if post.capturedStart.Before(pre.capturedEnd) {
		return false
	}
	if pre.dayNoDash != rowDay || post.dayNoDash != rowDay || pre.cstSec != rowSec || post.cstSec != rowSec {
		return false
	}
	if pre.activeExit != post.activeExit || pre.relayRole != post.relayRole || pre.selectedEp != post.selectedEp {
		return false
	}
	if pre.table100Dev != post.table100Dev || pre.table100Dev != pre.activeExit {
		return false
	}
	if pre.wgEndpointsCanon == "" || pre.wgEndpointsCanon != post.wgEndpointsCanon {
		return false
	}
	if pre.exitFileMeta != post.exitFileMeta || !bytes.Equal(pre.exitFileBytes, post.exitFileBytes) {
		return false
	}
	if pre.roamStateMeta != post.roamStateMeta || !bytes.Equal(pre.roamStateBytes, post.roamStateBytes) {
		return false
	}
	if pre.e2StateMeta != post.e2StateMeta || !bytes.Equal(pre.e2StateBytes, post.e2StateBytes) {
		return false
	}
	return true
}

type roleWitnessSampler struct {
	recParentDir  string
	recDir        string
	roamStateDir  string
	relayEpRoles  map[string]string
	pollInterval  time.Duration
	store         *roleWitnessStore
	nowFn         func() time.Time
	captureSnapFn func(context.Context) *routerRoleSnapshot

	initialized bool
	dayNoDash   string
	hasInode    bool
	dev         uint64
	ino         uint64
	offset      int64
	partial     []byte
	preSnap     *routerRoleSnapshot
}

func newRoleWitnessSampler(cfg *WorkerConfig, store *roleWitnessStore) *roleWitnessSampler {
	pollMs := cfg.PassiveRecWitnessPollMs
	if pollMs < minPassiveRecWitnessPollMs || pollMs > maxPassiveRecWitnessPollMs {
		pollMs = defaultPassiveRecWitnessPollMs
	}
	s := &roleWitnessSampler{
		recParentDir: "/root",
		recDir:       liveRecFixedDir,
		roamStateDir: cfg.RoamStateDir,
		relayEpRoles: cfg.RelayEndpointRoles,
		pollInterval: time.Duration(pollMs) * time.Millisecond,
		store:        store,
		nowFn:        time.Now,
	}
	ipBins := []string{"/sbin/ip", "/usr/sbin/ip", "/usr/bin/ip", "/bin/ip"}
	wgBins := []string{"/usr/bin/wg", "/usr/sbin/wg", "/sbin/wg", "/bin/wg"}
	ipFn := func(ctx context.Context, args ...string) (string, error) {
		return runFixedSystemReadOnlyCmd(ctx, ipBins, args...)
	}
	wgFn := func(ctx context.Context, args ...string) (string, error) {
		return runFixedSystemReadOnlyCmd(ctx, wgBins, args...)
	}
	s.captureSnapFn = func(ctx context.Context) *routerRoleSnapshot {
		return captureAuthoritativeRoleSnapshot(ctx, s.roamStateDir, s.relayEpRoles, s.nowFn, ipFn, wgFn)
	}
	return s
}

func (s *roleWitnessSampler) statRecFileStrict(dayNoDash string) (string, uint64, uint64, int64, bool, bool) {
	if s.recParentDir != "" {
		if err := checkFixedRootOwnedDir(s.recParentDir); err != nil {
			return "", 0, 0, 0, false, false
		}
	}
	if err := checkFixedRootOwnedDir(s.recDir); err != nil {
		return "", 0, 0, 0, false, false
	}
	fullPath := filepath.Join(s.recDir, "rec-"+dayNoDash+".log")
	fi, err := os.Lstat(fullPath)
	if err != nil {
		return fullPath, 0, 0, 0, os.IsNotExist(err), false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fullPath, 0, 0, 0, false, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 || fi.Size() < 0 || fi.Size() > maxLocalRoamFileBytes {
		return fullPath, 0, 0, 0, false, false
	}
	return fullPath, uint64(st.Dev), uint64(st.Ino), fi.Size(), false, true
}

func (s *roleWitnessSampler) readRecDeltaStrict(fullPath string, expectDev, expectIno uint64, offset, deltaLen int64) ([]byte, error) {
	if deltaLen <= 0 || deltaLen > maxWitnessAppendReadBytes {
		return nil, errors.New("witness_delta_size_invalid")
	}
	f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fst.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != expectDev || uint64(st.Ino) != expectIno || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return nil, errors.New("witness_rec_inode_changed")
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, deltaLen)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	return buf[:n], nil
}

// setVerifiedPreSnap stores snap as s.preSnap ONLY if the watched file is already verified,
// no partial line is buffered, snap's day/timestamp is valid for expectDay, and a post-capture
// statRecFileStrict confirms the exact same day/dev/ino/offset (zero bytes appended during capture).
func (s *roleWitnessSampler) setVerifiedPreSnap(snap *routerRoleSnapshot, expectDay string) {
	if snap == nil || !snap.valid || !s.hasInode || s.dayNoDash != expectDay || len(s.partial) > 0 || snap.dayNoDash != expectDay {
		s.preSnap = nil
		return
	}
	_, curDev, curIno, curSz, _, ok := s.statRecFileStrict(expectDay)
	if !ok || curDev != s.dev || curIno != s.ino || curSz != s.offset {
		s.preSnap = nil
		return
	}
	s.preSnap = snap
}

func (s *roleWitnessSampler) captureVerifiedPreSnap(ctx context.Context, expectDay string) {
	if !s.hasInode || s.dayNoDash != expectDay || len(s.partial) > 0 {
		s.preSnap = nil
		return
	}
	snap := s.captureSnapFn(ctx)
	s.setVerifiedPreSnap(snap, expectDay)
}

func (s *roleWitnessSampler) stepOnce(ctx context.Context) {
	cstLoc := time.FixedZone("CST", 8*3600)
	nowCST := s.nowFn().In(cstLoc)
	nowDay := nowCST.Format("20060102")
	nowSec := nowCST.Hour()*3600 + nowCST.Minute()*60 + nowCST.Second()

	if !s.initialized {
		s.initialized = true
		s.dayNoDash = nowDay
		s.preSnap = nil
		_, dev, ino, sz, _, ok := s.statRecFileStrict(nowDay)
		if ok {
			// Begin strictly at current EOF: never read or witness historical rows before worker start
			s.hasInode = true
			s.dev = dev
			s.ino = ino
			s.offset = sz
			s.captureVerifiedPreSnap(ctx, nowDay)
		}
		return
	}

	if nowDay != s.dayNoDash {
		s.dayNoDash = nowDay
		s.hasInode = false
		s.dev = 0
		s.ino = 0
		s.offset = 0
		s.partial = nil
		s.preSnap = nil
	}

	fullPath, dev, ino, sz, _, ok := s.statRecFileStrict(nowDay)
	if !ok {
		s.hasInode = false
		s.dev = 0
		s.ino = 0
		s.offset = 0
		s.partial = nil
		s.preSnap = nil
		return
	}

	if !s.hasInode || dev != s.dev || ino != s.ino || sz < s.offset {
		// Newly observed file / rotated inode / truncation: conservatively skip existing bytes to current EOF
		s.hasInode = true
		s.dev = dev
		s.ino = ino
		s.offset = sz
		s.partial = nil
		s.preSnap = nil
		s.captureVerifiedPreSnap(ctx, nowDay)
		return
	}

	if sz > s.offset {
		deltaLen := sz - s.offset
		if deltaLen > maxWitnessAppendReadBytes {
			s.offset = sz
			s.partial = nil
			s.preSnap = nil
			s.captureVerifiedPreSnap(ctx, nowDay)
			return
		}
		delta, errRead := s.readRecDeltaStrict(fullPath, dev, ino, s.offset, deltaLen)
		if errRead != nil {
			s.hasInode = false
			s.partial = nil
			s.preSnap = nil
			return
		}
		if len(delta) == 0 {
			s.captureVerifiedPreSnap(ctx, nowDay)
			return
		}
		postSnap := s.captureSnapFn(ctx)
		s.offset += int64(len(delta))

		skipFirstFromPartial := len(s.partial) > 0
		buf := delta
		if skipFirstFromPartial {
			if len(s.partial)+len(delta) > maxWitnessAppendReadBytes {
				s.partial = nil
				s.preSnap = nil
				return
			}
			merged := make([]byte, 0, len(s.partial)+len(delta))
			merged = append(merged, s.partial...)
			merged = append(merged, delta...)
			buf = merged
			s.partial = nil
		}

		sawPartialTail := false
		for len(buf) > 0 {
			nl := bytes.IndexByte(buf, '\n')
			if nl < 0 {
				// Partial line without newline: never witness; retain bounded fragment only
				sawPartialTail = true
				if len(buf) <= 4096 {
					s.partial = append(s.partial[:0], buf...)
				} else {
					s.partial = nil
				}
				break
			}
			lineStr := string(buf[:nl])
			buf = buf[nl+1:]
			if skipFirstFromPartial {
				// Line completed from an earlier partial fragment: omit role fail-closed
				skipFirstFromPartial = false
				continue
			}
			canonRow, rowHMS, rowSec, okRow := canonicalizeRawRecRowToSanitized16(lineStr)
			if !okRow {
				continue
			}
			if snapshotsBracketStable(s.preSnap, postSnap, nowDay, rowSec) {
				rSum := sha256.Sum256([]byte(canonRow))
				rSHA := hex.EncodeToString(rSum[:])
				s.store.Record(nowDay, rowHMS, rowSec, rSHA, postSnap.relayRole, postSnap.activeExit)
			}
		}
		if sawPartialTail || len(s.partial) > 0 {
			s.preSnap = nil
		} else {
			s.setVerifiedPreSnap(postSnap, nowDay)
		}
		return
	}

	if s.preSnap == nil || !s.preSnap.valid || s.preSnap.dayNoDash != nowDay || s.preSnap.cstSec != nowSec {
		s.captureVerifiedPreSnap(ctx, nowDay)
	}
}

func (s *roleWitnessSampler) nextWakeDelay() time.Duration {
	stepNs := s.pollInterval.Nanoseconds()
	if stepNs <= 0 {
		stepNs = int64(defaultPassiveRecWitnessPollMs) * int64(time.Millisecond)
	}
	const phaseNs = int64(15 * time.Millisecond)
	nowNs := s.nowFn().UnixNano()
	inSec := nowNs % int64(time.Second)
	if inSec < 0 {
		inSec += int64(time.Second)
	}
	slot := ((inSec - phaseNs) / stepNs) + 1
	if inSec < phaseNs {
		slot = 0
	}
	targetInSec := phaseNs + slot*stepNs
	waitNs := targetInSec - inSec
	if waitNs < int64(10*time.Millisecond) {
		waitNs += stepNs
	}
	if waitNs > int64(time.Second) {
		waitNs = stepNs
	}
	return time.Duration(waitNs)
}

func (s *roleWitnessSampler) run(ctx context.Context) {
	s.stepOnce(ctx)
	timer := time.NewTimer(s.nextWakeDelay())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.stepOnce(ctx)
			timer.Reset(s.nextWakeDelay())
		}
	}
}

func main() {
	cfgPath := flag.String("config", "/etc/nsp-speedtest/worker.json", "Path to 0600 worker.json inside 0700 /etc/nsp-speedtest")
	allowLoopbackTest := flag.Bool("unsafe-offline-test-allow-loopback", false, "Explicit offline test flag ONLY: allow http://127.0.0.1:<port> fnos_endpoint (default false; NEVER enable in production)")
	isolatedNonProdPort := flag.Int("isolated-nonprod-tailscale-port", 0, "Explicit non-prod isolated fnOS Tailscale port (e.g. 28472; default 0 keeps strict :28462, forbidden in prod)")
	selfTestOnly := flag.Bool("selftest", false, "Run mandatory RFC 7748 + RFC 5869 + V2.1 crypto self-test and exit")
	flag.Parse()

	if *selfTestOnly {
		if err := runV21CryptoSelfTest(); err != nil {
			fmt.Fprintf(os.Stderr, "nsp-speedtest-worker selftest failed: %v\n", err)
			os.Exit(2)
		}
		fmt.Println(`{"ok":true,"selftest":"v21_rfc7748_rfc5869_passed"}`)
		return
	}

	cfg, authKeys, err := loadConfigWithOptions(*cfgPath, *allowLoopbackTest, *isolatedNonProdPort)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nsp-speedtest-worker blocked: %v\n", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	var witnessStore *roleWitnessStore
	var witnessWG sync.WaitGroup
	if cfg.PassiveRecRoleWitnessEnabled {
		witnessStore = newRoleWitnessStore(cfg.PassiveRecWitnessMaxEntries)
		wSampler := newRoleWitnessSampler(cfg, witnessStore)
		witnessWG.Add(1)
		go func() {
			defer witnessWG.Done()
			wSampler.run(ctx)
		}()
	}
	defer witnessWG.Wait()

	cli := newHTTPClient()
	seenReq := make(map[string]struct{}, 64)
	pollIntv := time.Duration(cfg.PollIntervalSec) * time.Second
	passiveIntv := time.Duration(cfg.PassiveRecIntervalSec) * time.Second
	var nextPassiveAt time.Time
	var lastPassiveKey string
	var lastPassiveSentAt time.Time

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		var pr PollResponse
		pollStart := time.Now()
		pCtx, pCancel := context.WithTimeout(ctx, 6*time.Second)
		err := signedPostJSON(pCtx, cli, cfg, authKeys, "/v1/xr30-speedtest/poll", map[string]any{
			"client_id":   cfg.ClientID,
			"device_id":   cfg.DeviceID,
			"order_scope": cfg.OrderScope,
		}, &pr)
		pCancel()

		ranSpeed := false
		pr.OrderScope.DeliveryID = strings.ToLower(strings.TrimSpace(pr.OrderScope.DeliveryID))
		if err == nil && pr.OK && pr.Action == "run_speedtest" &&
			reHex24.MatchString(pr.RequestID) && reNonce.MatchString(pr.Nonce) &&
			pr.ClientID == cfg.ClientID && strings.EqualFold(pr.DeviceID, cfg.DeviceID) &&
			pr.OrderScope == cfg.OrderScope {
			if _, dup := seenReq[pr.RequestID]; !dup {
				if len(seenReq) >= 64 {
					seenReq = make(map[string]struct{}, 64)
				}
				seenReq[pr.RequestID] = struct{}{}
				ranSpeed = true
				runOneJob(ctx, cli, cfg, authKeys, &pr, pollStart)
			}
		}

		// Opt-in default-OFF periodic passive rec-status upload (idle cadence only; never delays speedtest)
		if cfg.PassiveRecEnabled && !ranSpeed && ctx.Err() == nil && (nextPassiveAt.IsZero() || !time.Now().Before(nextPassiveAt)) {
			nextPassiveAt = time.Now().Add(passiveIntv)
			if snap, errSnap := collectPassiveRecSnapshotWithWitness(ctx, cfg, witnessStore); errSnap == nil && snap != nil {
				dedupKey := fmt.Sprintf(
					"%s|%s|%d|%s|%s|%d|%s|%d|%s",
					snap.Status, snap.DateNoDash, snap.TotalRows, snap.LatestRowHMS, snap.RowsSHA256,
					len(snap.RoamEvents), snap.RoamEventsSHA256,
					len(snap.WitnessedRowRoles), snap.WitnessedRowRolesSHA256,
				)
				if dedupKey != lastPassiveKey || time.Since(lastPassiveSentAt) >= passiveRecResendMaxAge {
					rCtx, rCancel := context.WithTimeout(ctx, 6*time.Second)
					if errPost := signedPostJSON(rCtx, cli, cfg, authKeys, "/v1/xr30-speedtest/rec-status", snap, nil); errPost == nil {
						lastPassiveKey = dedupKey
						lastPassiveSentAt = time.Now()
					}
					rCancel()
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(pollIntv):
		}
	}
}
