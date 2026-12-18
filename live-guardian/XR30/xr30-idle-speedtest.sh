#!/bin/sh
# OpenWrt BusyBox Direct-Click Live-Guarded Speedtest Script for XR30 Sample
# - Zero Python, zero extra packages, zero hardcoded customer IPs/MACs.
# - Local live-protection only (no ordinary LAN / daily Wi-Fi / phone MAC / conntrack /
#   standby WG / whole-network global-idle gates; does not imply zero clients):
#   * Active WG route/endpoint/handshake verified via `ip -4 route show table 100` + `wg show`
#     (cross-checks /var/run/nsp-wg-roam/ when present; never trusts stale files alone).
#   * Precheck requires fresh original /root/live-rec (idle, <=35s), <300 kbps measured active WG TX
#     over actual /proc/uptime elapsed time, and <300 kbps br-live ingress (rx_bytes only).
#   * Midtest monitors active WG route/endpoint, br-live ingress-only rate (<300 kbps; excludes
#     router-originated curl traffic), phase-aware active WG TX cap over actual /proc/uptime delta,
#     and original live-rec read (download=strict_idle; upload=allow_self_upload_live ONLY when
#     br-live ingress and active WG TX stay within bounds; no blanket bypass).
#   * Throughput values reflect steady-state aggregate active WG tunnel counters validated against
#     fixed Cloudflare HTTPS curl flows with fixed transfer budgets, per-flow timeouts and an optional download rate cap.
# - Retains CLI compatibility with unchanged Go worker and fast process-group/trap cleanup.
# - Every line strictly < 480 chars.

set -eu
set -f
umask 077
LC_ALL=C
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export LC_ALL PATH
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY CURL_HOME || true

CF_DOWN_BASE="https://speed.cloudflare.com/__down?bytes="
CF_UP_URL="https://speed.cloudflare.com/__up"

MAX_DOWN_BYTES=50000000
MAX_UP_BYTES=12000000
MAX_STREAMS=4
MAX_CURL_TIME=9
MAX_TOTAL_CAP_KBPS=30000
LIVE_TX_ABORT_KBPS=300
LIVE_BR_RX_ABORT_KBPS=300

DOWN_BYTES=50000000
UP_BYTES=5000000
PAR_STREAMS=4
CURL_MAX_TIME=9
STEADY_TICKS=7
MAX_SAME_EXIT_RELAY_SWITCHES=2
MIN_CLEAN_STEADY_INTERVALS=3
SELF_UPLOAD_CARRYOVER_MAX_AGE_SEC=150
SELF_UPLOAD_CARRYOVER_MAX_BUCKET_SPAN_SEC=12
SELF_UPLOAD_CARRYOVER_MAX_STRADDLE_PAST_SEC=10
DOWNLOAD_PROFILE=capped
MAX_TOTAL_DOWN_KBPS=unset
MAX_TOTAL_UP_KBPS=0

ROAM_STATE_DIR="/var/run/nsp-wg-roam"
LIVE_IF="br-live"
LAN_IF="br-lan"
ALLOWED_MGMT_LAN_PORT="lan1"
ALLOWED_DAILY_WDEV="phy1-ap2"
ALLOWED_DAILY_SSID="OpenWrt_5G"
ALLOWED_PHONE_SHA_FILE=""
NONCE=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --nonce)
            [ "$#" -ge 2 ] || { echo "ERR=missing_nonce" >&2; exit 2; }
            NONCE="$2"; shift 2 ;;
        --allowed-phone-sha-file)
            [ "$#" -ge 2 ] || { echo "ERR=missing_phone_sha_file" >&2; exit 2; }
            ALLOWED_PHONE_SHA_FILE="$2"; shift 2 ;;
        --roam-state-dir)
            [ "$#" -ge 2 ] || { echo "ERR=missing_roam_state_dir" >&2; exit 2; }
            ROAM_STATE_DIR="$2"; shift 2 ;;
        --live-if)
            [ "$#" -ge 2 ] || { echo "ERR=missing_live_if" >&2; exit 2; }
            LIVE_IF="$2"; shift 2 ;;
        --lan-if)
            [ "$#" -ge 2 ] || { echo "ERR=missing_lan_if" >&2; exit 2; }
            LAN_IF="$2"; shift 2 ;;
        --mgmt-lan-port)
            [ "$#" -ge 2 ] || { echo "ERR=missing_mgmt_lan_port" >&2; exit 2; }
            ALLOWED_MGMT_LAN_PORT="$2"; shift 2 ;;
        --daily-wdev)
            [ "$#" -ge 2 ] || { echo "ERR=missing_daily_wdev" >&2; exit 2; }
            ALLOWED_DAILY_WDEV="$2"; shift 2 ;;
        --daily-ssid)
            [ "$#" -ge 2 ] || { echo "ERR=missing_daily_ssid" >&2; exit 2; }
            ALLOWED_DAILY_SSID="$2"; shift 2 ;;
        --down-bytes)
            [ "$#" -ge 2 ] || { echo "ERR=missing_down_bytes" >&2; exit 2; }
            DOWN_BYTES="$2"; shift 2 ;;
        --up-bytes)
            [ "$#" -ge 2 ] || { echo "ERR=missing_up_bytes" >&2; exit 2; }
            UP_BYTES="$2"; shift 2 ;;
        --streams)
            [ "$#" -ge 2 ] || { echo "ERR=missing_streams" >&2; exit 2; }
            PAR_STREAMS="$2"; shift 2 ;;
        --curl-max-time)
            [ "$#" -ge 2 ] || { echo "ERR=missing_curl_max_time" >&2; exit 2; }
            CURL_MAX_TIME="$2"; shift 2 ;;
        --original-download)
            DOWNLOAD_PROFILE=original_4x50mb_9s
            shift ;;
        --max-total-down-kbps)
            [ "$#" -ge 2 ] || { echo "ERR=missing_max_total_down_kbps" >&2; exit 2; }
            MAX_TOTAL_DOWN_KBPS="$2"; shift 2 ;;
        --max-total-up-kbps)
            [ "$#" -ge 2 ] || { echo "ERR=missing_max_total_up_kbps" >&2; exit 2; }
            MAX_TOTAL_UP_KBPS="$2"; shift 2 ;;
        *)
            echo "ERR=unsupported_argument" >&2; exit 2 ;;
    esac
done

case "$NONCE" in
    ''|*[!0-9a-f]*) echo "ERR=nonce_required_hex" >&2; exit 2 ;;
esac
[ "${#NONCE}" -ge 16 ] && [ "${#NONCE}" -le 64 ] || { echo "ERR=nonce_length" >&2; exit 2; }

for nm in "$LIVE_IF" "$LAN_IF" "$ALLOWED_MGMT_LAN_PORT" "$ALLOWED_DAILY_WDEV"; do
    case "$nm" in
        ''|*[!A-Za-z0-9_.-]*) echo "ERR=invalid_iface_name" >&2; exit 2 ;;
    esac
done
case "$ALLOWED_DAILY_SSID" in
    ''|*[!A-Za-z0-9_.-]*) echo "ERR=invalid_daily_ssid" >&2; exit 2 ;;
esac
case "$ROAM_STATE_DIR" in
    /*) ;;
    *) echo "ERR=invalid_roam_state_dir" >&2; exit 2 ;;
esac
case "$ROAM_STATE_DIR" in
    *..*|*[!A-Za-z0-9._/-]*) echo "ERR=invalid_roam_state_dir" >&2; exit 2 ;;
esac
if [ -n "$ALLOWED_PHONE_SHA_FILE" ]; then
    case "$ALLOWED_PHONE_SHA_FILE" in
        /*) ;;
        *) echo "ERR=phone_sha_file_must_be_abs" >&2; exit 2 ;;
    esac
    case "$ALLOWED_PHONE_SHA_FILE" in
        *..*) echo "ERR=phone_sha_file_invalid" >&2; exit 2 ;;
    esac
fi

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_uint "$DOWN_BYTES" && [ "$DOWN_BYTES" -ge 1000000 ] && [ "$DOWN_BYTES" -le "$MAX_DOWN_BYTES" ] || {
    echo "ERR=down_bytes_out_of_bounds" >&2; exit 2
}
is_uint "$UP_BYTES" && [ "$UP_BYTES" -ge 1000000 ] && [ "$UP_BYTES" -le "$MAX_UP_BYTES" ] || {
    echo "ERR=up_bytes_out_of_bounds" >&2; exit 2
}
is_uint "$PAR_STREAMS" && [ "$PAR_STREAMS" -ge 1 ] && [ "$PAR_STREAMS" -le "$MAX_STREAMS" ] || {
    echo "ERR=streams_out_of_bounds" >&2; exit 2
}
is_uint "$CURL_MAX_TIME" && [ "$CURL_MAX_TIME" -ge 5 ] && [ "$CURL_MAX_TIME" -le "$MAX_CURL_TIME" ] || {
    echo "ERR=curl_max_time_out_of_bounds" >&2; exit 2
}
is_uint "$MAX_TOTAL_UP_KBPS" && [ "$MAX_TOTAL_UP_KBPS" -ge 500 ] && [ "$MAX_TOTAL_UP_KBPS" -le "$MAX_TOTAL_CAP_KBPS" ] || {
    echo "ERR=approved_max_total_up_kbps_required" >&2; exit 2
}

DOWN_STREAMS="$PAR_STREAMS"
if [ "$DOWNLOAD_PROFILE" = original_4x50mb_9s ]; then
    [ "$MAX_TOTAL_DOWN_KBPS" = 0 ] && [ "$DOWN_BYTES" = 50000000 ] && [ "$CURL_MAX_TIME" = 9 ] || exit 2
    DOWN_STREAMS=4
    # Baseline reverse guard. Larger ACK allowances require matching measured RX.
    DOWNLOAD_ACK_TX_CEIL_KBPS=2700
else
    is_uint "$MAX_TOTAL_DOWN_KBPS" && [ "$MAX_TOTAL_DOWN_KBPS" -ge 500 ] && [ "$MAX_TOTAL_DOWN_KBPS" -le "$MAX_TOTAL_CAP_KBPS" ] || {
        echo "ERR=approved_max_total_down_kbps_required" >&2; exit 2
    }
    PER_STREAM_DOWN_BPS=$(( MAX_TOTAL_DOWN_KBPS * 1000 / 8 / DOWN_STREAMS ))
    [ "$PER_STREAM_DOWN_BPS" -ge 16000 ] || exit 2
    DOWNLOAD_ACK_TX_CEIL_KBPS=$(( MAX_TOTAL_DOWN_KBPS * 10 / 100 + 500 ))
fi
PER_STREAM_UP_BPS=$(( MAX_TOTAL_UP_KBPS * 1000 / 8 / PAR_STREAMS ))
[ "$PER_STREAM_UP_BPS" -ge 16000 ] || exit 2
# Allow 1s TCP/WG framing burst headroom on high-speed fiber while br-live rx guard (<300 kbps) stays independent.
UPLOAD_TX_ATTRIB_CEIL_KBPS=$(( MAX_TOTAL_UP_KBPS * 175 / 100 + 512 ))

CF_DOWN_URL="${CF_DOWN_BASE}${DOWN_BYTES}"

LOCK_DIR="/tmp/nsp-xr30-speedtest.lock.d"
CARRYOVER_STATE_DIR="/var/run/nsp-xr30-speedtest"
CARRYOVER_STATE_FILE="${CARRYOVER_STATE_DIR}/self_upload_carryover.state"
BOOT_ID_FILE="/proc/sys/kernel/random/boot_id"
LIVE_REC_DIR="/root/live-rec"
LOCK_HELD=0
WORK_TMP_DIR=""
CURL_PIDS=""
EMITTED_FRAME=0

ACT_EX="UNKNOWN"
ACT_EXIT_ROLE="UNKNOWN"
ACT_RELAY_ROLE="UNKNOWN"
INIT_WG_PEER=""
INIT_WG_EP=""
CUR_TRACKED_WG_EP=""
RELAY_SWITCH_COUNT=0
RELAY_SWITCHED_THIS_CHECK=0
LIVE_RX_LAST=0
LIVE_RX_LAST_UPTIME=""
ACT_TX_LAST=0
ACT_TX_LAST_UPTIME=""
ROUTE_VERIFIED="failed"
STEADY_OUT_MBPS="0.0"
ABORT_REASON=""
DOWN_OK_STREAMS=0
UP_OK_STREAMS=0
DOWN_TOTAL_BYTES=0
UP_TOTAL_BYTES=0
SELF_UPLOAD_LIVE_OBSERVED=0
SELF_DL_ACK_HMS=""
REC_PRECHECK_WAS_GENUINE_IDLE=0
PRE_UPLOAD_REC_IDLE_OK=0
PRE_UPLOAD_IDLE_HMS=""
PRIOR_CARRYOVER_VERIFIED=0
PRE_UPLOAD_CARRYOVER_OK=0
SELF_UPLOAD_CARRYOVER_ACTIVE=0
CARRYOVER_UP_START_HMS=""
CARRYOVER_UP_END_UPTIME=""
CARRYOVER_UP_END_UTC=0
CARRYOVER_UP_END_DAY=""
CARRYOVER_UP_END_HMS=""
CARRYOVER_PROOF_TX_HMS=""
RUN_STARTED_DAY=""
RUN_STARTED_HMS=""
UPLOAD_START_UPTIME=""
UPLOAD_START_DAY=""
UPLOAD_START_HMS=""
UPLOAD_END_UPTIME=""
UPLOAD_END_UTC=0
UPLOAD_END_DAY=""
UPLOAD_END_HMS=""
RUN_STARTED_UTC=0
RUN_STARTED_CST="UNKNOWN"
RUN_ENDED_UTC=0
RUN_ENDED_CST="UNKNOWN"
WG_PING_SENT="UNKNOWN"
WG_PING_RECV="UNKNOWN"
WIFI_SIG_OUT="UNKNOWN"

any_curl_alive() {
    local p st_ch
    for p in $CURL_PIDS; do
        if [ -r "/proc/${p}/stat" ]; then
            st_ch="$(awk '{ sub(/^[^)]*\) /, ""); print $1 }' "/proc/${p}/stat" 2>/dev/null || echo Z)"
            if [ "$st_ch" != "Z" ] && [ "$st_ch" != "X" ] && [ "$st_ch" != "x" ]; then
                return 0
            fi
        elif kill -0 "$p" 2>/dev/null; then
            return 0
        fi
    done
    return 1
}

kill_curl_children() {
    local p ticks=0
    if [ -n "$CURL_PIDS" ]; then
        for p in $CURL_PIDS; do
            kill -TERM "$p" 2>/dev/null || true
        done
        while any_curl_alive && [ "$ticks" -lt 5 ]; do
            if ! sleep 0.1 2>/dev/null; then
                sleep 1
                break
            fi
            ticks=$((ticks + 1))
        done
        if any_curl_alive; then
            for p in $CURL_PIDS; do
                kill -KILL "$p" 2>/dev/null || true
            done
        fi
        for p in $CURL_PIDS; do
            wait "$p" 2>/dev/null || true
        done
        CURL_PIDS=""
    fi
}

cleanup() {
    set +e
    kill_curl_children
    if [ -n "$WORK_TMP_DIR" ] && [ -d "$WORK_TMP_DIR" ] && [ ! -L "$WORK_TMP_DIR" ]; then
        rm -rf "$WORK_TMP_DIR" 2>/dev/null || true
        WORK_TMP_DIR=""
    fi
    if [ "$LOCK_HELD" -eq 1 ]; then
        rmdir "$LOCK_DIR" 2>/dev/null || true
        LOCK_HELD=0
    fi
}

emit_frame() {
    local status="$1" reason="$2" idle_st="$3" mid_st="$4" up_v="$5" dn_v="$6" wg_rtt="$7" budget_ok="$8"
    local utc_ep cst_str
    utc_ep="$(date -u +%s 2>/dev/null || echo 0)"
    cst_str="$(TZ='CST-8' date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')"
    if [ "$RUN_ENDED_UTC" -eq 0 ] && [ "$RUN_STARTED_UTC" -gt 0 ]; then
        RUN_ENDED_UTC="$utc_ep"
        RUN_ENDED_CST="$cst_str"
    fi
    EMITTED_FRAME=1
    printf 'NSP_XR30_SPEEDTEST_V1_BEGIN\n'
    printf 'STATUS=%s\n' "$status"
    printf 'REASON=%s\n' "$reason"
    printf 'NONCE=%s\n' "$NONCE"
    printf 'UTC_EPOCH=%s\n' "$utc_ep"
    printf 'LOCAL_CST=%s\n' "$cst_str"
    printf 'RUN_STARTED_UTC_EPOCH=%s\n' "$RUN_STARTED_UTC"
    printf 'RUN_STARTED_CST=%s\n' "$RUN_STARTED_CST"
    printf 'RUN_ENDED_UTC_EPOCH=%s\n' "$RUN_ENDED_UTC"
    printf 'RUN_ENDED_CST=%s\n' "$RUN_ENDED_CST"
    printf 'ACTIVE_EXIT_IF=%s\n' "$ACT_EX"
    printf 'ACTIVE_EXIT_ROLE=%s\n' "$ACT_EXIT_ROLE"
    printf 'ACTIVE_RELAY_ROLE=%s\n' "$ACT_RELAY_ROLE"
    printf 'ROUTE_ENDPOINT_VERIFIED=%s\n' "$ROUTE_VERIFIED"
    printf 'IDLE_PRECHECK=%s\n' "$idle_st"
    printf 'MIDTEST_MONITOR=%s\n' "$mid_st"
    printf 'SELF_UPLOAD_LIVE_OBSERVED=%s\n' "$SELF_UPLOAD_LIVE_OBSERVED"
    printf 'DOWNLOAD_PROFILE=%s\n' "$DOWNLOAD_PROFILE"
    printf 'HARD_CAP_DOWN_KBPS=%s\n' "$MAX_TOTAL_DOWN_KBPS"
    printf 'HARD_CAP_UP_KBPS=%s\n' "$MAX_TOTAL_UP_KBPS"
    printf 'UP_MBPS=%s\n' "$up_v"
    printf 'DN_MBPS=%s\n' "$dn_v"
    printf 'WG_RTT_MS=%s\n' "$wg_rtt"
    printf 'WG_PING_SENT=%s\n' "$WG_PING_SENT"
    printf 'WG_PING_RECV=%s\n' "$WG_PING_RECV"
    printf 'WIFI_SIGNAL_DBM=%s\n' "$WIFI_SIG_OUT"
    printf 'DOWN_OK_STREAMS=%s\n' "$DOWN_OK_STREAMS"
    printf 'UP_OK_STREAMS=%s\n' "$UP_OK_STREAMS"
    printf 'DOWN_BYTES_XFER=%s\n' "$DOWN_TOTAL_BYTES"
    printf 'UP_BYTES_XFER=%s\n' "$UP_TOTAL_BYTES"
    printf 'BYTES_BUDGET_OK=%s\n' "$budget_ok"
    printf 'ENDPOINTS=speed.cloudflare.com/__down+__up\n'
    printf 'NSP_XR30_SPEEDTEST_V1_END\n'
}

on_signal() {
    trap '' INT TERM HUP
    set +e
    cleanup
    if [ "$EMITTED_FRAME" -eq 0 ]; then
        emit_frame "aborted_mid_test" "signal_interrupted" "unknown" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0" || true
    fi
    exit 130
}

trap cleanup EXIT
trap on_signal INT TERM HUP

# 1. Single-flight exclusive lock
if mkdir "$LOCK_DIR" 2>/dev/null; then
    LOCK_HELD=1
else
    emit_frame "busy" "speedtest_lock_held" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 10
fi

# 2. Required BusyBox tools + real curl hard-limit capability verification
for req_bin in curl awk ip wg ping dd date mktemp id ls; do
    if ! command -v "$req_bin" >/dev/null 2>&1; then
        emit_frame "failed" "required_tool_missing:${req_bin}" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
        exit 11
    fi
done

CURL_HELP="$(curl --help all 2>/dev/null || curl --help 2>/dev/null || true)"
for req_opt in --max-filesize --limit-rate --noproxy --max-redirs --proto --interface; do
    if ! printf '%s\n' "$CURL_HELP" | grep -Fq -- "$req_opt"; then
        emit_frame "failed" "curl_missing_hard_limit_opt:${req_opt#--}" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
        exit 11
    fi
done

WORK_TMP_DIR="$(mktemp -d /tmp/.nsp_st.XXXXXX)"
chmod 0700 "$WORK_TMP_DIR"

read_safe_state_line() {
    local f="$1" v=""
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    IFS= read -r v < "$f" 2>/dev/null || return 1
    v="$(printf '%s' "$v" | tr -d ' \t\r\n')"
    [ -n "$v" ] || return 1
    printf '%s' "$v"
}

read_uptime_now() {
    awk 'NR==1 { print $1; exit }' /proc/uptime 2>/dev/null || echo err
}

is_uptime_float() {
    case "$1" in
        ''|*[!0-9.]*|.*|*.|*.*.*) return 1 ;;
        *) return 0 ;;
    esac
}

# Usage: check_rate_kbps_bound <b0> <b1> <t0> <t1> <lim_kbps> <dt_min> <dt_max> <lt|le>
# Return codes: 0=ok, 2=bad_bytes, 3=bad_uptime, 4=bad_dt, 5=rollback, 6=rate_exceeded
check_rate_kbps_bound() {
    awk -v b0="$1" -v b1="$2" -v t0="$3" -v t1="$4" \
        -v lim="$5" -v dt_min="$6" -v dt_max="$7" -v cmp="$8" '
        BEGIN {
            if (b0 !~ /^[0-9]+$/ || b1 !~ /^[0-9]+$/) exit 2
            if (t0 !~ /^[0-9]+(\.[0-9]+)?$/ || t1 !~ /^[0-9]+(\.[0-9]+)?$/) exit 3
            if (lim !~ /^[1-9][0-9]*$/) exit 2
            if (dt_min !~ /^[0-9]+(\.[0-9]+)?$/ || dt_max !~ /^[0-9]+(\.[0-9]+)?$/) exit 3
            dt = (t1 + 0) - (t0 + 0)
            if (!(dt == dt) || dt < (dt_min + 0) || dt > (dt_max + 0)) exit 4
            db = (b1 + 0) - (b0 + 0)
            if (!(db >= 0)) exit 5
            kbps = (db * 8.0) / (dt * 1000.0)
            if (!(kbps == kbps)) exit 3
            if (cmp == "le") {
                if (kbps > (lim + 0)) exit 6
            } else {
                if (kbps >= (lim + 0)) exit 6
            }
            exit 0
        }
    ' </dev/null
}

# 3. Primary kernel table 100 + wg show endpoints/handshakes + optional /var/run/nsp-wg-roam cross-check
CUR_WG_DEV=""
CUR_WG_PEER=""
CUR_WG_EP=""
CUR_EXIT_ROLE="UNKNOWN"
CUR_RELAY_ROLE="UNKNOWN"

probe_wg_kernel_state() {
    local rt_out def_cnt dev ep_out ep_cnt ep_peer ep_addr hs_out hs_cnt hs_peer hs_ep now_u age
    local r_ex r_ep sf_ep
    rt_out="$(ip -4 route show table 100 2>/dev/null || true)"
    [ -n "$rt_out" ] || { ABORT_REASON="table100_route_unreadable"; return 1; }
    def_cnt="$(printf '%s\n' "$rt_out" | awk '$1=="default" { c++ } END { print c+0 }')"
    [ "$def_cnt" -eq 1 ] || { ABORT_REASON="table100_default_not_unique"; return 1; }
    dev="$(printf '%s\n' "$rt_out" | awk '$1=="default" { for(i=1;i<NF;i++) if($i=="dev"){ print $(i+1); exit } }')"
    case "$dev" in
        wg0) CUR_EXIT_ROLE="E1" ;;
        wg1) CUR_EXIT_ROLE="E2" ;;
        *) ABORT_REASON="table100_default_dev_disallowed"; return 1 ;;
    esac
    [ -d "/sys/class/net/${dev}" ] || { ABORT_REASON="wg_iface_missing"; return 1; }
    if [ "$(cat "/sys/class/net/${dev}/operstate" 2>/dev/null || echo down)" = "down" ]; then
        ABORT_REASON="wg_iface_down"; return 1
    fi
    ep_out="$(wg show "$dev" endpoints 2>/dev/null || true)"
    [ -n "$ep_out" ] || { ABORT_REASON="wg_endpoints_unreadable"; return 1; }
    ep_cnt="$(printf '%s\n' "$ep_out" | awk 'NF>=2 { c++ } END { print c+0 }')"
    [ "$ep_cnt" -eq 1 ] || { ABORT_REASON="wg_endpoints_not_unique"; return 1; }
    ep_peer="$(printf '%s\n' "$ep_out" | awk 'NF>=2 { print $1; exit }')"
    ep_addr="$(printf '%s\n' "$ep_out" | awk 'NF>=2 { print $2; exit }')"
    if [ "$dev" = "wg0" ]; then
        case "$ep_addr" in
            127.0.0.1:51821) CUR_RELAY_ROLE="R1" ;;
            127.0.0.1:51822) CUR_RELAY_ROLE="R2" ;;
            *) ABORT_REASON="wg0_endpoint_not_loopback_r1_r2"; return 1 ;;
        esac
    else
        case "$ep_addr" in
            127.0.0.1:51831) CUR_RELAY_ROLE="R1" ;;
            127.0.0.1:51832) CUR_RELAY_ROLE="R2" ;;
            *) ABORT_REASON="wg1_endpoint_not_loopback_r1_r2"; return 1 ;;
        esac
    fi
    hs_out="$(wg show "$dev" latest-handshakes 2>/dev/null || true)"
    [ -n "$hs_out" ] || { ABORT_REASON="wg_handshake_unreadable"; return 1; }
    hs_cnt="$(printf '%s\n' "$hs_out" | awk 'NF>=2 { c++ } END { print c+0 }')"
    [ "$hs_cnt" -eq 1 ] || { ABORT_REASON="wg_handshake_not_unique"; return 1; }
    hs_peer="$(printf '%s\n' "$hs_out" | awk 'NF>=2 { print $1; exit }')"
    hs_ep="$(printf '%s\n' "$hs_out" | awk 'NF>=2 { print $2; exit }')"
    [ "$hs_peer" = "$ep_peer" ] || { ABORT_REASON="wg_peer_mismatch"; return 1; }
    is_uint "$hs_ep" && [ "$hs_ep" -gt 0 ] || { ABORT_REASON="wg_handshake_missing"; return 1; }
    now_u="$(date -u +%s 2>/dev/null || echo 0)"
    is_uint "$now_u" && [ "$now_u" -gt 1700000000 ] || { ABORT_REASON="clock_invalid"; return 1; }
    age=$((now_u - hs_ep))
    if [ "$age" -lt -15 ] || [ "$age" -gt 180 ]; then
        ABORT_REASON="wg_handshake_stale"; return 1
    fi

    # Optional cross-check against /var/run/nsp-wg-roam/ when present (never replaces kernel truth)
    if [ -L "$ROAM_STATE_DIR" ]; then
        ABORT_REASON="roam_state_dir_symlink"; return 1
    fi
    if [ -d "$ROAM_STATE_DIR" ]; then
        if [ -L "${ROAM_STATE_DIR}/wg-active.exit" ]; then
            ABORT_REASON="roam_active_exit_symlink"; return 1
        fi
        if [ -f "${ROAM_STATE_DIR}/wg-active.exit" ]; then
            r_ex="$(read_safe_state_line "${ROAM_STATE_DIR}/wg-active.exit" 2>/dev/null || true)"
            [ "$r_ex" = "$dev" ] || { ABORT_REASON="roam_state_exit_mismatch"; return 1; }
        fi
        sf_ep="${ROAM_STATE_DIR}/wg-roam.state"
        [ "$dev" = "wg1" ] && sf_ep="${ROAM_STATE_DIR}/wg-e2.state"
        if [ -L "$sf_ep" ]; then
            ABORT_REASON="roam_ep_state_symlink"; return 1
        fi
        if [ -f "$sf_ep" ]; then
            r_ep="$(read_safe_state_line "$sf_ep" 2>/dev/null || true)"
            [ "$r_ep" = "$ep_addr" ] || { ABORT_REASON="roam_state_ep_mismatch"; return 1; }
        fi
    fi

    CUR_WG_DEV="$dev"
    CUR_WG_PEER="$ep_peer"
    CUR_WG_EP="$ep_addr"
    return 0
}

# Reconcile mid-run / phase / post-test WG kernel state:
# - Always requires same unique table 100 WG interface, same exit role, same WG peer, valid fixed
#   host-local R1/R2 endpoint mapping, fresh handshake, and native /var/run/nsp-wg-roam agreement.
# - Permits ONLY bounded verified same-outlet R1<->R2 transitions (<= MAX_SAME_EXIT_RELAY_SWITCHES);
#   rejects cross-exit, peer change, unknown/mismatched state, or continued churn fail-closed.
reconcile_same_exit_wg_state() {
    local prefix="$1"
    RELAY_SWITCHED_THIS_CHECK=0
    if ! probe_wg_kernel_state; then
        ABORT_REASON="${prefix}_${ABORT_REASON}"
        return 1
    fi
    if [ "$CUR_WG_DEV" != "$ACT_EX" ] || [ "$CUR_EXIT_ROLE" != "$ACT_EXIT_ROLE" ] || [ "$CUR_WG_PEER" != "$INIT_WG_PEER" ]; then
        ABORT_REASON="${prefix}_route_or_endpoint_changed"
        return 1
    fi
    case "$CUR_RELAY_ROLE" in
        R1|R2) ;;
        *) ABORT_REASON="${prefix}_route_or_endpoint_changed"; return 1 ;;
    esac
    if [ "$CUR_WG_EP" = "$CUR_TRACKED_WG_EP" ] && [ "$CUR_RELAY_ROLE" = "$ACT_RELAY_ROLE" ]; then
        return 0
    fi
    if [ "$CUR_RELAY_ROLE" = "$ACT_RELAY_ROLE" ]; then
        ABORT_REASON="${prefix}_route_or_endpoint_changed"
        return 1
    fi
    if [ "$RELAY_SWITCH_COUNT" -ge "$MAX_SAME_EXIT_RELAY_SWITCHES" ]; then
        ABORT_REASON="${prefix}_route_relay_churn_exceeded"
        return 1
    fi
    RELAY_SWITCH_COUNT=$((RELAY_SWITCH_COUNT + 1))
    CUR_TRACKED_WG_EP="$CUR_WG_EP"
    ACT_RELAY_ROLE="$CUR_RELAY_ROLE"
    RELAY_SWITCHED_THIS_CHECK=1
    return 0
}

# 4. Protected self-upload carryover marker + original /root/live-rec live-state policy
# Carryover is strictly bound to: same boot_id, same exit_if/exit_role/wg_peer, same CST day,
# provenance fresh_idle_to_self_upload (no chaining, no blind first-run trust), monotonic uptime
# <= SELF_UPLOAD_CARRYOVER_MAX_AGE_SEC, and no sustained post-upload TX, unverified burst or idle->live
# bounce in /root/live-rec/rec-YYYYMMDD.log. Never uses nowifi/history/cooldown alone as proof.
verify_private_dir_0700() {
    local d="$1" my_uid ls_out
    [ -n "$d" ] && [ -d "$d" ] && [ ! -L "$d" ] || return 1
    my_uid="$(id -u 2>/dev/null || echo err)"
    is_uint "$my_uid" || return 1
    ls_out="$(ls -ldn "$d" 2>/dev/null || true)"
    [ -n "$ls_out" ] || return 1
    printf '%s\n' "$ls_out" | awk -v u="$my_uid" '
        NR==1 {
            if (substr($1, 1, 10) == "drwx------" && $3 == u) exit 0
            exit 1
        }
        END { if (NR == 0) exit 1 }
    '
}

verify_private_file_0600() {
    local f="$1" my_uid ls_out
    [ -n "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] || return 1
    my_uid="$(id -u 2>/dev/null || echo err)"
    is_uint "$my_uid" || return 1
    ls_out="$(ls -ldn "$f" 2>/dev/null || true)"
    [ -n "$ls_out" ] || return 1
    printf '%s\n' "$ls_out" | awk -v u="$my_uid" '
        NR==1 {
            if (substr($1, 1, 10) == "-rw-------" && $2 == "1" && $3 == u &&
                $5 ~ /^[0-9]+$/ && ($5 + 0) > 0 && ($5 + 0) <= 1024) exit 0
            exit 1
        }
        END { if (NR == 0) exit 1 }
    '
}

read_boot_id_strict() {
    local b=""
    [ -r "$BOOT_ID_FILE" ] && [ ! -L "$BOOT_ID_FILE" ] || return 1
    IFS= read -r b < "$BOOT_ID_FILE" 2>/dev/null || return 1
    b="$(printf '%s' "$b" | tr -d ' \t\r\n')"
    case "$b" in
        [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F])
            printf '%s' "$b"
            return 0 ;;
        *) return 1 ;;
    esac
}

clear_self_upload_carryover_marker() {
    if verify_private_dir_0700 "$CARRYOVER_STATE_DIR" 2>/dev/null; then
        if [ -f "$CARRYOVER_STATE_FILE" ] && [ ! -L "$CARRYOVER_STATE_FILE" ]; then
            rm -f "$CARRYOVER_STATE_FILE" 2>/dev/null || true
        fi
    fi
    return 0
}

# Verify /root/live-rec/rec-YYYYMMDD.log contains a real measured upload TX bucket (>=300 kbps)
# strictly inside THIS run's new upload window (never an old live label or low-rate keepalive):
#   - mode="fresh_idle": idle at anchor_hms, all rows in (anchor_hms, up_st_hms) are idle, and
#     a live row with up_k >= 300 appears inside this upload window.
#   - mode="verified_carryover": anchor_hms is prior UP_END_HMS (must be < up_st_hms), and a NEW
#     live row with up_k >= 300 appears strictly after up_st_hms (and > anchor_hms) inside this
#     upload window (<= up_en_hms + 2 and <= now_hms + 1).
# Prints exact PROOF_TX_HMS on stdout and returns 0 only if strictly proved.
find_upload_proof_in_rec() {
    local mode="$1" rec_f="$2" anchor_hms="$3" up_st_hms="$4" up_en_hms="$5" now_hms="$6"
    awk -v mode="$mode" -v anc_hms="$anchor_hms" -v st_hms="$up_st_hms" \
        -v en_hms="$up_en_hms" -v now_hms="$now_hms" -v tx_lim="$LIVE_TX_ABORT_KBPS" '
        function parse_hms(s,   a, h, m, sc) {
            if (s !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1
            if (split(s, a, ":") != 3) return -1
            h = a[1] + 0; m = a[2] + 0; sc = a[3] + 0
            if (h < 0 || h > 23 || m < 0 || m > 59 || sc < 0 || sc > 59) return -1
            return h * 3600 + m * 60 + sc
        }
        BEGIN {
            anc_s = parse_hms(anc_hms)
            st_s = parse_hms(st_hms)
            en_s = parse_hms(en_hms)
            now_s = parse_hms(now_hms)
            bad = 0; saw_idle = 0; proof_hms = ""; proof_s = -1
            if (anc_s < 0 || st_s < 0 || en_s < 0 || now_s < 0) bad = 1
            if (en_s < st_s || (en_s - st_s) > 30 || now_s < (en_s - 2)) bad = 1
            if (mode == "fresh_idle") {
                if (st_s < anc_s) bad = 1
            } else if (mode == "verified_carryover") {
                if (st_s <= anc_s) bad = 1
            } else {
                bad = 1
            }
            hi_s = en_s + 2
            if (now_s + 1 < hi_s) hi_s = now_s + 1
            lo_s = (en_s > st_s ? st_s + 1 : st_s)
        }
        {
            if (bad) next
            ln = $0
            sub(/^[ \t\r]+/, "", ln)
            sub(/[ \t\r]+$/, "", ln)
            if (ln == "" || substr(ln, 1, 1) == "#") next
            nf = split(ln, f, /[ \t]+/)
            if (nf < 16) next
            rs = parse_hms(f[1])
            if (rs < 0) next
            if (mode == "fresh_idle") {
                if (rs == anc_s && f[2] == "idle") saw_idle = 1
                if (rs > anc_s && rs < st_s && f[2] != "idle") { bad = 1; next }
                if (rs >= st_s && rs <= hi_s && proof_s < 0) {
                    if (f[2] == "live") {
                        if (rs < lo_s || f[5] !~ /^[0-9]+$/ || (f[5] + 0) < (tx_lim + 0)) { bad = 1; next }
                        proof_s = rs; proof_hms = f[1]
                    } else if (f[2] != "idle") {
                        bad = 1; next
                    }
                }
            } else {
                if (rs >= lo_s && rs <= hi_s && rs > anc_s && proof_s < 0) {
                    if (f[2] == "live" && f[5] ~ /^[0-9]+$/ && (f[5] + 0) >= (tx_lim + 0)) {
                        proof_s = rs; proof_hms = f[1]
                    }
                }
            }
        }
        END {
            if (bad || proof_s < 0) exit 1
            if (mode == "fresh_idle" && !saw_idle) exit 1
            print proof_hms
            exit 0
        }
    ' "$rec_f" 2>/dev/null
}

write_self_upload_carryover_marker() {
    local boot_id rec_f proof_tx_hms tmp_m rec_parent origin_val prev_up_field anchor_hms mode_arg
    local now_up now_utc now_hms now_day
    [ "$SELF_UPLOAD_LIVE_OBSERVED" -eq 1 ] || return 0
    is_uptime_float "$UPLOAD_START_UPTIME" || return 0
    is_uptime_float "$UPLOAD_END_UPTIME" || return 0
    boot_id="$(read_boot_id_strict 2>/dev/null || true)"
    [ -n "$boot_id" ] || return 0
    now_up="$(read_uptime_now)"
    is_uptime_float "$now_up" || return 0
    if ! awk -v t0="$UPLOAD_START_UPTIME" -v t1="$UPLOAD_END_UPTIME" -v tn="$now_up" '
        BEGIN {
            dur = (t1 + 0) - (t0 + 0)
            lag = (tn + 0) - (t1 + 0)
            exit !(dur == dur && lag == lag && dur >= 0 && dur <= 30 && lag >= 0 && lag <= 20)
        }
    ' </dev/null; then
        return 0
    fi
    is_uint "$UPLOAD_END_UTC" && [ "$UPLOAD_END_UTC" -gt 1700000000 ] || return 0
    now_utc="$(date -u +%s 2>/dev/null || echo 0)"
    is_uint "$now_utc" && [ "$now_utc" -gt 1700000000 ] || return 0
    if ! awk -v u0="$UPLOAD_END_UTC" -v un="$now_utc" 'BEGIN { d=(un+0)-(u0+0); exit !(d>=-5 && d<=25) }' </dev/null; then
        return 0
    fi
    now_day="$(date +%Y%m%d 2>/dev/null || true)"
    now_hms="$(date '+%H:%M:%S' 2>/dev/null || true)"
    case "$UPLOAD_START_DAY" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) return 0 ;; esac
    case "$UPLOAD_END_DAY" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) return 0 ;; esac
    [ "$UPLOAD_START_DAY" = "$UPLOAD_END_DAY" ] && [ "$UPLOAD_END_DAY" = "$now_day" ] || return 0
    case "$UPLOAD_START_HMS" in [0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;; *) return 0 ;; esac
    case "$UPLOAD_END_HMS" in [0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;; *) return 0 ;; esac
    case "$now_hms" in [0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;; *) return 0 ;; esac
    [ "$ACT_EX" = "wg0" ] || [ "$ACT_EX" = "wg1" ] || return 0
    [ "$ACT_EXIT_ROLE" = "E1" ] || [ "$ACT_EXIT_ROLE" = "E2" ] || return 0
    [ -n "$INIT_WG_PEER" ] || return 0

    if [ "$REC_PRECHECK_WAS_GENUINE_IDLE" -eq 1 ] && [ "$PRE_UPLOAD_REC_IDLE_OK" -eq 1 ]; then
        origin_val="fresh_idle_to_self_upload"
        prev_up_field="NONE"
        mode_arg="fresh_idle"
        anchor_hms="$PRE_UPLOAD_IDLE_HMS"
        # The download caused the first live label; require a distinct upload
        # sample inside this upload just as with a validated prior live hold.
        if [ -n "$SELF_DL_ACK_HMS" ]; then
            mode_arg="verified_carryover"
            anchor_hms="$SELF_DL_ACK_HMS"
        fi
    elif [ "$PRIOR_CARRYOVER_VERIFIED" -eq 1 ] && [ "$PRE_UPLOAD_CARRYOVER_OK" -eq 1 ]; then
        [ "$CARRYOVER_UP_END_DAY" = "$UPLOAD_START_DAY" ] || return 0
        is_uptime_float "$CARRYOVER_UP_END_UPTIME" || return 0
        is_uint "$CARRYOVER_UP_END_UTC" && [ "$UPLOAD_END_UTC" -gt "$CARRYOVER_UP_END_UTC" ] || return 0
        if ! awk -v p="$CARRYOVER_UP_END_UPTIME" -v st="$UPLOAD_START_UPTIME" -v en="$UPLOAD_END_UPTIME" \
            -v max_age="$SELF_UPLOAD_CARRYOVER_MAX_AGE_SEC" '
            BEGIN {
                gap = (st + 0) - (p + 0)
                exit !(gap == gap && gap > 0 && gap <= (max_age + 0) && (en + 0) > (p + 0))
            }
        ' </dev/null; then
            return 0
        fi
        origin_val="verified_carryover_to_self_upload"
        prev_up_field="$CARRYOVER_UP_END_UPTIME"
        mode_arg="verified_carryover"
        anchor_hms="$CARRYOVER_UP_END_HMS"
    else
        return 0
    fi

    rec_parent="$(dirname "$LIVE_REC_DIR")"
    [ ! -L "$rec_parent" ] && [ -d "$rec_parent" ] && [ ! -L "$LIVE_REC_DIR" ] && [ -d "$LIVE_REC_DIR" ] || return 0
    rec_f="${LIVE_REC_DIR}/rec-${UPLOAD_END_DAY}.log"
    [ -f "$rec_f" ] && [ ! -L "$rec_f" ] || return 0
    proof_tx_hms="$(find_upload_proof_in_rec "$mode_arg" "$rec_f" "$anchor_hms" "$UPLOAD_START_HMS" "$UPLOAD_END_HMS" "$now_hms" || true)"
    case "$proof_tx_hms" in [0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;; *) return 0 ;; esac

    if [ ! -e "$CARRYOVER_STATE_DIR" ] && [ ! -L "$CARRYOVER_STATE_DIR" ]; then
        mkdir -m 0700 "$CARRYOVER_STATE_DIR" 2>/dev/null || return 0
    fi
    verify_private_dir_0700 "$CARRYOVER_STATE_DIR" || return 0
    if [ -L "$CARRYOVER_STATE_FILE" ]; then
        return 0
    fi
    tmp_m="${CARRYOVER_STATE_DIR}/.self_up.tmp.$$"
    if [ -e "$tmp_m" ] || [ -L "$tmp_m" ]; then
        rm -f "$tmp_m" 2>/dev/null || return 0
    fi
    if ! (
        umask 077
        printf 'SCHEMA=xr30_self_upload_carryover_v1\n'
        printf 'ORIGIN=%s\n' "$origin_val"
        printf 'PREV_UP_END_UPTIME=%s\n' "$prev_up_field"
        printf 'BOOT_ID=%s\n' "$boot_id"
        printf 'EXIT_IF=%s\n' "$ACT_EX"
        printf 'EXIT_ROLE=%s\n' "$ACT_EXIT_ROLE"
        printf 'WG_PEER=%s\n' "$INIT_WG_PEER"
        printf 'UP_START_UPTIME=%s\n' "$UPLOAD_START_UPTIME"
        printf 'UP_END_UPTIME=%s\n' "$UPLOAD_END_UPTIME"
        printf 'UP_END_UTC=%s\n' "$UPLOAD_END_UTC"
        printf 'UP_END_DAY=%s\n' "$UPLOAD_END_DAY"
        printf 'UP_START_HMS=%s\n' "$UPLOAD_START_HMS"
        printf 'UP_END_HMS=%s\n' "$UPLOAD_END_HMS"
        printf 'PROOF_TX_HMS=%s\n' "$proof_tx_hms"
    ) > "$tmp_m" 2>/dev/null; then
        rm -f "$tmp_m" 2>/dev/null || true
        return 0
    fi
    chmod 0600 "$tmp_m" 2>/dev/null || { rm -f "$tmp_m" 2>/dev/null || true; return 0; }
    if ! verify_private_file_0600 "$tmp_m"; then
        rm -f "$tmp_m" 2>/dev/null || true
        return 0
    fi
    mv -f "$tmp_m" "$CARRYOVER_STATE_FILE" 2>/dev/null || { rm -f "$tmp_m" 2>/dev/null || true; return 0; }
    return 0
}

# Verify continuous rec history from prior proof through now (precheck: dl_start_hms="";
# phase boundary before upload: dl_start_hms=RUN_STARTED_HMS to separate pre-download quiet history
# and guarded download window stays <= DOWNLOAD_ACK_TX_CEIL_KBPS, with zero idle->live bounce).
verify_rec_carryover_continuity() {
    local rec_f="$1" up_st_hms="$2" up_en_hms="$3" proof_tx_hms="$4" now_hms="$5" dl_start_hms="${6:-}"
    awk -v st_hms="$up_st_hms" -v up_hms="$up_en_hms" -v fl_hms="$proof_tx_hms" \
        -v now_hms="$now_hms" -v dl_hms="$dl_start_hms" \
        -v max_span="$SELF_UPLOAD_CARRYOVER_MAX_BUCKET_SPAN_SEC" \
        -v max_past="$SELF_UPLOAD_CARRYOVER_MAX_STRADDLE_PAST_SEC" \
        -v active_if="$ACT_EX" -v native_dl="$DOWNLOAD_PROFILE" -v tx_lim="$LIVE_TX_ABORT_KBPS" -v dl_ack_lim="$DOWNLOAD_ACK_TX_CEIL_KBPS" '
        function parse_hms(s,   a, h, m, sc) {
            if (s !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1
            if (split(s, a, ":") != 3) return -1
            h = a[1] + 0; m = a[2] + 0; sc = a[3] + 0
            if (h < 0 || h > 23 || m < 0 || m > 59 || sc < 0 || sc > 59) return -1
            return h * 3600 + m * 60 + sc
        }
        BEGIN {
            st_s = parse_hms(st_hms)
            up_s = parse_hms(up_hms)
            fl_s = parse_hms(fl_hms)
            now_s = parse_hms(now_hms)
            dl_s = (dl_hms != "" ? parse_hms(dl_hms) : -1)
            bad = 0; n_valid = 0; prev_s = -1; last_s = -1; last_mode = ""
            saw_proof_tx = 0; saw_idle_after_fl = 0; post_up_idx = 0
            if (st_s < 0 || up_s < 0 || fl_s < 0 || now_s < 0) bad = 1
            if (dl_hms != "" && (dl_s < 0 || dl_s < up_s || dl_s > now_s + 5)) bad = 1
            if (up_s < st_s || fl_s < st_s || fl_s > up_s + 2 || now_s < (up_s - 5)) bad = 1
        }
        {
            if (bad) next
            ln = $0
            sub(/^[ \t\r]+/, "", ln)
            sub(/[ \t\r]+$/, "", ln)
            if (ln == "" || substr(ln, 1, 1) == "#") next
            nf = split(ln, f, /[ \t]+/)
            rs = (nf >= 1 ? parse_hms(f[1]) : -1)
            if (saw_proof_tx) {
                if (rs < 0 || nf < 16) { bad = 1; next }
                if (rs <= prev_s || (rs - prev_s) > (max_span + 0)) { bad = 1; next }
            } else {
                if (rs < 0) next
                if (nf < 16) {
                    if (rs >= fl_s) { bad = 1 }
                    next
                }
            }
            n_valid++
            if (rs == fl_s) {
                if (f[2] == "live" && f[5] ~ /^[0-9]+$/ && (f[5] + 0) >= (tx_lim + 0)) {
                    saw_proof_tx = 1
                } else {
                    bad = 1; next
                }
            }
            if (rs > fl_s) {
                if (!saw_proof_tx) { bad = 1; next }
                if (rs > now_s + 15) { bad = 1; next }
                if (f[5] !~ /^[0-9]+$/) { bad = 1; next }
                if (f[2] == "idle") {
                    saw_idle_after_fl = 1
                } else if (f[2] == "live") {
                    if (saw_idle_after_fl) { bad = 1; next }
                } else {
                    bad = 1; next
                }
            }
            if (rs > up_s) {
                if (rs > now_s + 15) { bad = 1; next }
                if (f[2] != "live") { bad = 1; next }
                if (f[5] !~ /^[0-9]+$/) { bad = 1; next }
                post_up_idx++
                is_straddle = (post_up_idx == 1 && prev_s >= 0 && prev_s <= up_s && \
                    (rs - prev_s) <= (max_span + 0) && (rs - up_s) <= (max_past + 0))
                tx = f[5] + 0
                # A lone 1s bucket can contain ordinary reverse traffic. It
                # cannot vouch for itself: require a quiet next bucket on the
                # same interface and a below-threshold time-weighted mean.
                if (pending) {
                    dt = rs - prev_s
                    if (dt > 2 || f[4] != pulse_if || tx >= tx_lim ||
                        (dl_s >= 0 && rs > dl_s) ||
                        pulse_tx + tx * dt >= tx_lim * (1 + dt)) { bad = 1; next }
                    pending = 0
                }
                if (dl_s >= 0 && rs > dl_s) {
                    if (tx > dl_ack_lim && (native_dl != "original_4x50mb_9s" || f[6] !~ /^[0-9]+$/ || tx > 300 + 0.1 * f[6])) { bad = 1; next }
                } else if (!is_straddle && tx >= tx_lim) {
                    # Only an isolated, download-dominated second below the
                    # recorder live threshold can be reconsidered. Current
                    # WG TX and live-bridge ingress still gate every request.
                    if (rs-prev_s != 1 || tx >= 800 || f[6] !~ /^[0-9]+$/ ||
                        f[6]+0 <= tx || f[4] != active_if ||
                        prev_tx >= tx_lim || prev_s <= up_s || prev_if != active_if) { bad = 1; next }
                    pending = 1; pulse_tx = tx; pulse_if = f[4]
                }
                prev_tx = tx
                prev_if = f[4]
            }
            prev_s = rs
            last_s = rs
            last_mode = f[2]
        }
        END {
            if (bad || n_valid == 0 || !saw_proof_tx || saw_idle_after_fl || last_mode != "live") exit 1
            if (pending) exit 2
            diff_s = now_s - last_s
            if (diff_s < -15 || diff_s > (max_span + 0)) exit 1
            exit 0
        }
    ' "$rec_f" 2>/dev/null
}

verify_self_upload_carryover() {
    local rec_f="$1" day_now="$2" now_hms="$3"
    local cur_boot now_up now_utc parsed_m
    local m_up_end_up m_up_end_utc m_up_end_day m_up_st_hms m_up_end_hms m_proof_tx_hms
    verify_private_dir_0700 "$CARRYOVER_STATE_DIR" || return 1
    verify_private_file_0600 "$CARRYOVER_STATE_FILE" || return 1
    cur_boot="$(read_boot_id_strict 2>/dev/null || true)"
    [ -n "$cur_boot" ] || return 1
    now_up="$(read_uptime_now)"
    is_uptime_float "$now_up" || return 1
    now_utc="$(date -u +%s 2>/dev/null || echo 0)"
    is_uint "$now_utc" && [ "$now_utc" -gt 1700000000 ] || return 1

    parsed_m="$(awk \
        -v exp_boot="$cur_boot" -v exp_if="$ACT_EX" -v exp_role="$ACT_EXIT_ROLE" \
        -v exp_peer="$INIT_WG_PEER" -v exp_day="$day_now" \
        -v now_up="$now_up" -v now_utc="$now_utc" \
        -v max_age="$SELF_UPLOAD_CARRYOVER_MAX_AGE_SEC" '
        BEGIN { bad = 0; lines = 0 }
        {
            sub(/\r$/, "")
            if ($0 == "") next
            lines++
            if (lines > 24) { bad = 1; exit }
            eq = index($0, "=")
            if (eq <= 1) { bad = 1; exit }
            k = substr($0, 1, eq - 1)
            v = substr($0, eq + 1)
            if (k in kv) { bad = 1; exit }
            kv[k] = v
        }
        END {
            if (bad || lines != 14) { print "INVALID"; exit }
            if (kv["SCHEMA"] != "xr30_self_upload_carryover_v1") { print "INVALID"; exit }
            orig = kv["ORIGIN"]
            if (orig != "fresh_idle_to_self_upload" && orig != "verified_carryover_to_self_upload") { print "INVALID"; exit }
            if (kv["BOOT_ID"] != exp_boot) { print "INVALID"; exit }
            if (kv["EXIT_IF"] != exp_if || kv["EXIT_ROLE"] != exp_role) { print "INVALID"; exit }
            if (kv["WG_PEER"] != exp_peer || exp_peer == "") { print "INVALID"; exit }
            if (kv["UP_END_DAY"] != exp_day) { print "INVALID"; exit }
            if (kv["UP_START_HMS"] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) { print "INVALID"; exit }
            if (kv["UP_END_HMS"] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) { print "INVALID"; exit }
            if (kv["PROOF_TX_HMS"] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) { print "INVALID"; exit }
            if (kv["UP_START_UPTIME"] !~ /^[0-9]+(\.[0-9]+)?$/ || kv["UP_END_UPTIME"] !~ /^[0-9]+(\.[0-9]+)?$/) { print "INVALID"; exit }
            if (kv["UP_END_UTC"] !~ /^[0-9]+$/) { print "INVALID"; exit }
            if (orig == "fresh_idle_to_self_upload") {
                if (kv["PREV_UP_END_UPTIME"] != "NONE") { print "INVALID"; exit }
            } else {
                if (kv["PREV_UP_END_UPTIME"] !~ /^[0-9]+(\.[0-9]+)?$/) { print "INVALID"; exit }
                prev_gap = (kv["UP_START_UPTIME"] + 0) - (kv["PREV_UP_END_UPTIME"] + 0)
                if (!(prev_gap == prev_gap) || prev_gap <= 0 || prev_gap > (max_age + 0)) { print "INVALID"; exit }
            }
            dur = (kv["UP_END_UPTIME"] + 0) - (kv["UP_START_UPTIME"] + 0)
            age_up = (now_up + 0) - (kv["UP_END_UPTIME"] + 0)
            age_utc = (now_utc + 0) - (kv["UP_END_UTC"] + 0)
            if (!(dur == dur) || dur < 0 || dur > 30) { print "INVALID"; exit }
            if (!(age_up == age_up) || age_up < 0 || age_up > (max_age + 0)) { print "INVALID"; exit }
            if (age_utc < -5 || age_utc > (max_age + 15)) { print "INVALID"; exit }
            printf "OK %s %s %s %s %s %s\n", kv["UP_END_UPTIME"], kv["UP_END_UTC"], kv["UP_END_DAY"], kv["UP_START_HMS"], kv["UP_END_HMS"], kv["PROOF_TX_HMS"]
        }
    ' "$CARRYOVER_STATE_FILE" 2>/dev/null || echo INVALID)"

    case "$parsed_m" in
        OK\ *)
            read -r _ m_up_end_up m_up_end_utc m_up_end_day m_up_st_hms m_up_end_hms m_proof_tx_hms <<EOF || return 1
$parsed_m
EOF
            ;;
        *)
            return 1 ;;
    esac

    verify_rec_carryover_continuity "$rec_f" "$m_up_st_hms" "$m_up_end_hms" "$m_proof_tx_hms" "$now_hms" "" || {
        # While the last bucket is still unconfirmed, refuse this attempt
        # without destroying the proof needed by the next request.
        if [ "$?" -ne 2 ]; then clear_self_upload_carryover_marker; fi
        return 1
    }

    PRIOR_CARRYOVER_VERIFIED=1
    CARRYOVER_UP_START_HMS="$m_up_st_hms"
    CARRYOVER_UP_END_UPTIME="$m_up_end_up"
    CARRYOVER_UP_END_UTC="$m_up_end_utc"
    CARRYOVER_UP_END_DAY="$m_up_end_day"
    CARRYOVER_UP_END_HMS="$m_up_end_hms"
    CARRYOVER_PROOF_TX_HMS="$m_proof_tx_hms"
    return 0
}

check_download_carryover_still_valid() {
    local now_up
    [ "$SELF_UPLOAD_CARRYOVER_ACTIVE" -eq 1 ] || return 1
    is_uptime_float "$CARRYOVER_UP_END_UPTIME" || return 1
    now_up="$(read_uptime_now)"
    is_uptime_float "$now_up" || return 1
    awk -v t0="$CARRYOVER_UP_END_UPTIME" -v t1="$now_up" -v max_age="$SELF_UPLOAD_CARRYOVER_MAX_AGE_SEC" '
        BEGIN { dt = (t1 + 0) - (t0 + 0); exit !(dt == dt && dt >= 0 && dt <= (max_age + 0)) }
    ' </dev/null
}

# mode_policy:
#   "strict_idle"              (strict idle only)
#   "allow_precheck_carryover" (precheck: idle OR strictly verified self-upload carryover)
#   "allow_download_carryover" (download: idle revokes carryover; live allowed only within verified carryover TTL)
#   "allow_self_upload_live"   (upload phase only)
# Only the current download can claim an idle -> live transition. The router
# sees TCP acknowledgements as aggregate WG TX. Require a matching RX-heavy
# local download and the same-day recorder row, in addition to the per-second
# live bridge, route, peer and reverse-traffic checks.
download_ack_evidence() {
    local rx_now
    [ "$DOWNLOAD_PROFILE" = original_4x50mb_9s ] || return 1
    [ "$REC_PRECHECK_WAS_GENUINE_IDLE" -eq 1 ] || return 1
    [ "$1" = "$RUN_STARTED_DAY" ] && [ "$2" \> "$RUN_STARTED_HMS" ] || return 1
    rx_now="$(cat "/sys/class/net/$ACT_EX/statistics/rx_bytes" 2>/dev/null || echo err)"
    is_uint "$rx_now" || return 1
    [ $((rx_now - WG_RX_START)) -ge 1048576 ] || return 1
    printf '%s\n' "$3" | awk -v first="$SELF_DL_ACK_HMS" -v dev="$ACT_EX" '
        NF != 16 || $4 != dev || $5 !~ /^[0-9]+$/ || $6 !~ /^[0-9]+$/ {exit 1}
        {
            if (first == "" && ($5 < 300 || $6 < 3000)) exit 1
            if ($5 > 300 + 0.10 * $6) exit 1
        }
    ' || return 1
    if [ -z "$SELF_DL_ACK_HMS" ]; then SELF_DL_ACK_HMS="$2"; fi
    return 0
}

check_rec_policy() {
    local req_fresh="$1" mode_policy="$2" day_now now_hms rec_f last_ln c1 c2 hms_sec now_sec diff_s
    local rec_parent
    rec_parent="$(dirname "$LIVE_REC_DIR")"
    if [ -L "$rec_parent" ] || [ ! -d "$rec_parent" ] || [ -L "$LIVE_REC_DIR" ] || [ ! -d "$LIVE_REC_DIR" ]; then
        ABORT_REASON="rec_dir_untrusted"; return 1
    fi
    day_now="$(date +%Y%m%d)"
    now_hms="$(date '+%H:%M:%S')"
    rec_f="${LIVE_REC_DIR}/rec-${day_now}.log"
    if [ ! -f "$rec_f" ] || [ -L "$rec_f" ]; then
        ABORT_REASON="rec_today_missing"; return 1
    fi
    last_ln="$(awk '!/^[[:space:]]*#/ && NF>=16 { last=$0 } END { print last }' "$rec_f" 2>/dev/null || true)"
    [ -n "$last_ln" ] || { ABORT_REASON="rec_today_empty"; return 1; }
    c1="$(printf '%s\n' "$last_ln" | awk '{print $1}')"
    c2="$(printf '%s\n' "$last_ln" | awk '{print $2}')"
    if [ "$req_fresh" = "1" ]; then
        hms_sec="$(printf '%s\n' "$c1" | awk -F: 'NF==3 && $1~/^[0-9]+$/ && $2~/^[0-9]+$/ && $3~/^[0-9]+$/ { print $1*3600+$2*60+$3 }')"
        now_sec="$(printf '%s\n' "$now_hms" | awk -F: 'NF==3 && $1~/^[0-9]+$/ && $2~/^[0-9]+$/ && $3~/^[0-9]+$/ { print $1*3600+$2*60+$3 }')"
        [ -n "$hms_sec" ] && [ -n "$now_sec" ] || { ABORT_REASON="rec_timestamp_unparseable"; return 1; }
        diff_s=$((now_sec - hms_sec))
        if [ "$diff_s" -lt -15 ] || [ "$diff_s" -gt 35 ]; then
            ABORT_REASON="rec_stale_over_35s"; return 1
        fi
    fi
    if [ "$c2" = "idle" ]; then
        if [ "$mode_policy" = "allow_precheck_carryover" ]; then
            REC_PRECHECK_WAS_GENUINE_IDLE=1
            SELF_UPLOAD_CARRYOVER_ACTIVE=0
            PRE_UPLOAD_IDLE_HMS="$c1"
        elif [ "$mode_policy" = "strict_idle" ] || [ "$mode_policy" = "check_download_ack" ]; then
            SELF_DL_ACK_HMS=""
            PRE_UPLOAD_IDLE_HMS="$c1"
        elif [ "$mode_policy" = "allow_download_carryover" ]; then
            # Recorder naturally returned to idle: revoke carryover so any later live flip aborts
            SELF_UPLOAD_CARRYOVER_ACTIVE=0
            PRE_UPLOAD_IDLE_HMS="$c1"
        fi
    elif [ "$c2" = "live" ] && [ "$mode_policy" = "check_download_ack" ]; then
        if ! download_ack_evidence "$day_now" "$c1" "$last_ln"; then
            ABORT_REASON="rec_mode_not_idle"; return 1
        fi
    elif [ "$c2" = "live" ] && [ "$mode_policy" = "allow_self_upload_live" ]; then
        # Self-upload live-rec hold allowed ONLY when br-live ingress + active WG TX cap checks pass in caller
        SELF_UPLOAD_LIVE_OBSERVED=1
    elif [ "$c2" = "live" ] && [ "$mode_policy" = "allow_precheck_carryover" ]; then
        if verify_self_upload_carryover "$rec_f" "$day_now" "$now_hms"; then
            SELF_UPLOAD_CARRYOVER_ACTIVE=1
            REC_PRECHECK_WAS_GENUINE_IDLE=0
        else
            ABORT_REASON="rec_mode_not_idle"; return 1
        fi
    elif [ "$c2" = "live" ] && [ "$mode_policy" = "allow_download_carryover" ]; then
        if ! check_download_carryover_still_valid; then
            SELF_UPLOAD_CARRYOVER_ACTIVE=0
            ABORT_REASON="rec_mode_not_idle"; return 1
        fi
    else
        ABORT_REASON="rec_mode_not_idle"; return 1
    fi
    return 0
}

read_fresh_live_rec_wifi() {
    local cur_day_dash day_now rec_f now_hms start_day start_hms parsed_w
    WIFI_SIG_OUT="UNKNOWN"
    if [ -L /root ] || [ ! -d /root ] || [ -L /root/live-rec ] || [ ! -d /root/live-rec ]; then
        return 0
    fi
    case "$RUN_STARTED_CST" in
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]' '[0-9][0-9]:[0-9][0-9]:[0-9][0-9]) ;;
        *) return 0 ;;
    esac
    start_day="${RUN_STARTED_CST%% *}"
    start_hms="${RUN_STARTED_CST#* }"
    cur_day_dash="$(date '+%Y-%m-%d' 2>/dev/null || true)"
    [ -n "$cur_day_dash" ] && [ "$start_day" = "$cur_day_dash" ] || return 0
    day_now="$(date +%Y%m%d 2>/dev/null || true)"
    now_hms="$(date '+%H:%M:%S' 2>/dev/null || true)"
    [ -n "$day_now" ] && [ -n "$now_hms" ] || return 0
    rec_f="/root/live-rec/rec-${day_now}.log"
    if [ ! -f "$rec_f" ] || [ -L "$rec_f" ]; then
        return 0
    fi
    parsed_w="$(awk -v now_hms="$now_hms" -v start_hms="$start_hms" '
        function parse_hms_strict(s,   a, h, m, sc) {
            if (s !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1
            if (split(s, a, ":") != 3) return -1
            h = a[1] + 0; m = a[2] + 0; sc = a[3] + 0
            if (h < 0 || h > 23 || m < 0 || m > 59 || sc < 0 || sc > 59) return -1
            return h * 3600 + m * 60 + sc
        }
        BEGIN {
            CAP = 256; n = 0
            now_s = parse_hms_strict(now_hms)
            start_s = parse_hms_strict(start_hms)
        }
        {
            ln = $0
            sub(/^[ \t\r]+/, "", ln)
            sub(/[ \t\r]+$/, "", ln)
            if (ln == "" || substr(ln, 1, 1) == "#") next
            n++
            ring[(n - 1) % CAP] = ln
        }
        END {
            if (now_s < 0 || start_s < 0 || now_s < start_s || n == 0) { print "UNKNOWN"; exit }
            limit = (n < CAP ? n : CAP)
            prev_s = -1
            for (k = 0; k < limit; k++) {
                row = ring[(n - 1 - k) % CAP]
                nf = split(row, f, /[ \t]+/)
                if (nf != 16) { print "UNKNOWN"; exit }
                cur_s = parse_hms_strict(f[1])
                if (cur_s < 0) { print "UNKNOWN"; exit }
                if (k == 0) {
                    if (cur_s < start_s) { print "UNKNOWN"; exit }
                    diff_s = now_s - cur_s
                    if (diff_s < -15 || diff_s > 35) { print "UNKNOWN"; exit }
                    prev_s = cur_s
                } else {
                    if (cur_s > prev_s) { print "UNKNOWN"; exit }
                    if (cur_s < start_s) { print "UNKNOWN"; exit }
                    diff_s = now_s - cur_s
                    if (diff_s < -15 || diff_s > 35) { print "UNKNOWN"; exit }
                    prev_s = cur_s
                }
                if (f[2] != "idle" && f[2] != "live") { print "UNKNOWN"; exit }
                c13 = f[13]
                if (c13 == "-") continue
                if (c13 == "nowifi") { print "NOT_CONNECTED"; exit }
                if (c13 ~ /^-[0-9]+(\.[0-9]+)?$/) {
                    v = c13 + 0
                    iv = int(v - 0.5)
                    if (v >= -120 && v <= -10 && iv >= -120 && iv <= -10) { print iv; exit }
                }
                print "UNKNOWN"; exit
            }
            print "UNKNOWN"
        }
    ' "$rec_f" 2>/dev/null || echo UNKNOWN)"
    case "$parsed_w" in
        NOT_CONNECTED) WIFI_SIG_OUT="NOT_CONNECTED" ;;
        -[0-9][0-9]|-[0-9][0-9][0-9]) WIFI_SIG_OUT="$parsed_w" ;;
        *) WIFI_SIG_OUT="UNKNOWN" ;;
    esac
    return 0
}

# 5. Local live-guard precheck BEFORE sending a single probe byte
if ! probe_wg_kernel_state; then
    emit_frame "busy" "idle_check_${ABORT_REASON}" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 12
fi
ACT_EX="$CUR_WG_DEV"
ACT_EXIT_ROLE="$CUR_EXIT_ROLE"
ACT_RELAY_ROLE="$CUR_RELAY_ROLE"
INIT_WG_PEER="$CUR_WG_PEER"
INIT_WG_EP="$CUR_WG_EP"
CUR_TRACKED_WG_EP="$INIT_WG_EP"
RELAY_SWITCH_COUNT=0
ROUTE_VERIFIED="passed"

if ! check_rec_policy 1 "allow_precheck_carryover"; then
    emit_frame "busy" "idle_check_${ABORT_REASON}" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 15
fi
if [ ! -r "/sys/class/net/${LIVE_IF}/statistics/rx_bytes" ]; then
    emit_frame "busy" "idle_check_br_live_rx_unreadable" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 16
fi
if [ ! -r "/sys/class/net/${ACT_EX}/statistics/tx_bytes" ]; then
    emit_frame "busy" "idle_check_wg_tx_unreadable" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 16
fi

pre_tx1="$(cat "/sys/class/net/${ACT_EX}/statistics/tx_bytes" 2>/dev/null || echo err)"
pre_tx_t1="$(read_uptime_now)"
pre_lrx1="$(cat "/sys/class/net/${LIVE_IF}/statistics/rx_bytes" 2>/dev/null || echo err)"
pre_lrx_t1="$(read_uptime_now)"
sleep 1
pre_tx2="$(cat "/sys/class/net/${ACT_EX}/statistics/tx_bytes" 2>/dev/null || echo err)"
pre_tx_t2="$(read_uptime_now)"
pre_lrx2="$(cat "/sys/class/net/${LIVE_IF}/statistics/rx_bytes" 2>/dev/null || echo err)"
pre_lrx_t2="$(read_uptime_now)"

set +e
check_rate_kbps_bound "$pre_tx1" "$pre_tx2" "$pre_tx_t1" "$pre_tx_t2" "$LIVE_TX_ABORT_KBPS" 0.5 5.0 "lt"
pre_tx_rc=$?
set -e
case "$pre_tx_rc" in
    0) ;;
    6)
        clear_self_upload_carryover_marker
        emit_frame "busy" "idle_check_wg_tx_live_active" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"; exit 17 ;;
    *) emit_frame "busy" "idle_check_wg_tx_stat_err" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"; exit 17 ;;
esac

set +e
check_rate_kbps_bound "$pre_lrx1" "$pre_lrx2" "$pre_lrx_t1" "$pre_lrx_t2" "$LIVE_BR_RX_ABORT_KBPS" 0.5 5.0 "lt"
pre_lrx_rc=$?
set -e
case "$pre_lrx_rc" in
    0) ;;
    6)
        clear_self_upload_carryover_marker
        emit_frame "busy" "idle_check_br_live_rx_live_active" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"; exit 17 ;;
    *) emit_frame "busy" "idle_check_br_live_stat_err" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"; exit 17 ;;
esac

if ! probe_wg_kernel_state || [ "$CUR_WG_DEV" != "$ACT_EX" ] || [ "$CUR_WG_PEER" != "$INIT_WG_PEER" ] || [ "$CUR_WG_EP" != "$INIT_WG_EP" ]; then
    emit_frame "busy" "idle_check_route_or_endpoint_changed" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 12
fi
PRE2_REC_POLICY="strict_idle"
[ "$SELF_UPLOAD_CARRYOVER_ACTIVE" -eq 1 ] && PRE2_REC_POLICY="allow_precheck_carryover"
if ! check_rec_policy 1 "$PRE2_REC_POLICY"; then
    emit_frame "busy" "idle_check_${ABORT_REASON}" "failed" "skipped" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 15
fi

# Same-shell 1Hz mid-test live guard (`phase`: "download" | "upload")
check_midtest_idle_in_shell() {
    local phase="$1" cur_lrx cur_lrx_t lrx_rc cur_tx cur_tx_t tx_rc tx_cap rec_mode_pol
    if ! reconcile_same_exit_wg_state "midtest"; then
        return 1
    fi

    # br-live ingress-only (rx_bytes) guard: router-generated curl traffic never ingresses br-live
    cur_lrx="$(cat "/sys/class/net/${LIVE_IF}/statistics/rx_bytes" 2>/dev/null || echo err)"
    cur_lrx_t="$(read_uptime_now)"
    set +e
    check_rate_kbps_bound "$LIVE_RX_LAST" "$cur_lrx" "$LIVE_RX_LAST_UPTIME" "$cur_lrx_t" "$LIVE_BR_RX_ABORT_KBPS" 0.25 5.0 "lt"
    lrx_rc=$?
    set -e
    case "$lrx_rc" in
        0)
            LIVE_RX_LAST="$cur_lrx"
            LIVE_RX_LAST_UPTIME="$cur_lrx_t"
            ;;
        2) ABORT_REASON="midtest_br_live_stat_err"; return 1 ;;
        3) ABORT_REASON="midtest_br_live_uptime_err"; return 1 ;;
        4) ABORT_REASON="midtest_br_live_dt_invalid"; return 1 ;;
        5) ABORT_REASON="midtest_br_live_counter_rollback"; return 1 ;;
        6)
            clear_self_upload_carryover_marker
            ABORT_REASON="midtest_br_live_rx_live_active"; return 1 ;;
        *) ABORT_REASON="midtest_br_live_check_failed"; return 1 ;;
    esac

    # Phase-aware active WG TX ceiling over actual /proc/uptime delta (download ACKs vs self-upload cap)
    cur_tx="$(cat "/sys/class/net/${ACT_EX}/statistics/tx_bytes" 2>/dev/null || echo err)"
    cur_tx_t="$(read_uptime_now)"
    if [ "$phase" = "upload" ]; then
        tx_cap="$UPLOAD_TX_ATTRIB_CEIL_KBPS"
        rec_mode_pol="allow_self_upload_live"
    else
        tx_cap="$DOWNLOAD_ACK_TX_CEIL_KBPS"
        if [ "$DOWNLOAD_PROFILE" = original_4x50mb_9s ]; then
            # TCP ACKs grow with actual receive throughput. Keep the bridge
            # check above independent and fail closed on invalid counters.
            local dl_rx dl_cap
            dl_rx="$(cat "/sys/class/net/${ACT_EX}/statistics/rx_bytes" 2>/dev/null || echo err)"
            is_uint "$dl_rx" || { ABORT_REASON="midtest_wg_stat_err"; return 1; }
            dl_cap="$(awk -v a="$ACK_RX_PREV" -v b="$dl_rx" -v t="$ACT_TX_LAST_UPTIME" -v u="$cur_tx_t" '
                BEGIN { if (u-t>0.25 && u-t<=5 && b-a>=0) printf "%.0f",300+(b-a)*0.0008/(u-t); else print "err" }' </dev/null)"
            is_uint "$dl_cap" || { ABORT_REASON="midtest_wg_stat_err"; return 1; }
            if [ "$dl_cap" -gt "$tx_cap" ]; then tx_cap="$dl_cap"; fi
            ACK_RX_PREV="$dl_rx"
        fi
        if [ "$SELF_UPLOAD_CARRYOVER_ACTIVE" -eq 1 ]; then
            rec_mode_pol="allow_download_carryover"
        elif [ "$DOWNLOAD_PROFILE" = original_4x50mb_9s ]; then
            rec_mode_pol="check_download_ack"
        else
            rec_mode_pol="strict_idle"
        fi
    fi
    set +e
    check_rate_kbps_bound "$ACT_TX_LAST" "$cur_tx" "$ACT_TX_LAST_UPTIME" "$cur_tx_t" "$tx_cap" 0.25 5.0 "le"
    tx_rc=$?
    set -e
    case "$tx_rc" in
        0)
            ACT_TX_LAST="$cur_tx"
            ACT_TX_LAST_UPTIME="$cur_tx_t"
            ;;
        2) ABORT_REASON="midtest_act_tx_stat_err"; return 1 ;;
        3) ABORT_REASON="midtest_act_tx_uptime_err"; return 1 ;;
        4) ABORT_REASON="midtest_act_tx_dt_invalid"; return 1 ;;
        5) ABORT_REASON="midtest_act_tx_counter_rollback"; return 1 ;;
        6)
            clear_self_upload_carryover_marker
            ABORT_REASON="midtest_unattributed_tx_above_cap"; return 1 ;;
        *) ABORT_REASON="midtest_act_tx_check_failed"; return 1 ;;
    esac

    if ! check_rec_policy 0 "$rec_mode_pol"; then
        clear_self_upload_carryover_marker
        ABORT_REASON="midtest_${ABORT_REASON}"; return 1
    fi
    return 0
}

measure_and_wait_guarded() {
    local sf="$1" phase="$2" pts="" k=1 pb pt cb ct wait_ticks=0 max_wait=$((CURL_MAX_TIME + 4))
    STEADY_OUT_MBPS="0.0"
    pb="$(cat "$sf" 2>/dev/null || echo err)"
    pt="$(read_uptime_now)"
    is_uint "$pb" || { ABORT_REASON="midtest_wg_stat_err"; return 1; }
    is_uptime_float "$pt" || { ABORT_REASON="midtest_wg_uptime_err"; return 1; }
    LIVE_RX_LAST="$(cat "/sys/class/net/${LIVE_IF}/statistics/rx_bytes" 2>/dev/null || echo err)"
    LIVE_RX_LAST_UPTIME="$(read_uptime_now)"
    is_uint "$LIVE_RX_LAST" || { ABORT_REASON="midtest_br_live_stat_err"; return 1; }
    is_uptime_float "$LIVE_RX_LAST_UPTIME" || { ABORT_REASON="midtest_br_live_uptime_err"; return 1; }
    if [ "$phase" = "download" ]; then ACK_RX_PREV="$pb"; fi
    ACT_TX_LAST="$(cat "/sys/class/net/${ACT_EX}/statistics/tx_bytes" 2>/dev/null || echo err)"
    ACT_TX_LAST_UPTIME="$(read_uptime_now)"
    is_uint "$ACT_TX_LAST" || { ABORT_REASON="midtest_act_tx_stat_err"; return 1; }
    is_uptime_float "$ACT_TX_LAST_UPTIME" || { ABORT_REASON="midtest_act_tx_uptime_err"; return 1; }

    while [ "$k" -le "$STEADY_TICKS" ]; do
        sleep 1
        cb="$(cat "$sf" 2>/dev/null || echo err)"
        ct="$(read_uptime_now)"
        is_uint "$cb" || { ABORT_REASON="midtest_wg_stat_err"; return 1; }
        is_uptime_float "$ct" || { ABORT_REASON="midtest_wg_uptime_err"; return 1; }
        if ! check_midtest_idle_in_shell "$phase"; then
            return 1
        fi
        if [ "$RELAY_SWITCHED_THIS_CHECK" -eq 1 ]; then
            # Discard interval straddling a verified same-egress R1<->R2 transition; anchor next interval post-switch
            pb="$(cat "$sf" 2>/dev/null || echo err)"
            pt="$(read_uptime_now)"
            is_uint "$pb" || { ABORT_REASON="midtest_wg_stat_err"; return 1; }
            is_uptime_float "$pt" || { ABORT_REASON="midtest_wg_uptime_err"; return 1; }
        else
            pts="$pts $pb:$cb:$pt:$ct"
            pb="$cb"
            pt="$ct"
        fi
        k=$((k + 1))
    done

    while any_curl_alive; do
        wait_ticks=$((wait_ticks + 1))
        if [ "$wait_ticks" -gt "$max_wait" ]; then
            ABORT_REASON="midtest_curl_wait_timeout"; return 1
        fi
        sleep 1
        if ! check_midtest_idle_in_shell "$phase"; then
            return 1
        fi
    done

    STEADY_OUT_MBPS="$(awk -v raw="$pts" -v min_clean="$MIN_CLEAN_STEADY_INTERVALS" 'BEGIN {
        n=split(raw,a," "); c=0; mx=0;
        for(i=1;i<=n;i++){
            if(split(a[i],p,":")==4){
                if(p[1] !~ /^[0-9]+$/ || p[2] !~ /^[0-9]+$/) continue;
                if(p[3] !~ /^[0-9]+(\.[0-9]+)?$/ || p[4] !~ /^[0-9]+(\.[0-9]+)?$/) continue;
                dt=(p[4]+0)-(p[3]+0);
                db=(p[2]+0)-(p[1]+0);
                if(dt>0.3 && dt<=5.0 && db>=0){
                    r=db*8.0/1000000.0/dt;
                    if(r==r){ rt[++c]=r; if(r>mx) mx=r; }
                }
            }
        }
        if(c<(min_clean+0)){ print "INSUFFICIENT"; exit }
        s=0; m=0; for(i=1;i<=c;i++){ if(rt[i]>=mx*0.85){ s+=rt[i]; m++; } }
        if(m<2){ s=0; m=0; for(i=1;i<=c;i++){ if(rt[i]>=mx*0.70){ s+=rt[i]; m++; } } }
        if(m>0) printf "%.1f", s/m; else print "INSUFFICIENT";
    }')"
    if [ "$STEADY_OUT_MBPS" = "INSUFFICIENT" ]; then
        ABORT_REASON="midtest_route_insufficient_clean_intervals"
        return 1
    fi
    return 0
}

# Record exact run start right before probing
RUN_STARTED_UTC="$(date -u +%s 2>/dev/null || echo 0)"
RUN_STARTED_CST="$(TZ='CST-8' date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')"
RUN_STARTED_DAY="$(date +%Y%m%d 2>/dev/null || true)"
RUN_STARTED_HMS="$(date '+%H:%M:%S' 2>/dev/null || true)"

# 6. Hard-capped Cloudflare HTTPS download phase
WG_RX_START="$(cat "/sys/class/net/${ACT_EX}/statistics/rx_bytes")"
CURL_PIDS=""
i=1
set --
if [ "$DOWNLOAD_PROFILE" = capped ]; then
    set -- --limit-rate "$PER_STREAM_DOWN_BPS"
fi
while [ "$i" -le "$DOWN_STREAMS" ]; do
    curl -q --noproxy '*' --proto '=https' --max-redirs 0 \
        --max-filesize "$DOWN_BYTES" "$@" \
        --interface "$ACT_EX" -sS -o /dev/null \
        -w '%{http_code} %{size_download} %{size_upload}\n' \
        -m "$CURL_MAX_TIME" "$CF_DOWN_URL" > "${WORK_TMP_DIR}/dn_${i}.w" 2>/dev/null &
    CURL_PIDS="$CURL_PIDS $!"
    i=$((i + 1))
done

if ! measure_and_wait_guarded "/sys/class/net/${ACT_EX}/statistics/rx_bytes" "download"; then
    kill_curl_children
    emit_frame "aborted_mid_test" "${ABORT_REASON:-midtest_aborted}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 20
fi
DN_RES="$STEADY_OUT_MBPS"
WG_RX_END="$(cat "/sys/class/net/${ACT_EX}/statistics/rx_bytes")"
WG_RX_DELTA=$((WG_RX_END - WG_RX_START))

i=1
for p in $CURL_PIDS; do
    set +e; wait "$p" 2>/dev/null; s_rc=$?; set -e
    wf="${WORK_TMP_DIR}/dn_${i}.w"
    s_code=000; s_dn=0; s_up=0
    [ -f "$wf" ] && { read -r s_code s_dn s_up < "$wf" 2>/dev/null || { s_code=000; s_dn=0; s_up=0; }; }
    if [ "$s_code" = "200" ] && is_uint "$s_dn"; then
        if { [ "$s_rc" -eq 0 ] && [ "$s_dn" -ge 65536 ]; } || { [ "$s_rc" -eq 28 ] && [ "$s_dn" -ge 262144 ]; }; then
            DOWN_OK_STREAMS=$((DOWN_OK_STREAMS + 1))
            DOWN_TOTAL_BYTES=$((DOWN_TOTAL_BYTES + s_dn))
        fi
    fi
    i=$((i + 1))
done
CURL_PIDS=""
MAX_DN_BUDGET=$((DOWN_BYTES * DOWN_STREAMS + 16777216))
if [ "$DOWN_OK_STREAMS" -lt 1 ] || [ "$DOWN_TOTAL_BYTES" -lt 65536 ]; then
    emit_frame "failed" "cf_download_http_or_bytes_failed" "passed" "passed" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 22
fi
if [ "$DOWN_TOTAL_BYTES" -gt "$MAX_DN_BUDGET" ] || [ "$WG_RX_DELTA" -gt "$MAX_DN_BUDGET" ]; then
    emit_frame "failed" "cf_download_budget_exceeded" "passed" "passed" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 22
fi

# Phase boundary consistency check before starting upload (same outlet + peer; reconcile bounded R1<->R2)
if ! reconcile_same_exit_wg_state "phase"; then
    emit_frame "aborted_mid_test" "${ABORT_REASON:-phase_route_or_endpoint_changed}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 21
fi

# 7. Hard-capped Cloudflare HTTPS upload phase
# Verify continuous pre-upload state BEFORE consuming prior marker and starting this upload:
#   - fresh_idle (or decayed to idle during download): must confirm strict_idle right before upload;
#   - verified carryover still active: must re-verify monotonic TTL + continuous rec from prior proof
#     to upload start (verified quiet gap and bounded ACKs during download).
PRE_UPLOAD_REC_IDLE_OK=0
PRE_UPLOAD_CARRYOVER_OK=0
if [ "$SELF_UPLOAD_CARRYOVER_ACTIVE" -eq 1 ]; then
    pre_up_day="$(date +%Y%m%d 2>/dev/null || true)"
    pre_up_hms="$(date '+%H:%M:%S' 2>/dev/null || true)"
    pre_up_rec_f="${LIVE_REC_DIR}/rec-${pre_up_day}.log"
    if [ "$pre_up_day" = "$CARRYOVER_UP_END_DAY" ] && [ "$pre_up_day" = "$RUN_STARTED_DAY" ] && \
        [ -f "$pre_up_rec_f" ] && [ ! -L "$pre_up_rec_f" ] && \
        check_download_carryover_still_valid && \
        verify_rec_carryover_continuity "$pre_up_rec_f" "$CARRYOVER_UP_START_HMS" "$CARRYOVER_UP_END_HMS" "$CARRYOVER_PROOF_TX_HMS" "$pre_up_hms" "$RUN_STARTED_HMS"; then
        PRE_UPLOAD_CARRYOVER_OK=1
    elif check_rec_policy 0 "strict_idle"; then
        REC_PRECHECK_WAS_GENUINE_IDLE=1
        SELF_UPLOAD_CARRYOVER_ACTIVE=0
        PRE_UPLOAD_REC_IDLE_OK=1
    else
        clear_self_upload_carryover_marker
        emit_frame "aborted_mid_test" "phase_${ABORT_REASON:-rec_mode_not_idle}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
        exit 21
    fi
else
    pre_upload_policy="strict_idle"
    if [ "$DOWNLOAD_PROFILE" = original_4x50mb_9s ] && [ "$DOWN_TOTAL_BYTES" -ge 1048576 ]; then
        pre_upload_policy="check_download_ack"
    fi
    if check_rec_policy 0 "$pre_upload_policy"; then
        REC_PRECHECK_WAS_GENUINE_IDLE=1
        PRE_UPLOAD_REC_IDLE_OK=1
    else
        clear_self_upload_carryover_marker
        emit_frame "aborted_mid_test" "phase_${ABORT_REASON:-rec_mode_not_idle}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
        exit 21
    fi
fi
# Consume prior marker before upload begins; new proof is written ONLY after this run's new upload passes all guards.
clear_self_upload_carryover_marker
UP_TMP_FILE="${WORK_TMP_DIR}/up.bin"
UP_BLOCKS=$((UP_BYTES / 100000))
dd if=/dev/zero bs=100000 "count=${UP_BLOCKS}" "of=${UP_TMP_FILE}" 2>/dev/null
chmod 0600 "$UP_TMP_FILE"

UPLOAD_START_UPTIME="$(read_uptime_now)"
UPLOAD_START_DAY="$(date +%Y%m%d 2>/dev/null || true)"
UPLOAD_START_HMS="$(date '+%H:%M:%S' 2>/dev/null || true)"
WG_TX_START="$(cat "/sys/class/net/${ACT_EX}/statistics/tx_bytes")"
CURL_PIDS=""
i=1
while [ "$i" -le "$PAR_STREAMS" ]; do
    curl -q --noproxy '*' --proto '=https' --max-redirs 0 \
        --max-filesize 1048576 --limit-rate "$PER_STREAM_UP_BPS" \
        -H 'Expect:' --interface "$ACT_EX" -X POST --data-binary "@${UP_TMP_FILE}" \
        -sS -o /dev/null -w '%{http_code} %{size_download} %{size_upload}\n' \
        -m "$CURL_MAX_TIME" "$CF_UP_URL" > "${WORK_TMP_DIR}/up_${i}.w" 2>/dev/null &
    CURL_PIDS="$CURL_PIDS $!"
    i=$((i + 1))
done

if ! measure_and_wait_guarded "/sys/class/net/${ACT_EX}/statistics/tx_bytes" "upload"; then
    kill_curl_children
    emit_frame "aborted_mid_test" "${ABORT_REASON:-midtest_aborted}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 21
fi
UP_RES="$STEADY_OUT_MBPS"
WG_TX_END="$(cat "/sys/class/net/${ACT_EX}/statistics/tx_bytes")"
WG_TX_DELTA=$((WG_TX_END - WG_TX_START))
rm -f "$UP_TMP_FILE" 2>/dev/null || true

i=1
for p in $CURL_PIDS; do
    set +e; wait "$p" 2>/dev/null; s_rc=$?; set -e
    wf="${WORK_TMP_DIR}/up_${i}.w"
    s_code=000; s_dn=0; s_up=0
    [ -f "$wf" ] && { read -r s_code s_dn s_up < "$wf" 2>/dev/null || { s_code=000; s_dn=0; s_up=0; }; }
    if [ "$s_rc" -eq 0 ] && [ "$s_code" = "200" ] && is_uint "$s_up" && [ "$s_up" -ge 65536 ]; then
        UP_OK_STREAMS=$((UP_OK_STREAMS + 1))
        UP_TOTAL_BYTES=$((UP_TOTAL_BYTES + s_up))
    fi
    i=$((i + 1))
done
CURL_PIDS=""
UPLOAD_END_UPTIME="$(read_uptime_now)"
UPLOAD_END_UTC="$(date -u +%s 2>/dev/null || echo 0)"
UPLOAD_END_DAY="$(date +%Y%m%d 2>/dev/null || true)"
UPLOAD_END_HMS="$(date '+%H:%M:%S' 2>/dev/null || true)"
MAX_UP_BUDGET=$((UP_BYTES * PAR_STREAMS + 16777216))
if [ "$UP_OK_STREAMS" -lt 1 ] || [ "$UP_TOTAL_BYTES" -lt 65536 ]; then
    emit_frame "failed" "cf_upload_http_or_bytes_failed" "passed" "passed" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 22
fi
if [ "$UP_TOTAL_BYTES" -gt "$MAX_UP_BUDGET" ] || [ "$WG_TX_DELTA" -gt "$MAX_UP_BUDGET" ]; then
    emit_frame "failed" "cf_upload_budget_exceeded" "passed" "passed" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 22
fi

if ! awk -v u="$UP_RES" -v d="$DN_RES" 'BEGIN { exit !((u+0)>=0.1 && (u+0)<=2000 && (d+0)>=0.1 && (d+0)<=2000) }'; then
    emit_frame "failed" "measured_throughput_out_of_range" "passed" "passed" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 22
fi

# 8. Post-test kernel route/endpoint/handshake re-check + dynamic /30 WG peer ICMP RTT
if ! reconcile_same_exit_wg_state "posttest"; then
    emit_frame "aborted_mid_test" "${ABORT_REASON:-posttest_route_or_endpoint_changed}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
    exit 23
fi

WG_RTT_MS="UNKNOWN"
WG_PING_SENT="UNKNOWN"
WG_PING_RECV="UNKNOWN"
RTT_PRE_EP="$CUR_TRACKED_WG_EP"
RTT_PRE_RELAY="$ACT_RELAY_ROLE"
SELF_IP="$(ip -4 addr show dev "$ACT_EX" 2>/dev/null | awk '/inet /{split($2,a,"/"); print a[1]; exit}')"
DST_IP="$(ip -4 addr show dev "$ACT_EX" 2>/dev/null | awk '/inet /{split($2,a,"/"); split(a[1],o,"."); printf "%s.%s.%s.%d",o[1],o[2],o[3],int(o[4]/4)*4+1; exit}')"
if [ -n "$DST_IP" ] && [ "$DST_IP" != "$SELF_IP" ]; then
    PING_OUT="$(ping -c 5 -i 0.2 -W 1 -I "$ACT_EX" "$DST_IP" 2>/dev/null || true)"
    if ! reconcile_same_exit_wg_state "posttest"; then
        emit_frame "aborted_mid_test" "${ABORT_REASON:-posttest_route_or_endpoint_changed}" "passed" "aborted" "UNKNOWN" "UNKNOWN" "UNKNOWN" "0"
        exit 23
    fi
    if [ "$RELAY_SWITCHED_THIS_CHECK" -eq 0 ] && [ "$CUR_TRACKED_WG_EP" = "$RTT_PRE_EP" ] && [ "$ACT_RELAY_ROLE" = "$RTT_PRE_RELAY" ]; then
        PING_PARSED="$(printf '%s\n' "$PING_OUT" | awk '
            BEGIN { got_sum = 0; tx = -1; rx = -1; s = 0; n = 0 }
            /packets transmitted/ && /received/ {
                if ($1 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ &&
                    ($5 ~ /^received/ || ($5 == "packets" && $6 ~ /^received/))) {
                    tx = $1 + 0; rx = $4 + 0; got_sum = 1
                }
                next
            }
            match($0, /time=[0-9]+(\.[0-9]+)?/) {
                v = substr($0, RSTART+5, RLENGTH-5) + 0
                if (v >= 0.1 && v <= 5000) { s += v; n++ }
            }
            END {
                if (got_sum == 1 && tx == 5 && rx >= 0 && rx <= 5 && n == rx) {
                    if (rx > 0) printf "%d %d %.1f\n", tx, rx, s / n
                    else printf "%d %d UNKNOWN\n", tx, rx
                } else {
                    print "UNKNOWN UNKNOWN UNKNOWN"
                }
            }
        ')"
        read -r WG_PING_SENT WG_PING_RECV WG_RTT_MS <<EOF || { WG_PING_SENT="UNKNOWN"; WG_PING_RECV="UNKNOWN"; WG_RTT_MS="UNKNOWN"; }
$PING_PARSED
EOF
    fi
fi
read_fresh_live_rec_wifi

# Only after EVERY precheck, download, upload (curl HTTP 200 + bytes + budget), throughput,
# and post-test route/peer guard has passed: atomically issue a new self-upload proof marker
# iff THIS run's new upload window produced a real measured upload bucket (>=300 kbps) in rec.
if [ "$SELF_UPLOAD_LIVE_OBSERVED" -eq 1 ] && [ "$UP_OK_STREAMS" -ge 1 ] && \
    is_uint "$UP_TOTAL_BYTES" && [ "$UP_TOTAL_BYTES" -ge 65536 ] && [ "$UP_TOTAL_BYTES" -le "$MAX_UP_BUDGET" ] && \
    is_uint "$WG_TX_DELTA" && [ "$WG_TX_DELTA" -ge 65536 ] && [ "$WG_TX_DELTA" -le "$MAX_UP_BUDGET" ] && \
    { { [ "$REC_PRECHECK_WAS_GENUINE_IDLE" -eq 1 ] && [ "$PRE_UPLOAD_REC_IDLE_OK" -eq 1 ]; } || \
      { [ "$PRIOR_CARRYOVER_VERIFIED" -eq 1 ] && [ "$PRE_UPLOAD_CARRYOVER_OK" -eq 1 ]; }; }; then
    write_self_upload_carryover_marker
fi

RUN_ENDED_UTC="$(date -u +%s 2>/dev/null || echo 0)"
RUN_ENDED_CST="$(TZ='CST-8' date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')"
emit_frame "ok" "ok" "passed" "passed" "$UP_RES" "$DN_RES" "$WG_RTT_MS" "1"
exit 0
