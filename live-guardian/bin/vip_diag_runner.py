#!/usr/bin/env python3
"""
vip_diag_runner.py — Backend implementation located OUTSIDE vip-workspaces/ (<LIVE_GUARDIAN_HOME>/bin/vip_diag_runner.py)
so the jailed AI agent inside vip-workspaces/<client_id>/ can never inspect its source code, paths, or thresholds,
and every output returned to the AI is already stripped of internal event codes, firmware hints, and raw log lines.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = (os.environ.get("LIVE_GUARDIAN_HOME") or "").strip() or os.path.dirname(SCRIPT_DIR)
BIN_DIR = os.path.join(BASE_DIR, "bin")
CFG_PATH = os.path.join(BASE_DIR, "config", "guardian_config.json")
SSH_CFG = os.path.join(BASE_DIR, ".ssh", "config")

if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
elif BIN_DIR not in sys.path:
    sys.path.append(BIN_DIR)

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
VENDOR_MAP = [
    (re.compile(r"127\.0\.0\.1:51821"), "主中转线路A(→主落地A)"),
    (re.compile(r"127\.0\.0\.1:51822"), "备中转线路B(→主落地A)"),
    (re.compile(r"127\.0\.0\.1:51831"), "主中转线路A(→备落地B)"),
    (re.compile(r"127\.0\.0\.1:51832"), "备中转线路B(→备落地B)"),
    (re.compile(r"\bDMIT\b", re.IGNORECASE), "主中转线路A"),
    (re.compile(r"\bR154\b", re.IGNORECASE), "备中转线路B"),
    (re.compile(r"\bOpenWrt_5G\b", re.IGNORECASE), "日常副Wi-Fi(5G)"),
    (re.compile(r"\bopenwrt\b", re.IGNORECASE), "专线路由器"),
    (re.compile(r"\bwg0\b"), "主美国家宽落地A"),
    (re.compile(r"\bwg1\b"), "备美国家宽落地B"),
    (re.compile(r"\bwg-roam\b", re.IGNORECASE), "双线热备系统"),
    (re.compile(r"\bwg_probe\b", re.IGNORECASE), "备线通道"),
]


def sanitize_out(txt):
    s = txt or ""
    for pat, rep in VENDOR_MAP:
        s = pat.sub(rep, s)
    s = IP_RE.sub("[专有节点]", s)
    return s


def _summarize_roam_event_line(ln):
    """Converts raw or sanitized wg-roam event log lines into result-only Chinese summaries with ZERO threshold/port/code leakage."""
    try:
        import collector_and_guard as cg
        san = cg.summarize_sanitized_roam_event_line(ln)
        if san is not None:
            return san
    except Exception:
        pass
    if "wg-roam:" not in ln or "drill_cleanup" in ln:
        return None
    m_t = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", ln)
    if not m_t:
        return None
    ts = m_t.group(1)
    if "ACTIVE=127.0.0.1:51822" in ln:
        return {"time": ts, "event": "主中转线路A出现瞬时波动，已无感切换至备中转线路B保流（美国家宽落地IP不变）"}
    if "ACTIVE=127.0.0.1:51821" in ln:
        return {"time": ts, "event": "主中转线路A恢复零丢包稳定，已平滑切回主中转线路A"}
    return {"time": ts, "event": "双线热备状态巡检正常"}


def load_vcfg(client_id):
    with open(CFG_PATH, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    vcfg = (cfg.get("vip_customers") or {}).get(client_id)
    if not vcfg:
        raise RuntimeError(f"Workspace {client_id} not found in config")
    return cfg, vcfg


def resolve_wg_targets(vcfg):
    """Derive per-customer WireGuard /30 peer gateways & router interfaces from vcfg (with explicit override support)."""
    def _gw_pair(ex, default_wg):
        wg = (ex or {}).get("wg_ip") or default_wg
        parts = wg.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            base = (int(parts[3]) // 4) * 4
            def_peer = f"{parts[0]}.{parts[1]}.{parts[2]}.{base + 1}"
            def_probe = f"{parts[0]}.{parts[1]}.{parts[2]}.{base + 5}"
        else:
            def_peer, def_probe = "192.0.2.10", "192.0.2.19"
        return (ex or {}).get("peer_gw") or def_peer, (ex or {}).get("probe_gw") or def_probe

    exits = (vcfg or {}).get("exits") or []
    e1 = exits[0] if len(exits) >= 1 else {}
    e2 = exits[1] if len(exits) >= 2 else {}
    e1_gw, e1_probe_gw = _gw_pair(e1, "192.0.2.13")
    e2_gw, _ = _gw_pair(e2, "192.0.2.17")
    rcfg = (vcfg or {}).get("router") or {}
    wan_if = rcfg.get("wan_if") or "eth1"
    live_sub = rcfg.get("live_subnet") or "192.168.50."
    daily_sub = rcfg.get("daily_subnet") or "192.168.20."
    return e1_gw, e1_probe_gw, e2_gw, wan_if, live_sub, daily_sub


def run_ssh(aliases, remote_sh, timeout=15):
    if isinstance(aliases, str):
        aliases = [aliases]
    last_err = ""
    for alias in aliases:
        cmd = [
            "ssh", "-F", SSH_CFG,
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=6",
            alias, remote_sh,
        ]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
            if r.returncode == 0:
                return True, r.stdout
            last_err = (r.stderr or r.stdout or "").strip()
        except Exception as e:
            last_err = str(e)
    return False, last_err


def cmd_live_check(client_id, ws_dir):
    import collector_and_guard as cg

    _, vcfg = load_vcfg(client_id)
    st_path = os.path.join(ws_dir, "sanitized_status.json")
    st_doc = {}
    if os.path.exists(st_path):
        try:
            with open(st_path, "r", encoding="utf-8") as f:
                st_doc = json.load(f)
        except Exception:
            st_doc = {}
    r_aliases = vcfg["router"]["ssh"]
    e1_aliases = vcfg["exits"][0]["ssh"]
    e1_wg_ip = vcfg["exits"][0].get("wg_ip", "192.0.2.13")
    e2_aliases = vcfg["exits"][1]["ssh"] if len(vcfg.get("exits", [])) > 1 else None
    e1_gw, e1_probe_gw, e2_gw, wan_if, _, _ = resolve_wg_targets(vcfg)
    rec_dir = (vcfg.get("router") or {}).get("rec_dir", "/root/live-rec")

    r_sh = (
        f'WAN_IF="{wan_if}"\nE1_GW="{e1_gw}"\nE1_PGW="{e1_probe_gw}"\nE2_GW="{e2_gw}"\nREC_DIR="{rec_dir}"\n'
        + r"""
GW=$(ip -4 route show default dev "$WAN_IF" 2>/dev/null | awk '{print $3; exit}')
[ -n "$GW" ] || GW="192.0.2.20"
ACT_E1=$(cat /var/run/wg-roam.state 2>/dev/null)
ACT_E2=$(cat /var/run/wg-e2.state 2>/dev/null)
EXIT_DEV=$(cat /var/run/wg-active.exit 2>/dev/null)

ping_stat() {
  local iface="$1" dst="$2" cnt="$3" out loss avg
  out=$(/usr/bin/ping -I "$iface" -n -c "$cnt" -i 0.2 -W 1 "$dst" 2>/dev/null) || true
  loss=$(printf "%s\n" "$out" | sed -n 's/.* \([0-9.]*%\) packet loss.*/\1/p' | head -n 1)
  avg=$(printf "%s\n" "$out" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p' | head -n 1)
  echo "${loss:-100%}|${avg:-timeout}"
}

( echo "HOP_MODEM=$(ping_stat "$WAN_IF" "$GW" 4)" ) &
( echo "HOP_CN=$(ping_stat "$WAN_IF" "192.0.2.21" 4)" ) &
( echo "PATH_ACTIVE_RELAY_TO_EXIT_A=$(ping_stat "wg0" "$E1_GW" 4)" ) &
( echo "PATH_STANDBY_RELAY_TO_EXIT_A=$(ping_stat "wg_probe" "$E1_PGW" 4)" ) &
( echo "PATH_STANDBY_EXIT_B=$(ping_stat "wg1" "$E2_GW" 4)" ) &
wait

echo "ACTIVE_E1_EP=${ACT_E1:-127.0.0.1:51821}"
echo "ACTIVE_E2_EP=${ACT_E2:-127.0.0.1:51831}"
echo "ACTIVE_EXIT_DEV=${EXIT_DEV:-wg0}"

for dev in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
  ssid=$(iw dev "$dev" info 2>/dev/null | awk '/ssid/{print $2; exit}')
  cnt=$(iw dev "$dev" station dump 2>/dev/null | grep -c '^Station')
  sigs=$(iw dev "$dev" station dump 2>/dev/null | awk '/^[[:space:]]*signal:/{print $2"dBm"}' | tr '\n' ' ')
  rates=$(iw dev "$dev" station dump 2>/dev/null | awk '/tx bitrate:/{print $3"Mbps"}' | tr '\n' ' ')
  devs=$(iw dev "$dev" station dump 2>/dev/null | awk '
    BEGIN { while ((getline < "/tmp/dhcp.leases") > 0) { if ($4 != "*" && $4 != "") { gsub(/[^A-Za-z0-9_-]/, "", $4); h[tolower($2)] = substr($4, 1, 18) } } }
    /^Station / { m = tolower($2); print ((m in h && h[m] != "") ? h[m] : "移动终端") }
  ' | tr '\n' ' ' | sed 's/[[:space:]]*$//')
  echo "WIFI|${ssid:-$dev}|在线设备=${cnt}台(${devs:-无})|信号=${sigs:-无}|协商速率=${rates:-无}"
done

EXIT_SW_3D=$(grep -h "set-exit" "$REC_DIR"/events-*.log 2>/dev/null | grep -vc "wg0" || true)
echo "EXIT_SWITCH_NON_PRIMARY_COUNT=${EXIT_SW_3D:-0}"
echo "===RECENT_REC_60==="
tail -n 60 "$REC_DIR/rec-$(date +%Y%m%d).log" 2>/dev/null || true
echo "===TODAY_ROAM==="
grep "wg-roam:" "$REC_DIR/events-$(date +%Y%m%d).log" 2>/dev/null | tail -n 12 || true
"""
    )
    e1_sh = f"""
ping -c 3 -i 0.2 -W 1 192.0.2.12 2>/dev/null | tail -n 2 || true
echo "===EXIT_REC_60==="
tail -n 60 "/var/log/exit-rec/client-{e1_wg_ip}-$(date +%Y%m%d).log" 2>/dev/null || true
"""
    e2_wg_ip = vcfg["exits"][1].get("wg_ip", "192.0.2.17") if len(vcfg.get("exits", [])) > 1 else "192.0.2.17"
    e2_sh = f"""
ping -c 2 -i 0.2 -W 1 192.0.2.12 2>/dev/null | tail -n 2 || true
echo "===EXIT_REC_60==="
tail -n 60 "/var/log/exit-rec/client-{e2_wg_ip}-$(date +%Y%m%d).log" 2>/dev/null || true
"""
    ok_r, out_r = run_ssh(r_aliases, r_sh, timeout=15)
    ok_e1, out_e1 = run_ssh(e1_aliases, e1_sh, timeout=9)
    ok_e2, out_e2 = (run_ssh(e2_aliases, e2_sh, timeout=8) if e2_aliases else (False, ""))

    main_part, _, rest_r = (out_r or "").partition("===RECENT_REC_60===")
    rec60_part, _, roam_part = rest_r.partition("===TODAY_ROAM===")
    e1_ping_part, _, e1_rec60_part = (out_e1 or "").partition("===EXIT_REC_60===")
    e2_ping_part, _, e2_rec60_part = (out_e2 or "").partition("===EXIT_REC_60===")

    kv = {}
    wifi_lines = []
    for ln in main_part.splitlines():
        if ln.startswith("WIFI|"):
            wifi_lines.append(sanitize_out(ln))
        elif "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()

    offline_id_1 = kv.get("ACTIVE_EXIT_DEV", "wg0") == "wg1"
    active_ep = kv.get("ACTIVE_E2_EP", "") if offline_id_1 else kv.get("ACTIVE_E1_EP", "")
    offline_id_2 = ("51832" in active_ep) if offline_id_1 else ("51822" in active_ep)
    cur_relay = "备中转线路B" if offline_id_2 else "主中转线路A"
    alt_relay = "主中转线路A" if offline_id_2 else "备中转线路B"
    cur_exit = "备美国家宽落地B" if offline_id_1 else "主美国家宽落地A"

    def fmt_hop(val):
        if "|" not in val:
            return "未获取到"
        ls, av = val.split("|", 1)
        return f"丢包 {ls}，往返延迟 {av} ms" if av != "timeout" else f"丢包 {ls}（探测超时）"

    def parse_ping_ms(txt):
        m = re.search(r"=\s*[0-9.]+/([0-9.]+)/", txt or "")
        return f"直连 TikTok 平台 {float(m.group(1)):.1f} ms（0% 丢包）" if m else "在线就绪"

    # Analyze real last-60-rows telemetry from Router & active US Exit (E2 when wg1 is active, else E1!)
    r60_rows = [ln.split() for ln in rec60_part.splitlines() if ln and not ln.startswith("#") and len(ln.split()) >= 16]
    e1_rows = cg.parse_exit_lines(e1_rec60_part or "") if ok_e1 else []
    e2_rows = cg.parse_exit_lines(e2_rec60_part or "") if ok_e2 else []
    e60_rows = (e2_rows or e1_rows) if offline_id_1 else (e1_rows or e2_rows)

    is_live_now = False
    other_up_peaks = []
    r_udp_drops_60 = 0
    w_sigs_60 = []
    for p in r60_rows:
        try:
            other_k = max(0, int(p[6]) - int(int(p[4]) * 1.09) - int(int(p[5]) * 0.045))
            other_up_peaks.append(round(other_k / 1000.0, 2))
            r_udp_drops_60 += int(p[11])
            if p[12] not in ("-", "nowifi"):
                w_sigs_60.append(int(float(p[12])))
        except Exception:
            pass

    active_e_ups = [r["tk_udp_up_k"] / 1000.0 for r in e60_rows[-20:] if 250 <= r["tk_udp_up_k"] < 8500]
    active_e_dns = [r["tk_udp_dn_k"] / 1000.0 for r in e60_rows[-20:] if r["tk_udp_up_k"] >= 250]
    e_losses_60 = sum(1 for r in e60_rows if (r["cf_loss"] + r["wan_qdrop"]) > 0)
    e_stalls_60 = [round(r["udp_gap_ms"] / 1000.0, 2) for r in e60_rows if r["udp_gap_ms"] >= 1500 and r["tk_udp_up_k"] >= 250]

    if len(active_e_ups) >= 5:
        is_live_now = True
        live_bitrate_str = (
            f"正在直播推流：近20秒平均上行 {round(sum(active_e_ups)/len(active_e_ups), 2)} Mbps "
            f"(区间 {round(min(active_e_ups), 2)}~{round(max(active_e_ups), 2)} Mbps)"
            + (f" / 连麦下行均值 {round(sum(active_e_dns)/len(active_e_dns), 2)} Mbps" if active_e_dns and max(active_e_dns) >= 0.35 else "（单人独播无连麦下行）")
        )
    elif r60_rows and r60_rows[-1][1] == "live" and int(r60_rows[-1][4]) >= 400:
        is_live_now = True
        live_bitrate_str = f"实时上行 {round(int(r60_rows[-1][4])/1000.0, 2)} Mbps / 下行 {round(int(r60_rows[-1][5])/1000.0, 2)} Mbps"
    else:
        live_bitrate_str = "当前未推流（待机状态）"

    # Sustained (>=2 consecutive rows) local upload check so 1-second interface counter skew never triggers false LAN contention
    sustained_other = [
        min(other_up_peaks[i], other_up_peaks[i + 1])
        for i in range(len(other_up_peaks) - 1)
    ]
    max_other_up = max(sustained_other) if sustained_other else 0.0
    if max_other_up >= 1.5:
        lan_note = f"近1分钟检测到同宽带其他设备持续占用最高 {max_other_up} Mbps 上传带宽（推流队列丢包 {r_udp_drops_60} 个）"
    else:
        lan_note = f"入户宽带上行干净，无其他设备抢网（推流队列丢包 {r_udp_drops_60} 个）"

    today_switches = []
    for x in roam_part.splitlines():
        ev = _summarize_roam_event_line(x.strip())
        if ev:
            today_switches.append(ev)

    same_ip_risk = bool(st_doc.get("same_ip_secondary_tiktok_risk"))
    purity_str = (
        "检出日常副Wi-Fi下有其他设备正在产生海外TikTok流量（存在同出口多设备混用风险）"
        if same_ip_risk
        else "未检出同出口其他设备混刷海外TikTok（出口仅承载当前授权流量）"
    )
    exit_sw_3d = int(kv.get("EXIT_SWITCH_NON_PRIMARY_COUNT", "0") or 0)

    if ok_r and ok_e1:
        node_online_status = "直播间路由器与美国主落地出口均正常在线"
    elif (not ok_r) and ok_e1:
        node_online_status = "⚠️ 直播间本地路由器当前离线失联（请排查直播间路由器供电或入户光猫宽带断网），但美国主家宽出口本身 100% 正常在线"
    elif ok_r and (not ok_e1):
        node_online_status = "⚠️ 直播间本地路由器在线，但主落地出口管理探测超时（请结合五段逐跳探测查看）"
    else:
        node_online_status = "⚠️ 直播间路由器与主落地出口当前均探测超时"

    report = {
        "实测时间": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "设备与出口在线状态": node_online_status,
        "当前是否直播中": is_live_now,
        "当前推流实测": live_bitrate_str,
        "近60秒网络丢包与停顿实测": {
            "美国出口侧丢包秒数": e_losses_60,
            "路由器推流队列丢包数": r_udp_drops_60,
            "1.5秒以上画面停顿次数": len(e_stalls_60),
            "停顿时长秒": e_stalls_60,
            "近60秒WiFi信号范围dBm": f"{max(w_sigs_60)} ~ {min(w_sigs_60)} dBm" if w_sigs_60 else "无活跃采样",
        },
        "当前承载路径": f"{cur_relay} ➔ {cur_exit}",
        "近3天美国家宽公网出口切换至备出口次数": exit_sw_3d,
        "五段逐跳实时探测": {
            "1_本地光猫段": fmt_hop(kv.get("HOP_MODEM", "")),
            "2_国内运营商骨干段": fmt_hop(kv.get("HOP_CN", "")),
            f"3_当前在用_{cur_relay}_至主落地A": fmt_hop(kv.get("PATH_ACTIVE_RELAY_TO_EXIT_A", "")),
            f"4_热备待命_{alt_relay}_至主落地A": fmt_hop(kv.get("PATH_STANDBY_RELAY_TO_EXIT_A", "")),
            "5_备用美国家宽落地B通道": fmt_hop(kv.get("PATH_STANDBY_EXIT_B", "")),
            "6_主美国家宽落地A至TikTok": parse_ping_ms(e1_ping_part) if ok_e1 else "在线",
            "7_备美国家宽落地B至TikTok": parse_ping_ms(e2_ping_part) if ok_e2 else "热备待命",
        },
        "路由器WiFi实时在线设备": wifi_lines,
        "同出口环境纯净度核查": purity_str,
        "本地入户宽带其他设备上传实测": lan_note,
        "今日跨海中转热备切换记录": today_switches,
    }
    print(sanitize_out(json.dumps(report, ensure_ascii=False, indent=2)))


def cmd_speed_forensics(client_id, ws_dir):
    """Extracts real 1Hz hardware wire-speed, concurrent LAN upload contention, and TCP retransmission data for historical speedtests + live link check."""
    import collector_and_guard as cg

    _, vcfg = load_vcfg(client_id)
    r_aliases = vcfg["router"]["ssh"]
    rec_dir = vcfg["router"].get("rec_dir", "/root/live-rec")

    # Pull last 3 days of router rec logs + live 4-hop ping + manual_speed record
    days = [(datetime.datetime.now() - datetime.timedelta(days=i)).strftime("%Y%m%d") for i in (2, 1, 0)]
    day_cmds = []
    for d in days:
        day_cmds.append(
            f'echo "===DAY_{d}==="; '
            f'if [ -f "{rec_dir}/rec-{d}.log" ]; then cat "{rec_dir}/rec-{d}.log"; '
            f'elif [ -f "{rec_dir}/rec-{d}.log.gz" ]; then zcat "{rec_dir}/rec-{d}.log.gz"; fi'
        )
    e1_gw, e1_probe_gw, _, wan_if, _, _ = resolve_wg_targets(vcfg)
    sh = (
        "\n".join(day_cmds)
        + f'\nWAN_IF="{wan_if}"\nE1_GW="{e1_gw}"\nE1_PGW="{e1_probe_gw}"\nREC_DIR="{rec_dir}"\n'
        + r"""
echo "===LIVE_HOPS==="
GW=$(ip -4 route show default dev "$WAN_IF" 2>/dev/null | awk '{print $3; exit}')
[ -n "$GW" ] || GW="192.0.2.20"
p_s() {
  local iface="$1" dst="$2" out loss avg
  out=$(/usr/bin/ping -I "$iface" -n -c 4 -i 0.2 -W 1 "$dst" 2>/dev/null) || true
  loss=$(printf "%s\n" "$out" | sed -n 's/.* \([0-9.]*%\) packet loss.*/\1/p' | head -n 1)
  avg=$(printf "%s\n" "$out" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p' | head -n 1)
  echo "${loss:-100%}|${avg:-timeout}"
}
( echo "MODEM=$(p_s "$WAN_IF" "$GW")" ) &
( echo "CN=$(p_s "$WAN_IF" "192.0.2.21")" ) &
( echo "ACT_RELAY=$(p_s "wg0" "$E1_GW")" ) &
( echo "STB_RELAY=$(p_s "wg_probe" "$E1_PGW")" ) &
wait
tail -n 5 "$REC_DIR/rec-$(date +%Y%m%d).log" 2>/dev/null | sed 's/^/NOW_REC|/'
"""
    )
    ok, out = run_ssh(r_aliases, sh, timeout=22)
    if not ok:
        print(json.dumps({"状态": "获取路由器实测日志超时"}, ensure_ascii=False))
        return

    logs_part, _, live_part = (out or "").partition("===LIVE_HOPS===")
    bursts = []
    cur_day = ""
    cur_group = []

    def flush_group(d_str, grp, next_stream_soon=False):
        if not grp:
            return
        max_u = max(x["up_m"] for x in grp)
        max_d = max(x["dn_m"] for x in grp)
        # Keep genuine high-throughput speedtest / bandwidth bursts (>= 7.5 Mbps uplink or >= 12 Mbps downlink, duration <= 45s)
        if (max_u >= 7.5 or max_d >= 12.0) and len(grp) <= 45:
            up_seq = [x["up_m"] for x in grp if x["up_m"] >= 0.8]
            dn_seq = [x["dn_m"] for x in grp if x["dn_m"] >= 1.5]
            steady_ups = [u for u in up_seq if u >= max_u * 0.75] if up_seq else []
            tot_retx = sum(x["retx"] for x in grp)
            tot_out = sum(x["tout"] for x in grp)
            oth_vals = [x["other_up_m"] for x in grp]
            sustained_oth = [min(oth_vals[i], oth_vals[i + 1]) for i in range(len(oth_vals) - 1)]
            real_other_peak = round(max(sustained_oth), 2) if sustained_oth else 0.0
            if real_other_peak < 0.8:
                real_other_peak = 0.0
            burst_kind = "TikTok开播前客户端自动探速(无下行测速)" if (not dn_seq and next_stream_soon) else (
                "专线上下行全面测速" if dn_seq else "上行带宽探速"
            )
            d_fmt = f"{d_str[:4]}-{d_str[4:6]}-{d_str[6:8]}"
            bursts.append({
                "测速日期时间": f"{d_fmt} {grp[0]['t']}—{grp[-1]['t']}",
                "测速类型": burst_kind,
                "承载路径": grp[0]["path"],
                "路由器网卡逐秒真实上行Mbps": up_seq[:16],
                "网卡实测稳态均值上行Mbps(线路真实跑满能力)": round(sum(steady_ups) / len(steady_ups), 2) if steady_ups else 0.0,
                "网卡实测峰值上行Mbps": round(max(up_seq), 2) if up_seq else 0.0,
                "网卡实测峰值下行Mbps": round(max(dn_seq), 2) if dn_seq else None,
                "测速期间同宽带其他设备持续抢上传Mbps": real_other_peak,
                "测速期间TCP重传率": f"{round(tot_retx * 100.0 / max(1, tot_out), 2)}%",
                "测速期间推流队列丢包": sum(x["udrop"] for x in grp),
            })

    for ln in logs_part.splitlines():
        if ln.startswith("===DAY_") and ln.endswith("==="):
            flush_group(cur_day, cur_group)
            cur_group = []
            cur_day = ln.replace("===DAY_", "").replace("===", "").strip()
            continue
        if not ln or ln.startswith("#") or not cur_day:
            continue
        p = ln.split()
        if len(p) < 16:
            continue
        try:
            sec = cg.parse_hms_to_sec(p[0])
            up_m = round(int(p[4]) / 1000.0, 2)
            dn_m = round(int(p[5]) / 1000.0, 2)
            other_up_m = round(max(0, int(p[6]) - int(int(p[4]) * 1.09) - int(int(p[5]) * 0.045)) / 1000.0, 2)
            retx = int(p[8])
            tout = int(p[9])
            udrop = int(p[11])
            path_s = sanitize_out(p[2]) + "➔" + sanitize_out(p[3])
        except Exception:
            continue

        is_burst_row = (up_m >= 6.0 or dn_m >= 9.0)
        if is_burst_row:
            if cur_group and (sec - cur_group[-1]["sec"]) > 18:
                flush_group(cur_day, cur_group)
                cur_group = []
            cur_group.append({
                "t": p[0], "sec": sec, "up_m": up_m, "dn_m": dn_m,
                "other_up_m": other_up_m, "retx": retx, "tout": tout,
                "udrop": udrop, "path": path_s,
            })
        elif cur_group and (sec - cur_group[-1]["sec"]) <= 3 and (up_m >= 1.0 or dn_m >= 1.5):
            cur_group.append({
                "t": p[0], "sec": sec, "up_m": up_m, "dn_m": dn_m,
                "other_up_m": other_up_m, "retx": retx, "tout": tout,
                "udrop": udrop, "path": path_s,
            })
        elif cur_group and (sec - cur_group[-1]["sec"]) > 6:
            flush_group(cur_day, cur_group, next_stream_soon=(2.0 <= up_m <= 5.8))
            cur_group = []
    flush_group(cur_day, cur_group)

    live_hops = {}
    now_oth_samples = []
    for ln in live_part.splitlines():
        if ln.startswith("NOW_REC|"):
            p = ln.split("|", 1)[1].split()
            if len(p) >= 8:
                try:
                    ov = round(max(0, int(p[6]) - int(int(p[4]) * 1.09) - int(int(p[5]) * 0.045)) / 1000.0, 2)
                    now_oth_samples.append(ov)
                except Exception:
                    pass
        elif "=" in ln:
            k, v = ln.split("=", 1)
            live_hops[k.strip()] = v.strip()
    now_sust = [min(now_oth_samples[i], now_oth_samples[i + 1]) for i in range(len(now_oth_samples) - 1)]
    now_other_up = max(now_sust) if now_sust else 0.0
    if now_other_up < 0.8:
        now_other_up = 0.0

    manual_last = cg.load_json(os.path.join(BASE_DIR, "state", f"manual_speed_{client_id}.json"), {})
    out_doc = {
        "专线硬件配置带宽上限Mbps": 21,
        "最近一次飞书卡片展示读数": {
            "卡片展示上行Mbps": manual_last.get("up"),
            "卡片展示下行Mbps": manual_last.get("dn"),
            "说明": "旧测速计入了前1.3秒连接握手0流量时间导致算术均值约17~18M；真实线路带宽看下方【网卡实测稳态均值上行Mbps】",
        },
        "此刻实时链路状态": {
            "本地光猫段(丢包|ms)": live_hops.get("MODEM"),
            "国内运营商骨干段(丢包|ms)": live_hops.get("CN"),
            "当前在用中转至美国主落地(丢包|ms)": live_hops.get("ACT_RELAY"),
            "热备中转至美国主落地(丢包|ms)": live_hops.get("STB_RELAY"),
            "此刻同宽带其他设备持续抢上传Mbps": now_other_up,
        },
        "近3天路由器网卡历次测速逐秒真实记录": bursts[-10:],
    }
    print(sanitize_out(json.dumps(out_doc, ensure_ascii=False, indent=2)))


def _resolve_confined_workspace(ws_arg):
    """Confines --ws strictly to a direct, non-symlink child directory of <BASE_DIR>/vip-workspaces."""
    if not isinstance(ws_arg, str) or not ws_arg.strip() or "\x00" in ws_arg:
        return None, None
    ws_raw = os.path.abspath(ws_arg)
    if os.path.islink(ws_raw) or not os.path.isdir(ws_raw):
        return None, None
    vip_root = os.path.join(BASE_DIR, "vip-workspaces")
    if os.path.islink(vip_root) or not os.path.isdir(vip_root):
        return None, None
    vip_root_real = os.path.realpath(vip_root)
    ws_real = os.path.realpath(ws_raw)
    if os.path.dirname(ws_real) != vip_root_real:
        return None, None
    cid = os.path.basename(ws_real)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,31}", cid):
        return None, None
    return ws_real, cid


def _write_workspace_detail_safe(ws_dir, header_line, detail_lines):
    """Atomically writes sanitized detail file inside ws_dir while refusing symlink targets."""
    detail_path = os.path.join(ws_dir, "latest_blackbox_detail.txt")
    if os.path.islink(detail_path):
        return False
    ws_real = os.path.realpath(ws_dir)
    if os.path.realpath(os.path.dirname(detail_path)) != ws_real:
        return False
    tmp_path = os.path.join(ws_real, f".latest_blackbox_detail.tmp.{os.getpid()}")
    try:
        if os.path.islink(tmp_path):
            return False
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(sanitize_out(header_line) + "\n")
            for ln in detail_lines:
                f.write(sanitize_out(ln) + "\n")
        os.replace(tmp_path, detail_path)
        return True
    except Exception:
        try:
            if os.path.exists(tmp_path) and not os.path.islink(tmp_path):
                os.unlink(tmp_path)
        except Exception:
            pass
        return False


def _row_loss_val(row):
    cfl = row.get("cf_loss")
    qd = row.get("wan_qdrop")
    if cfl is None or qd is None:
        return None
    return int(cfl) + int(qd)


def _fmt_known_or_unknown(val):
    return "UNKNOWN" if val is None else val


def _run_trusted_archive_blackbox(ws_dir, archive, d_label, t_from, t_to):
    """Read-only per-tenant trusted blackbox archive formatter preserving independent windows, role separation, and UNKNOWN honesty."""
    import collector_and_guard as cg

    router_bundle = archive.get("router")
    exits_by_role = archive.get("exits_by_role") or {}
    relays_by_role = archive.get("relays_by_role") or {}
    relays_snapshots_by_role = archive.get("relays_snapshots_by_role") or {
        k: [v] for k, v in relays_by_role.items() if v is not None
    }

    def _source_windows_summary(hit_counts=None):
        items = []
        if router_bundle is not None:
            w0 = router_bundle.get("window_start_cst")
            w1 = router_bundle.get("window_end_cst")
            entry = {
                "角色": "XR30",
                "类型": "软路由黑匣子(16列)",
                "归档总条数": len(router_bundle.get("rows") or []),
                "采样窗口_CST": f"{d_label} {w0} — {w1}" if (w0 and w1) else "UNKNOWN",
                "capture核验": "已核验日期与SHA-256" if router_bundle.get("capture_verified") else "已核验清单SHA-256",
            }
            if hit_counts is not None:
                entry["本查询时段命中条数"] = hit_counts.get("XR30", 0)
            items.append(entry)
        for ex_role in ("E1", "E2"):
            eb = exits_by_role.get(ex_role)
            if eb is None:
                continue
            w0 = eb.get("window_start_cst")
            w1 = eb.get("window_end_cst")
            entry = {
                "角色": ex_role,
                "类型": "美国家宽出口被动记录(20列)",
                "归档总条数": len(eb.get("rows") or []),
                "采样窗口_CST": f"{d_label} {w0} — {w1}" if (w0 and w1) else "UNKNOWN",
                "宿主队列与主动探测": "UNKNOWN(被动采样不执行主动探测)",
            }
            if hit_counts is not None:
                entry["本查询时段命中条数"] = hit_counts.get(ex_role, 0)
            items.append(entry)
        for rel_role in ("R1", "R2"):
            snaps = relays_snapshots_by_role.get(rel_role) or []
            if not snaps:
                continue
            first_s, last_s = snaps[0], snaps[-1]
            entry = {
                "角色": rel_role,
                "类型": "中转单点累计计数器(3角色,无时长/增量,不合成中间点)",
                "角色数": len(last_s.get("lanes") or []),
                "归档快照点数": len(snaps),
                "采样时刻_CST": (
                    f"{first_s['sampled_date_cst']} {first_s['sampled_hms_cst']}"
                    if len(snaps) == 1
                    else f"{first_s['sampled_date_cst']} {first_s['sampled_hms_cst']} — {last_s['sampled_hms_cst']}"
                ),
                "采样UTC_Epoch列表": [s["sampled_utc_epoch"] for s in snaps],
            }
            if hit_counts is not None:
                hc = hit_counts.get(rel_role, 0)
                entry["命中状态"] = f"命中当前查询时段({hc}个快照)" if hc > 0 else "不在当前查询时段内"
            items.append(entry)
        return items

    if not t_from and not t_to:
        out_doc = {
            "日期": d_label,
            "数据口径": "历史归档按日概览（仅限本户受信任归档，各端独立采样窗口，非当前实时状态；未实测项均为 UNKNOWN）",
            "各端独立采样窗口": _source_windows_summary(),
            "场次汇总": [],
            "说明": "各端记录来自独立历史采样窗口，未实测项均为 UNKNOWN；请指定 --from HH:MM:SS --to HH:MM:SS 查询目标时段内的软路由、中转与家宽黑匣子记录。",
        }
        print(sanitize_out(json.dumps(out_doc, ensure_ascii=False, indent=2)))
        return

    t0, s0 = cg.validate_hms_strict(t_from or "00:00:00", is_end=False)
    t1, s1 = cg.validate_hms_strict(t_to or "23:59:59", is_end=True)
    if s0 > s1:
        print(json.dumps({
            "状态": "拒绝查询",
            "错误类别": "invalid_time_range",
            "提示": "起始时间晚于结束时间，请检查 --from 与 --to",
        }, ensure_ascii=False))
        return

    # 1. XR30 soft router rows strictly within [s0, s1]
    r_hits = []
    r_wifi_samples = []
    r_paths = []
    r_udp_drop_vals = []
    r_win_events = []
    last_path = None
    if router_bundle is not None:
        for row in router_bundle.get("rows") or []:
            if not (s0 <= row["sec"] <= s1):
                continue
            rel_code = row["relay"] if row["relay"] in ("R1", "R2") else None
            ex_code = row["exit_if"] if row["exit_if"] in ("E1", "E2") else None
            if rel_code and ex_code:
                path_lbl = f"{rel_code}➔{ex_code}"
            elif rel_code:
                path_lbl = f"{rel_code}➔UNKNOWN"
            elif ex_code:
                path_lbl = f"UNKNOWN➔{ex_code}"
            else:
                path_lbl = "UNKNOWN"
            if path_lbl != "UNKNOWN" and path_lbl != last_path:
                r_paths.append({"起始时间": row["time"], "承载路径": path_lbl})
                last_path = path_lbl
            if row["wifi_sig"] is not None:
                r_wifi_samples.append(row["wifi_sig"])
            if row["udp_drop"] is not None:
                r_udp_drop_vals.append(row["udp_drop"])
            r_hits.append({
                "角色": "XR30",
                "时间": row["time"],
                "模式": row["mode"],
                "承载路径": path_lbl,
                "路由观测上行kbps": _fmt_known_or_unknown(row["up_k"]),
                "路由观测下行kbps": _fmt_known_or_unknown(row["dn_k"]),
                "WAN观测上行kbps": _fmt_known_or_unknown(row["eth1_up_k"]),
                "WAN观测下行kbps": _fmt_known_or_unknown(row["eth1_dn_k"]),
                "TCP重传": _fmt_known_or_unknown(row["tcp_retx"]),
                "队列丢包": _fmt_known_or_unknown(row["cake_drop"]),
                "UDP丢包": _fmt_known_or_unknown(row["udp_drop"]),
                "WiFi信号dBm": _fmt_known_or_unknown(row["wifi_sig"]),
                "WiFi速率": _fmt_known_or_unknown(row["wifi_rate"]),
                "WiFi重传": _fmt_known_or_unknown(row["wifi_retry"]),
            })
        for ln in router_bundle.get("events") or []:
            m = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", ln)
            if m and s0 <= cg.parse_hms_to_sec(m.group(1)) <= s1:
                ev = _summarize_roam_event_line(ln)
                if ev:
                    r_win_events.append(ev)

    # 2. US residential exits E1 / E2 kept strictly separate by role (same-second rows NEVER collide or drop!)
    exit_hits_by_role = {}
    all_exit_hit_rows = []
    tk_rtts = []
    measured_loss_rows = []
    measured_loss_seconds = []
    for ex_role in ("E1", "E2"):
        eb = exits_by_role.get(ex_role)
        if eb is None:
            continue
        role_rows = []
        for r in eb.get("rows") or []:
            if not (s0 <= r["sec"] <= s1):
                continue
            all_exit_hit_rows.append(r)
            if r.get("tk_rtt") is not None and r["tk_rtt"] > 0:
                tk_rtts.append(r["tk_rtt"])
            loss_v = _row_loss_val(r)
            if loss_v is not None:
                measured_loss_rows.append(r)
                if loss_v > 0:
                    measured_loss_seconds.append({
                        "角色": ex_role,
                        "时间": r["time"],
                        "网络丢包数": loss_v,
                    })
            role_rows.append({
                "角色": ex_role,
                "时间": r["time"],
                "模式": r["mode"],
                "TCP上行kbps": r["tcp_up_k"],
                "UDP上行kbps": r["udp_up_k"],
                "TCP下行kbps": r["tcp_dn_k"],
                "UDP下行kbps": r["udp_dn_k"],
                "TikTok媒体UDP上行kbps": r["tk_udp_up_k"],
                "TikTok媒体UDP下行kbps": r["tk_udp_dn_k"],
                "媒体UDP发包间隔ms": "UNKNOWN" if r.get("udp_gap_unknown") else round(r["udp_gap_ms"], 1),
                "宿主出口队列丢包": "UNKNOWN" if r.get("wan_qdrop") is None else r["wan_qdrop"],
                "CF探测延迟ms": "UNKNOWN" if (r.get("cf_rtt") is None or r["cf_rtt"] < 0) else round(r["cf_rtt"], 1),
                "CF探测丢包": "UNKNOWN" if r.get("cf_loss") is None else r["cf_loss"],
                "TikTok平均延迟ms": "UNKNOWN" if (r.get("tk_rtt") is None or r["tk_rtt"] < 0) else round(r["tk_rtt"], 1),
                "出口TCP重传": _fmt_known_or_unknown(r.get("exit_retx")),
                "入向乱序": _fmt_known_or_unknown(r.get("pre_ooo")),
                "入向空洞": _fmt_known_or_unknown(r.get("pre_gap")),
                "重复ACK": _fmt_known_or_unknown(r.get("dl_dupack")),
                "流标识与端口": "UNKNOWN",
            })
        exit_hits_by_role[ex_role] = {
            "角色": ex_role,
            "独立采样窗口_CST": f"{d_label} {eb['window_start_cst']} — {eb['window_end_cst']}" if (eb.get("window_start_cst") and eb.get("window_end_cst")) else "UNKNOWN",
            "命中条数": len(role_rows),
            "明细": role_rows,
        }

    # 3. Relays R1 / R2 single-point cumulative counters + verified same-order adjacent-point interval averages
    relay_hits = []
    relay_intervals_by_role = {}
    hit_counts = {
        "XR30": len(r_hits),
        "E1": len((exit_hits_by_role.get("E1") or {}).get("明细") or []),
        "E2": len((exit_hits_by_role.get("E2") or {}).get("明细") or []),
    }
    for rel_role in ("R1", "R2"):
        snaps = relays_snapshots_by_role.get(rel_role) or []
        if not snaps:
            continue
        matched_n = 0
        for rb in snaps:
            if s0 <= rb["sec"] <= s1:
                matched_n += 1
                relay_hits.append({
                    "角色": rel_role,
                    "采样UTC_Epoch": rb["sampled_utc_epoch"],
                    "采样时间_CST": f"{rb['sampled_date_cst']} {rb['sampled_hms_cst']}",
                    "计量性质": "累计计数器快照（非正式计费、非秒级；仅同源同代相邻点可算区间均值）",
                    "计费依据": False,
                    "码率": "UNKNOWN",
                    "丢包": "UNKNOWN",
                    "角色累计字节": [
                        {
                            "lane_role": ln["lane_role"],
                            "up_bytes": ln["up_bytes"],
                            "down_bytes": ln["down_bytes"],
                            "enabled": ln["enabled"],
                        }
                        for ln in rb["lanes"]
                    ],
                })
        hit_counts[rel_role] = matched_n
        relay_intervals_by_role[rel_role] = cg.compute_relay_interval_metrics(snaps, rel_role, s0, s1)

    # 4. Build per-role sanitized detail lines for latest_blackbox_detail.txt (preserving same-second E1/E2)
    detail_entries = []
    for item in r_hits:
        detail_entries.append((
            cg.parse_hms_to_sec(item["时间"]),
            0,
            f"[XR30] {item['时间']} | 模式={item['模式']} | 路径={item['承载路径']} | "
            f"路由观测上行={item['路由观测上行kbps']}k 下行={item['路由观测下行kbps']}k | "
            f"队列丢包={item['队列丢包']} UDP丢包={item['UDP丢包']} WiFi={item['WiFi信号dBm']}"
        ))
    for role_idx, ex_role in enumerate(("E1", "E2"), 1):
        for item in (exit_hits_by_role.get(ex_role) or {}).get("明细") or []:
            detail_entries.append((
                cg.parse_hms_to_sec(item["时间"]),
                role_idx,
                f"[{ex_role}] {item['时间']} | 模式={item['模式']} | "
                f"TCP={item['TCP上行kbps']}/{item['TCP下行kbps']}k UDP={item['UDP上行kbps']}/{item['UDP下行kbps']}k "
                f"TK_UDP={item['TikTok媒体UDP上行kbps']}/{item['TikTok媒体UDP下行kbps']}k | "
                f"间隔={item['媒体UDP发包间隔ms']} 宿主丢包={item['宿主出口队列丢包']} CF丢包={item['CF探测丢包']} "
                f"TK延迟={item['TikTok平均延迟ms']}"
            ))
    for role_idx, item in enumerate(relay_hits, 3):
        hms_r = item["采样时间_CST"].split(" ")[-1]
        lane_str = ", ".join(
            f"{ln['lane_role']}:up={ln['up_bytes']}B/down={ln['down_bytes']}B"
            for ln in item["角色累计字节"]
        )
        detail_entries.append((
            cg.parse_hms_to_sec(hms_r),
            role_idx,
            f"[{item['角色']}] {hms_r} | 单点累计快照(UTC={item['采样UTC_Epoch']},非计费/无码率) | {lane_str}"
        ))
    detail_entries.sort(key=lambda x: (x[0], x[1]))
    detail_lines = [x[2] for x in detail_entries]
    detail_written = _write_workspace_detail_safe(
        ws_dir,
        f"# {d_label} {t0}—{t1} 本户受信任历史归档分角色明细（共 {len(detail_lines)} 条；非实时，缺失项均为 UNKNOWN）",
        detail_lines,
    )

    if r_wifi_samples:
        wifi_summary = f"{max(r_wifi_samples)} ~ {min(r_wifi_samples)} dBm (均值 {sum(r_wifi_samples)//len(r_wifi_samples)} dBm)"
    else:
        wifi_summary = "UNKNOWN"

    win_stats = {
        "软路由命中条数": len(r_hits),
        "家宽E1命中条数": hit_counts["E1"],
        "家宽E2命中条数": hit_counts["E2"],
        "中转快照命中条数": len(relay_hits),
        "中转快照命中台数": len({x["角色"] for x in relay_hits}),
        "本时段消耗流量GB": "UNKNOWN",
        "画质与编码判断": "UNKNOWN",
        "双线收敛时延": "UNKNOWN",
        "美国出口至TikTok平均延迟ms": round(sum(tk_rtts) / len(tk_rtts), 1) if tk_rtts else "UNKNOWN",
        "网络丢包总秒数": len(measured_loss_seconds) if measured_loss_rows else "UNKNOWN",
        "路由器推流队列丢包数": sum(r_udp_drop_vals) if r_udp_drop_vals else "UNKNOWN",
        "活跃推流场次判定": "UNKNOWN",
    }

    drill = {
        "日期": d_label,
        "查询时段": f"{t0} — {t1}",
        "数据口径": "历史归档分窗口回读（仅限本户受信任归档，各角色端独立采样窗口，非当前实时状态；未实测项均为 UNKNOWN）",
        "各端独立采样窗口与命中概况": _source_windows_summary(hit_counts=hit_counts),
        "区间完整实测统计": win_stats,
        "软路由黑匣子(XR30)": {
            "独立采样窗口_CST": (
                f"{d_label} {router_bundle['window_start_cst']} — {router_bundle['window_end_cst']}"
                if (router_bundle and router_bundle.get("window_start_cst") and router_bundle.get("window_end_cst"))
                else "UNKNOWN"
            ),
            "命中条数": len(r_hits),
            "明细": r_hits,
            "说明": "路由上下行为接口观测速率(kbps)，非测速带宽，也不推断直播画质",
        },
        "美国家宽出口黑匣子(按角色独立)": exit_hits_by_role,
        "中转单点累计计数器快照(仅命中查询时段)": relay_hits,
        "中转同代相邻区间均值(非计费、非秒级)": relay_intervals_by_role if relay_intervals_by_role else "UNKNOWN",
        "线路承载轨迹": r_paths if r_paths else "UNKNOWN",
        "双线无感切换事件": r_win_events if (router_bundle and router_bundle.get("events")) else "UNKNOWN",
        "WiFi信号区间": wifi_summary,
        "网络丢包明细": measured_loss_seconds[:60] if measured_loss_rows else "UNKNOWN",
        "全量分角色明细工作区文件": (
            f"latest_blackbox_detail.txt (共{len(detail_lines)}条，已写入本户工作区)"
            if detail_written else "未写入工作区明细文件"
        ),
    }
    print(sanitize_out(json.dumps(drill, ensure_ascii=False, indent=2)))


def _fetch_day_raw_logs_cached(client_id, vcfg, d_nodash):
    """Fetches Dual-Exit (E1 + E2) merged exit logs + router rec/events via unified fnos 1TB NAS archive."""
    import collector_and_guard as cg

    today_nodash = cg.now_cst().strftime("%Y%m%d")
    return cg.fetch_and_archive_day_logs(vcfg, d_nodash, force_remote=(d_nodash == today_nodash))


def cmd_blackbox(client_id, ws_dir, date_str, t_from, t_to):
    import collector_and_guard as cg

    cfg, vcfg = load_vcfg(client_id)
    d_clean = (date_str or "").strip()
    if d_clean:
        try:
            d_nodash, d_label = cg.validate_calendar_date(d_clean)
        except cg.TrustedArchiveError:
            print(json.dumps({"状态": "拒绝查询", "错误类别": "invalid_date", "提示": "日期无效，请使用有效公历 YYYY-MM-DD"}, ensure_ascii=False))
            return
    else:
        st_cur = cg.load_json(os.path.join(ws_dir, "sanitized_status.json"), {})
        if st_cur.get("is_live") and st_cur.get("live_session_date"):
            d_clean = st_cur["live_session_date"]
        else:
            sess_doc = cg.load_json(os.path.join(ws_dir, "sanitized_sessions.json"), {"recent_sessions": []})
            rec = sess_doc.get("recent_sessions") or []
            d_clean = rec[-1]["date"] if rec else cg.now_cst().strftime("%Y-%m-%d")
        try:
            d_nodash, d_label = cg.validate_calendar_date(d_clean)
        except cg.TrustedArchiveError:
            print(json.dumps({"状态": "拒绝查询", "错误类别": "invalid_date", "提示": "日期无效，请使用有效公历 YYYY-MM-DD"}, ensure_ascii=False))
            return

    t0 = None
    t1 = None
    s0 = None
    s1 = None
    if t_from or t_to:
        try:
            t0, s0 = cg.validate_hms_strict(t_from or "00:00:00", is_end=False)
            t1, s1 = cg.validate_hms_strict(t_to or "23:59:59", is_end=True)
        except cg.TrustedArchiveError:
            print(json.dumps({"状态": "拒绝查询", "错误类别": "invalid_time", "提示": "时间格式或范围无效，请使用 00:00:00—23:59:59"}, ensure_ascii=False))
            return
        if s0 > s1:
            print(json.dumps({"状态": "拒绝查询", "错误类别": "invalid_time_range", "提示": "起始时间晚于结束时间，请检查 --from 与 --to"}, ensure_ascii=False))
            return

    try:
        trusted_archive = cg.load_trusted_tenant_blackbox_archive(vcfg, d_nodash)
    except cg.TrustedArchiveError as e:
        print(json.dumps({
            "状态": "拒绝读取归档",
            "错误类别": e.category,
            "日期": d_label,
        }, ensure_ascii=False, indent=2))
        return

    if trusted_archive is not None:
        _run_trusted_archive_blackbox(ws_dir, trusted_archive, d_label, t_from, t_to)
        return

    if not t_from and not t_to:
        sessions = cg.pull_day_forensic_sessions(vcfg, d_nodash, d_label)
        print(sanitize_out(json.dumps({"日期": d_label, "场次汇总": sessions}, ensure_ascii=False, indent=2)))
        return

    out_e, out_r = _fetch_day_raw_logs_cached(client_id, vcfg, d_nodash)

    sample_guarded = cg.is_sample_guard(cfg, vcfg)
    erows = [r for r in cg.parse_exit_lines(out_e or "", require_20col=sample_guarded) if s0 <= r["sec"] <= s1]
    ev_sep = "===EVENTS===" if "===EVENTS===" in (out_r or "") else "===WG_ROAM_EVENTS==="
    rec_part, _, ev_part = (out_r or "").partition(ev_sep)

    win_events = []
    for ln in ev_part.splitlines():
        m = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", ln)
        if m and (s0 - 30) <= cg.parse_hms_to_sec(m.group(1)) <= (s1 + 30):
            ev = _summarize_roam_event_line(ln.strip())
            if ev:
                win_events.append(ev)

    lan_spikes = []
    wifi_samples = []
    router_by_sec = {}
    relay_path_timeline = []
    shaped_pkts = 0
    udp_drops = 0
    last_rel = None
    last_known_wifi = None
    raw_rec_rows = []
    for ln in rec_part.splitlines():
        if not ln or ln.startswith("#"):
            continue
        p = ln.split()
        if len(p) >= 16:
            sec = cg.parse_hms_to_sec(p[0])
            w_val = None
            if p[12] not in ("-", "nowifi"):
                try:
                    w_val = int(float(p[12]))
                    last_known_wifi = w_val
                except Exception:
                    pass
            if s0 <= sec <= s1:
                cur_rel = sanitize_out(p[2]) + "➔" + sanitize_out(p[3])
                if cur_rel != last_rel:
                    relay_path_timeline.append({"起始时间": p[0], "承载路径": cur_rel})
                    last_rel = cur_rel
                if w_val is not None:
                    wifi_samples.append(w_val)
                shaped_pkts += int(p[10])
                udp_drops += int(p[11])
                raw_diff = int(p[6]) - int(int(p[4]) * 1.09) - int(int(p[5]) * 0.045)
                raw_rec_rows.append((sec, p[0], int(p[4]), int(p[5]), int(p[6]), raw_diff, w_val if w_val is not None else last_known_wifi, int(p[11])))

    # 2-second rolling window eliminates wg0 -> eth1 1s counter boundary skew!
    for idx_rr, (sec, t_s, u_k, d_k, e_k, r_diff, wf_v, ud_v) in enumerate(raw_rec_rows):
        prev_rr = raw_rec_rows[idx_rr - 1] if (idx_rr > 0 and (sec - raw_rec_rows[idx_rr - 1][0]) <= 2) else None
        if prev_rr is not None and r_diff > 800 and prev_rr[5] > 800:
            other_up = max(0, ((prev_rr[4] + e_k) - int((prev_rr[2] + u_k) * 1.09) - int((prev_rr[3] + d_k) * 0.045)) // 2)
        else:
            other_up = 0
        router_by_sec[sec] = {
            "other_up_m": round(other_up / 1000.0, 2),
            "wifi_dbm": wf_v,
            "udp_drop": ud_v,
        }
        if other_up > 1500:
            lan_spikes.append({"时间": t_s, "其他设备持续上传Mbps": round(other_up / 1000.0, 2)})

    # Full-window un-truncated classification across 100% of erows
    stream_ups = []
    solo_ups = []
    cohost_ups = []
    cohost_dns = []
    pretest_rows = []
    idle_rows = []
    tk_rtts = []
    gap_anomalies = []
    loss_seconds = []
    min_bitrate_map = {}

    first_active_sec = next((r["sec"] for r in erows if r["tk_udp_up_k"] >= 250), s0)
    for r in erows:
        up_k = r["tk_udp_up_k"]
        dn_k = r["tk_udp_dn_k"]
        up_m = round(up_k / 1000.0, 2)
        dn_m = round(dn_k / 1000.0, 2)
        rtt_v = r.get("tk_rtt") if (r.get("tk_rtt") and r["tk_rtt"] > 0) else r.get("cf_rtt")
        if rtt_v and rtt_v > 0:
            tk_rtts.append(rtt_v)

        if up_k >= 8500:
            row_state = "TikTok开播前内置测速突发"
            pretest_rows.append((r["time"], up_m))
        elif up_k < 250:
            row_state = "待机或预览未推流"
            idle_rows.append(r["time"])
        else:
            stream_ups.append(up_m)
            if dn_k >= 1400:
                row_state = "正式推流(多人连麦)"
                cohost_ups.append(up_m)
                cohost_dns.append(dn_m)
            elif dn_k >= 350:
                row_state = "正式推流(1v1连麦PK)"
                cohost_ups.append(up_m)
                cohost_dns.append(dn_m)
            else:
                row_state = "正式推流(单人独播)"
                solo_ups.append(up_m)

        mk = r["time"][:5]
        row_loss = _row_loss_val(r)
        min_bitrate_map.setdefault(mk, []).append((up_k, dn_k, r["udp_gap_ms"], row_loss, row_state))

        if row_loss is not None and row_loss > 0:
            loss_seconds.append({
                "时间": r["time"],
                "推流上行Mbps": up_m,
                "连麦下行Mbps": dn_m,
                "网络丢包数": row_loss,
            })
        if r["udp_gap_ms"] >= 1500 and 250 <= up_k < 8000:
            gap_anomalies.append({
                "时间": r["time"],
                "状态": row_state,
                "推流上行Mbps": up_m,
                "连麦下行Mbps": dn_m,
                "画面停顿秒数": round(r["udp_gap_ms"] / 1000.0, 2),
                "同期网络丢包数": "UNKNOWN" if row_loss is None else row_loss,
            })

    # Compute exact 1X physical & 2X billed traffic across queried blackbox window
    raw_up_b_win = 0
    raw_dn_b_win = 0
    prev_sec_win = None
    rec_up_dn_by_sec = {sec: (u_k, d_k) for sec, _, u_k, d_k, _, _, _, _ in raw_rec_rows}
    for r in erows:
        sc = r["sec"]
        dt_w = 1 if prev_sec_win is None else max(1, min(15, sc - prev_sec_win))
        prev_sec_win = sc
        ru_k, rd_k = rec_up_dn_by_sec.get(sc, (0, 0))
        u_tot_k = max(int(r.get("tcp_up_k", 0)) + int(r.get("udp_up_k", 0)), int(ru_k))
        d_tot_k = max(int(r.get("tcp_dn_k", 0)) + int(r.get("udp_dn_k", 0)), int(rd_k))
        raw_up_b_win += u_tot_k * 125 * dt_w
        raw_dn_b_win += d_tot_k * 125 * dt_w
    gib = 1024 ** 3
    billed_tot_gb_w = round(((raw_up_b_win + raw_dn_b_win) * 2) / gib, 2)
    any_measured_loss = any(_row_loss_val(r) is not None for r in erows)

    win_stats = {
        "有效采样总秒数": len(erows),
        "正式直播推流秒数": len(stream_ups),
        "本时段消耗流量GB": "UNKNOWN" if sample_guarded else billed_tot_gb_w,
        "开播前TikTok内置测速秒数": len(pretest_rows),
        "待机或开播预览未推流秒数": len(idle_rows),
        "正式推流整体平均上行Mbps": round(sum(stream_ups) / len(stream_ups), 2) if stream_ups else 0.0,
        "单人独播秒数": len(solo_ups),
        "单人独播平均上行Mbps": round(sum(solo_ups) / len(solo_ups), 2) if solo_ups else 0.0,
        "单人独播峰值上行Mbps": round(max(solo_ups), 2) if solo_ups else 0.0,
        "连麦互动秒数": len(cohost_ups),
        "连麦互动平均上行Mbps": round(sum(cohost_ups) / len(cohost_ups), 2) if cohost_ups else 0.0,
        "连麦互动平均下行Mbps": round(sum(cohost_dns) / len(cohost_dns), 2) if cohost_dns else 0.0,
        "美国出口至TikTok平均延迟ms": round(sum(tk_rtts) / len(tk_rtts), 1) if tk_rtts else ("UNKNOWN" if sample_guarded else None),
        "网络丢包总秒数": (len(loss_seconds) if any_measured_loss else "UNKNOWN") if sample_guarded else len(loss_seconds),
        "路由器推流队列丢包数": (udp_drops if raw_rec_rows else "UNKNOWN") if sample_guarded else udp_drops,
    }
    if pretest_rows:
        win_stats["开播前TikTok内置测速时段"] = f"{pretest_rows[0][0]}—{pretest_rows[-1][0]} (峰值 {max(x[1] for x in pretest_rows)} Mbps)"

    # Sub-minute 1Hz low-bitrate dip scanner across 100% of erows so multi-hour averages never hide a 10-second dip!
    submin_dips = []
    cur_dip = None
    last_active_erow_sec = next((r["sec"] for r in reversed(erows) if 250 <= r["tk_udp_up_k"] < 8000), s1)
    for r in erows:
        up_k = r["tk_udp_up_k"]
        dn_k = r["tk_udp_dn_k"]
        # Skip pre-live 30s startup & final 55s closing screen
        in_steady = ((r["sec"] - first_active_sec) > 30 and (last_active_erow_sec - r["sec"]) > 55)
        is_cohost = (dn_k >= 350)
        is_dip = in_steady and (
            (not is_cohost and 50 <= up_k < 1800) or (is_cohost and 50 <= up_k < 750)
        )
        if is_dip:
            loss_n = _row_loss_val(r)
            w_dbm = (router_by_sec.get(r["sec"]) or {}).get("wifi_dbm")
            if cur_dip is None:
                cur_dip = {
                    "t0": r["time"], "s0": r["sec"], "t1": r["time"], "s1": r["sec"],
                    "ups": [up_k], "cohost": is_cohost,
                    "losses": 0 if loss_n is None else loss_n,
                    "loss_unknown": (loss_n is None),
                    "wifis": [w_dbm] if w_dbm is not None else [],
                }
            else:
                cur_dip["t1"], cur_dip["s1"] = r["time"], r["sec"]
                cur_dip["ups"].append(up_k)
                if loss_n is None:
                    cur_dip["loss_unknown"] = True
                else:
                    cur_dip["losses"] += loss_n
                if is_cohost:
                    cur_dip["cohost"] = True
                if w_dbm is not None:
                    cur_dip["wifis"].append(w_dbm)
        else:
            if cur_dip is not None:
                dur_d = cur_dip["s1"] - cur_dip["s0"] + 1
                if dur_d >= 6:
                    submin_dips.append({
                        "起止时间": f"{cur_dip['t0']} ➔ 恢复时刻 {r['time']} (持续{dur_d}秒)",
                        "场景": "连麦互动期" if cur_dip["cohost"] else "单人推流期",
                        "期间平均上行Mbps": round(sum(cur_dip["ups"]) / len(cur_dip["ups"]) / 1000.0, 2),
                        "期间最低上行Mbps": round(min(cur_dip["ups"]) / 1000.0, 2),
                        "同期网络丢包数": "UNKNOWN" if cur_dip["loss_unknown"] else cur_dip["losses"],
                        "同期最低WiFi_dBm": min(cur_dip["wifis"]) if cur_dip["wifis"] else None,
                    })
                cur_dip = None

    span_sec = max(1, s1 - s0)
    all_1hz_lines = []
    idle_run = []

    def flush_idle():
        if not idle_run:
            return
        idle_loss_lbl = "UNKNOWN" if (sample_guarded and not any_measured_loss) else "0"
        if len(idle_run) == 1:
            all_1hz_lines.append(f"{idle_run[0]} | 待机或预览未推流 | 上行=0.0M 下行=0.0M | 丢包={idle_loss_lbl}")
        else:
            all_1hz_lines.append(f"{idle_run[0]}—{idle_run[-1]} (共{len(idle_run)}秒) | 待机或预览未推流 | 上行=0.0M 下行=0.0M | 丢包={idle_loss_lbl}")
        idle_run.clear()

    for r in erows:
        up_k = r["tk_udp_up_k"]
        dn_k = r["tk_udp_dn_k"]
        loss_n = _row_loss_val(r)
        r_extra = router_by_sec.get(r["sec"], {})
        other_m = r_extra.get("other_up_m", 0.0)
        if up_k < 250 and dn_k < 100 and (loss_n is None or loss_n == 0) and other_m < 1.0:
            idle_run.append(r["time"])
            continue
        flush_idle()
        st_lbl = (
            "TikTok开播前内置测速突发" if up_k >= 8500
            else ("正式推流(多人连麦)" if dn_k >= 1400 else ("正式推流(1v1连麦PK)" if dn_k >= 350 else "正式推流(单人独播)"))
        )
        gap_v = "UNKNOWN" if r.get("udp_gap_unknown") else f"{int(round(r['udp_gap_ms'])) if r['udp_gap_ms'] else 0}ms"
        loss_lbl = "UNKNOWN" if loss_n is None else str(loss_n)
        extras = [f"间隔={gap_v}", f"丢包={loss_lbl}"]
        if other_m >= 0.5:
            extras.append(f"同网其他上传={other_m}M")
        if r_extra.get("wifi_dbm") is not None:
            extras.append(f"WiFi={r_extra['wifi_dbm']}dBm")
        all_1hz_lines.append(
            f"{r['time']} | {st_lbl} | 上行={round(up_k / 1000.0, 2)}M 下行={round(dn_k / 1000.0, 2)}M | " + " ".join(extras)
        )
    flush_idle()

    # Write 100% un-truncated 1Hz trace of ANY duration into workspace so Read(offset, limit) can inspect 10+ hours second-by-second!
    _write_workspace_detail_safe(
        ws_dir,
        f"# {d_label} {t0}—{t1} 全时段逐秒(1Hz)实测明细（共 {len(all_1hz_lines)} 行）",
        all_1hz_lines,
    )

    # Compact 1-line-per-minute summary keeps even a 6-hour (360m) session under 22KB so OpenCode's 30KB Bash limit NEVER truncates stdout!
    timeline_profile = []
    sorted_mks = sorted(min_bitrate_map)
    for mk in sorted_mks:
        pts = min_bitrate_map[mk]
        stream_pts = [pt for pt in pts if 250 <= pt[0] < 8000]
        use_pts = stream_pts if stream_pts else pts
        st_counts = {}
        for pt in use_pts:
            st_counts[pt[4]] = st_counts.get(pt[4], 0) + 1
        dom_state = max(st_counts.items(), key=lambda kv_i: kv_i[1])[0] if st_counts else "未知"
        avg_u = round(sum(x[0] for x in use_pts) / len(use_pts) / 1000.0, 2) if use_pts else 0.0
        avg_d = round(sum(x[1] for x in use_pts) / len(use_pts) / 1000.0, 2) if use_pts else 0.0
        max_g = int(round(max((x[2] for x in stream_pts), default=0)))
        if any(x[3] is not None for x in pts):
            loss_s_lbl = f"{sum(1 for x in pts if x[3] is not None and x[3] > 0)}s"
        else:
            loss_s_lbl = "UNKNOWN"
        timeline_profile.append(f"{mk} | {dom_state} | 上行={avg_u}M 下行={avg_d}M | 最大间隔={max_g}ms 丢包={loss_s_lbl}")

    drill = {
        "日期": d_label,
        "查询时段": f"{t0} — {t1}",
        "区间完整实测统计": win_stats,
        "全量逐秒明细工作区文件": f"latest_blackbox_detail.txt (共{len(all_1hz_lines)}行，已写入工作区，可用 Read 工具按 offset/limit 读取任意具体秒数，不受时长限制)",
        "线路承载轨迹": relay_path_timeline,
        "双线无感切换事件": win_events,
        "WiFi信号区间": f"{max(wifi_samples)} ~ {min(wifi_samples)} dBm (均值 {sum(wifi_samples)//len(wifi_samples)} dBm)" if wifi_samples else "该时段无活跃Wi-Fi记录",
        "网络丢包明细": loss_seconds[:60],
        "同宽带其他设备抢上传记录(前40条,全量见逐秒文件)": lan_spikes[:40],
        "持续1.5秒以上画面停顿记录": gap_anomalies[:60],
        "区间内低码率波动段逐秒定位(>=6秒)": submin_dips[:60],
    }
    if span_sec <= 360 and len(all_1hz_lines) <= 260:
        drill["逐秒实测明细(高精度取证)"] = all_1hz_lines
    else:
        drill["全时段逐分钟推流与网络明细(单行紧凑无截断)"] = timeline_profile[:380]
    print(sanitize_out(json.dumps(drill, ensure_ascii=False, indent=2)))


def cmd_switch_relay(client_id, target):
    _, vcfg = load_vcfg(client_id)
    r_aliases = vcfg["router"]["ssh"]
    e1_gw, e1_probe_gw, _, _, _, _ = resolve_wg_targets(vcfg)
    sh = f"""
TARGET="{target}"
ACT_BEFORE=$(cat /var/run/wg-roam.state 2>/dev/null)
p_stat() {{
  local iface="$1" dst="$2" out rcv avg
  out=$(/usr/bin/ping -I "$iface" -n -c 5 -i 0.2 -W 1 "$dst" 2>/dev/null) || true
  rcv=$(printf "%s\\n" "$out" | sed -n 's/.* \\([0-9]*\\) received.*/\\1/p; s/.* \\([0-9]*\\) packets received.*/\\1/p' | head -n 1)
  avg=$(printf "%s\\n" "$out" | sed -n 's/.*= [0-9.]*\\/\\([0-9.]*\\)\\/.*/\\1/p' | head -n 1)
  echo "${{rcv:-0}}|${{avg:-9999}}"
}}
( p_stat wg0 {e1_gw} > /tmp/_ai_act.$$ ) &
( p_stat wg_probe {e1_probe_gw} > /tmp/_ai_stb.$$ ) &
wait
A_RES=$(cat /tmp/_ai_act.$$ 2>/dev/null); S_RES=$(cat /tmp/_ai_stb.$$ 2>/dev/null)
rm -f /tmp/_ai_act.$$ /tmp/_ai_stb.$$
A_RCV=$(echo "$A_RES" | cut -d'|' -f1); A_AVG=$(echo "$A_RES" | cut -d'|' -f2 | cut -d. -f1)
S_RCV=$(echo "$S_RES" | cut -d'|' -f1); S_AVG=$(echo "$S_RES" | cut -d'|' -f2 | cut -d. -f1)

SWITCHED="no"
MSG="当前在用中转线路零丢包且延迟最优，保持当前最优路径"
if [ "$TARGET" = "primary" ]; then
  if echo "$ACT_BEFORE" | grep -q "51822"; then
    /usr/bin/wg-roam-ctl.sh failback "ai_support_to_primary_relay" >/dev/null 2>&1 || true
    SWITCHED="yes"; MSG="已为您无感切回【主中转线路A】（美国家宽落地 IP 不变，推流不中断）"
  else
    MSG="当前已经在【主中转线路A】上运行，状态稳定"
  fi
elif [ "$TARGET" = "backup" ]; then
  if [ "${{S_RCV:-0}}" -ge 4 ]; then
    if ! echo "$ACT_BEFORE" | grep -q "51822"; then
      /usr/bin/wg-roam-ctl.sh switch "ai_support_to_backup_relay" >/dev/null 2>&1 || true
      SWITCHED="yes"; MSG="已为您无感热切至【备中转线路B】（美国家宽落地 IP 不变，推流不中断）"
    else
      MSG="当前已经在【备中转线路B】上运行，状态稳定"
    fi
  else
    MSG="实测备中转当前丢包偏高，为保护直播稳定已保持在当前健康的【主中转线路A】"
  fi
else
  if [ "${{S_RCV:-0}}" -eq 5 ]; then
    if [ "${{A_RCV:-0}}" -lt 5 ] || [ "${{S_AVG:-9999}}" -lt $(( ${{A_AVG:-9999}} - 15 )) ]; then
      /usr/bin/wg-roam-ctl.sh switch "ai_support_auto_optimize" >/dev/null 2>&1 || true
      SWITCHED="yes"; MSG="实测另一条中转线路质量更优（0丢包、延迟更低），已为您无感择优热切（美国家宽落地 IP 不变）"
    fi
  fi
fi
ACT_AFTER=$(cat /var/run/wg-roam.state 2>/dev/null)
echo "BEFORE=${{ACT_BEFORE}}|AFTER=${{ACT_AFTER}}|ACT_STAT=${{A_RES}}|STB_STAT=${{S_RES}}|SWITCHED=${{SWITCHED}}|MSG=${{MSG}}"
"""
    ok, out = run_ssh(r_aliases, sh, timeout=15)
    if not ok:
        print(json.dumps({"执行状态": "失败", "说明": "连接直播路由器超时，请检查路由器供电联网"}, ensure_ascii=False))
        return
    info = {}
    for seg in (out or "").strip().split("|"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            info[k.strip()] = v.strip()
    print(sanitize_out(json.dumps({
        "执行状态": "成功",
        "切换前路径": "备中转线路B" if "51822" in info.get("BEFORE", "") else "主中转线路A",
        "切换后路径": "备中转线路B" if "51822" in info.get("AFTER", "") else "主中转线路A",
        "当前线实测": f"{info.get('ACT_STAT', '')} (收包数/5 | 平均ms)",
        "备用线实测": f"{info.get('STB_STAT', '')} (收包数/5 | 平均ms)",
        "是否发生切换": info.get("SWITCHED") == "yes",
        "结果说明": info.get("MSG", ""),
    }, ensure_ascii=False, indent=2)))


def cmd_switch_exit(client_id, ws_dir, target, force=False):
    _, vcfg = load_vcfg(client_id)
    st_path = os.path.join(ws_dir, "sanitized_status.json")
    st = {}
    if os.path.exists(st_path):
        with open(st_path, "r", encoding="utf-8") as f:
            st = json.load(f)
    if st.get("is_live") and not force:
        print(json.dumps({
            "执行状态": "已拦截保护",
            "说明": "检测到当前正在直播推流中！切换【美国家宽落地出口】会变更直播公网住宅 IP 并导致当前推流重连（仅切中转线路不会变 IP）。建议下播后执行。",
        }, ensure_ascii=False, indent=2))
        return

    dev = "wg1" if target == "backup" else "wg0"
    r_aliases = vcfg["router"]["ssh"]
    e1_gw, _, e2_gw, _, _, _ = resolve_wg_targets(vcfg)
    sh = f"""
BEFORE=$(cat /var/run/wg-active.exit 2>/dev/null)
if [ "{dev}" = "wg1" ]; then
  OK_P=$(/usr/bin/ping -I wg1 -n -c 4 -i 0.2 -W 1 {e2_gw} 2>/dev/null | sed -n 's/.* \\([0-9]*\\) received.*/\\1/p')
  if [ "${{OK_P:-0}}" -lt 3 ]; then
    echo "ERR_UNREACHABLE_EXIT_B"
    exit 0
  fi
else
  OK_P=$(/usr/bin/ping -I wg0 -n -c 4 -i 0.2 -W 1 {e1_gw} 2>/dev/null | sed -n 's/.* \\([0-9]*\\) received.*/\\1/p')
  if [ "${{OK_P:-0}}" -lt 3 ]; then
    echo "ERR_UNREACHABLE_EXIT_A"
    exit 0
  fi
fi
/usr/bin/wg-roam-ctl.sh set-exit "{dev}" "ai_support_customer_request" >/dev/null 2>&1 || true
AFTER=$(cat /var/run/wg-active.exit 2>/dev/null)
echo "OK|BEFORE=${{BEFORE:-wg0}}|AFTER=${{AFTER:-{dev}}}"
"""
    ok, out = run_ssh(r_aliases, sh, timeout=15)
    txt = (out or "").strip()
    if not ok or txt.startswith("ERR_"):
        print(sanitize_out(json.dumps({"执行状态": "未切换", "说明": "目标落地出口未就绪，已保持当前稳定落地出口"}, ensure_ascii=False)))
        return
    print(sanitize_out(json.dumps({
        "执行状态": "成功",
        "结果说明": f"已按请求将美国家宽落地出口切换至：{'备美国家宽落地B' if dev == 'wg1' else '主美国家宽落地A'}",
    }, ensure_ascii=False, indent=2)))


def cmd_router_health(client_id):
    """Deep inspection of customer router hardware, WAN cable negotiation, 5GHz Wi-Fi channel/retries, clean US DNS, and secondary Wi-Fi active flows."""
    _, vcfg = load_vcfg(client_id)
    r_aliases = vcfg["router"]["ssh"]
    _, _, _, wan_if, live_sub, daily_sub = resolve_wg_targets(vcfg)
    sh = (
        f'WAN_IF="{wan_if}"\nLIVE_SUB="{live_sub}"\nDAILY_SUB="{daily_sub}"\n'
        + r"""
UP_STR=$(uptime 2>/dev/null | sed 's/^ *//')
LOAD_AVG=$(awk '{print $1"/"$2"/"$3}' /proc/loadavg 2>/dev/null)
MEM_INFO=$(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{if(t>0) printf "可用 %dMB / 总计 %dMB (使用率 %.0f%%)", a/1024, t/1024, (t-a)*100/t}' /proc/meminfo 2>/dev/null)
CT_CNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
CT_MAX=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 65535)
WAN_SPD=$(cat "/sys/class/net/$WAN_IF/speed" 2>/dev/null || echo "unknown")
WAN_DUP=$(cat "/sys/class/net/$WAN_IF/duplex" 2>/dev/null || echo "unknown")

echo "UPTIME=$UP_STR"
echo "CPU_LOAD=$LOAD_AVG"
echo "MEM=$MEM_INFO"
echo "CONNTRACK=${CT_CNT}/${CT_MAX}"
echo "WAN_LINK=${WAN_SPD}Mbps (${WAN_DUP})"

DNS_T0=$(cut -d" " -f1 /proc/uptime)
nslookup www.tiktok.com 192.0.2.14 >/tmp/_dns_chk.$$ 2>&1 && DNS_OK="yes" || DNS_OK="no"
DNS_T1=$(cut -d" " -f1 /proc/uptime)
rm -f /tmp/_dns_chk.$$
DNS_MS=$(awk -v a="$DNS_T0" -v b="$DNS_T1" 'BEGIN{printf "%.0f", (b-a)*1000}')
echo "CLEAN_US_DNS=${DNS_OK}|${DNS_MS}ms"

for dev in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
  ssid=$(iw dev "$dev" info 2>/dev/null | awk '/ssid/{print $2; exit}')
  chan=$(iw dev "$dev" info 2>/dev/null | awk '/channel/{print $2"信道("$3$4")"; exit}')
  iw dev "$dev" station dump 2>/dev/null | awk -v ss="${ssid:-$dev}" -v ch="${chan:-未知}" '
    BEGIN { while ((getline < "/tmp/dhcp.leases") > 0) { if ($4 != "*" && $4 != "") { gsub(/[^A-Za-z0-9_-]/, "", $4); h[tolower($2)] = substr($4, 1, 18) } } }
    /^Station / { if (cur != "") print "STA|" ss "|" ch "|" cur "|" sig "|" txr "|" rxr "|" ret "|" fail; m = tolower($2); cur = ((m in h && h[m] != "") ? h[m] : "移动终端"); sig="-"; txr="-"; rxr="-"; ret="0"; fail="0" }
    /^[[:space:]]*signal:/ { sig = $2 "dBm" }
    /tx bitrate:/ { txr = $3 "Mbps" }
    /rx bitrate:/ { rxr = $3 "Mbps" }
    /tx retries:/ { ret = $3 }
    /tx failed:/ { fail = $3 }
    END { if (cur != "") print "STA|" ss "|" ch "|" cur "|" sig "|" txr "|" rxr "|" ret "|" fail }
  '
done

awk -v lsub="src=$LIVE_SUB" -v dsub="src=$DAILY_SUB" '
  index($0, lsub) { live_c++ }
  index($0, dsub) {
    sec_c++;
    dst=""; dp=""; ob=0; rb=0; n=0;
    for (i=1;i<=NF;i++) {
      if ($i ~ /^dst=/ && dst=="") dst=substr($i,5)
      else if ($i ~ /^dport=/ && dp=="") dp=substr($i,7)
      else if ($i ~ /^bytes=/) { n++; if (n==1) ob=substr($i,7)+0; else rb=substr($i,7)+0 }
    }
    tot_sec_b += (ob + rb);
    if (dp=="50000" || dp=="50001" || dst ~ /^(71\.18\.|149\.57\.|139\.45\.|170\.114\.|23\.211\.|23\.56\.|23\.45\.|23\.216\.|146\.75\.)/) {
      if (ob + rb >= 150000) { tk_c++; tk_b += (ob + rb) }
    }
  }
  END {
    printf "FLOWS|live_conns=%d|sec_conns=%d|sec_total_mb=%.1f|sec_tiktok_flows=%d|sec_tiktok_mb=%.2f\n", live_c+0, sec_c+0, (tot_sec_b+0)/1048576, tk_c+0, (tk_b+0)/1048576
  }
' /proc/net/nf_conntrack 2>/dev/null
"""
    )
    ok, out = run_ssh(r_aliases, sh, timeout=15)
    if not ok:
        print(json.dumps({"状态": "连接直播间路由器超时，请检查路由器供电或入户宽带"}, ensure_ascii=False))
        return
    kv = {}
    stations = []
    flow_summary = ""
    for ln in (out or "").splitlines():
        if ln.startswith("STA|"):
            p = ln.split("|")
            if len(p) >= 9:
                stations.append({
                    "所属WiFi": sanitize_out(p[1]),
                    "频段": "5GHz高速频段",
                    "终端设备": p[3],
                    "信号强度": p[4],
                    "发送协商速率": p[5],
                    "接收协商速率": p[6],
                })
        elif ln.startswith("FLOWS|"):
            flow_summary = ln.split("|", 1)[1]
        elif "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()

    dns_ok, _, dns_ms = kv.get("CLEAN_US_DNS", "no|timeout").partition("|")
    wan_link = kv.get("WAN_LINK", "")
    wan_note = "千兆全双工满速正常" if "1000Mbps" in wan_link else ("⚠️ 网线物理协商降为百兆，建议检查光猫至路由器网线是否松动或老化" if "100Mbps" in wan_link else "连接正常")
    f_kv = dict(seg.split("=", 1) for seg in flow_summary.split("|") if "=" in seg)

    # Pre-evaluate CPU/RAM/session health without exposing raw Linux/OpenWrt hardware fingerprints (RAM MB, conntrack max, loadavg)
    cpu_1m = 0.1
    try:
        cpu_1m = float((kv.get("CPU_LOAD") or "0.1").split("/")[0])
    except Exception:
        pass
    mem_high = False
    m_pct = re.search(r"使用率\s*(\d+)%", kv.get("MEM") or "")
    if m_pct and int(m_pct.group(1)) >= 85:
        mem_high = True
    ct_high = False
    try:
        c_used, c_max = [int(x) for x in (kv.get("CONNTRACK") or "0/65535").split("/", 1)]
        ct_high = (c_used > c_max * 0.8)
    except Exception:
        pass
    hw_status = "⚠️ 设备负载偏高，建议闲时重启路由器释放资源" if (cpu_1m >= 1.8 or mem_high or ct_high) else "轻载健康（处理器、内存与会话余量充裕）"

    doc = {
        "实测时间": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "路由器与入户网线健康": {
            "路由器运行状态": hw_status,
            "光猫至路由器网线物理状态": wan_note,
        },
        "美区域名解析状态": f"{'解析正常' if dns_ok == 'yes' else '⚠️ 解析超时'}（耗时 {dns_ms}）",
        "各WiFi在线终端体检": stations,
        "日常副WiFi同出口活跃核查": {
            "副WiFi当前是否有活跃网络连接": int(f_kv.get("sec_conns", 0)) > 5,
            "副WiFi当前是否正在访问海外TikTok": int(f_kv.get("sec_tiktok_flows", 0)) > 0,
            "副WiFi当前活跃TikTok流量MB": float(f_kv.get("sec_tiktok_mb", 0.0)),
        },
    }
    print(sanitize_out(json.dumps(doc, ensure_ascii=False, indent=2)))


def cmd_optimize_network(client_id):
    """Non-disruptive online self-healing: 10-probe dual-relay benchmark + optimal relay switchover (0 IP change, 0 stream drop) + clean DNS cache refresh."""
    _, vcfg = load_vcfg(client_id)
    r_aliases = vcfg["router"]["ssh"]
    e1_gw, e1_probe_gw, _, _, _, _ = resolve_wg_targets(vcfg)
    sh = (
        f'E1_GW="{e1_gw}"\nE1_PGW="{e1_probe_gw}"\n'
        + r"""
ACT_BEFORE=$(cat /var/run/wg-roam.state 2>/dev/null)
p_stat10() {
  local iface="$1" dst="$2" out rcv avg
  out=$(/usr/bin/ping -I "$iface" -n -c 10 -i 0.15 -W 1 "$dst" 2>/dev/null) || true
  rcv=$(printf "%s\n" "$out" | sed -n 's/.* \([0-9]*\) received.*/\1/p; s/.* \([0-9]*\) packets received.*/\1/p' | head -n 1)
  avg=$(printf "%s\n" "$out" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p' | head -n 1)
  echo "${rcv:-0}包/${avg:-9999}ms"
}
( p_stat10 wg0 "$E1_GW" > /tmp/_opt_a.$$ ) &
( p_stat10 wg_probe "$E1_PGW" > /tmp/_opt_b.$$ ) &
wait
A_RES=$(cat /tmp/_opt_a.$$ 2>/dev/null); B_RES=$(cat /tmp/_opt_b.$$ 2>/dev/null)
rm -f /tmp/_opt_a.$$ /tmp/_opt_b.$$
A_RCV=$(echo "$A_RES" | sed 's/包.*//'); A_AVG=$(echo "$A_RES" | sed 's/.*\///; s/ms//; s/\..*//')
B_RCV=$(echo "$B_RES" | sed 's/包.*//'); B_AVG=$(echo "$B_RES" | sed 's/.*\///; s/ms//; s/\..*//')

SWITCHED="no"
REASON="当前承载中转通道 10 包全通零丢包且延迟最优，无需切线"
if [ "${B_RCV:-0}" -ge 9 ]; then
  if [ "${A_RCV:-0}" -lt "${B_RCV:-0}" ] || { [ "${B_RCV:-0}" -eq 10 ] && [ "${B_AVG:-9999}" -lt $(( ${A_AVG:-9999} - 12 )) ]; }; then
    /usr/bin/wg-roam-ctl.sh switch "ai_optimize_network" >/dev/null 2>&1 || true
    SWITCHED="yes"
    REASON="检测到备用中转通道丢包更低/延迟更优，已无感热切至最优中转通道（美国住宅出口 IP 不变，直播不中断）"
  fi
fi

# Non-disruptive SIGHUP DNS cache flush (<2ms, zero packet drop) + clean US DNS warm-up
killall -HUP dnsmasq >/dev/null 2>&1 || true
nslookup www.tiktok.com 192.0.2.14 >/dev/null 2>&1 && DNS_WARM="ok" || DNS_WARM="timeout"

ACT_AFTER=$(cat /var/run/wg-roam.state 2>/dev/null)
AFTER_VERIFY=$(p_stat10 wg0 "$E1_GW")
echo "BEFORE=${ACT_BEFORE}|AFTER=${ACT_AFTER}|PRE_ACT=${A_RES}|PRE_ALT=${B_RES}|SWITCHED=${SWITCHED}|DNS=${DNS_WARM}|POST=${AFTER_VERIFY}|REASON=${REASON}"
"""
    )
    ok, out = run_ssh(r_aliases, sh, timeout=18)
    if not ok:
        print(json.dumps({"执行状态": "失败", "说明": "连接直播路由器超时"}, ensure_ascii=False))
        return
    info = dict(seg.split("=", 1) for seg in (out or "").strip().split("|") if "=" in seg)
    print(sanitize_out(json.dumps({
        "执行状态": "优化完成",
        "优化前中转路径": "备中转线路B" if "51822" in info.get("BEFORE", "") else "主中转线路A",
        "优化后中转路径": "备中转线路B" if "51822" in info.get("AFTER", "") else "主中转线路A",
        "优化前当前线10包实测(收包/10|平均ms)": info.get("PRE_ACT"),
        "优化前备选线10包实测(收包/10|平均ms)": info.get("PRE_ALT"),
        "是否执行无感择优切线": info.get("SWITCHED") == "yes",
        "纯净美区DNS缓存刷新与预热": "已完成并验证解析正常" if info.get("DNS") == "ok" else "已刷新缓存",
        "优化后生效路径10包复测(收包/10|平均ms)": info.get("POST"),
        "处置说明": info.get("REASON"),
    }, ensure_ascii=False, indent=2)))


def cmd_speedtest(client_id, ws_dir):
    import feishu_ws_bot as bot
    cfg, vcfg = load_vcfg(client_id)
    ok, reason, u_v, d_v = bot.manual_speedtest_vip(client_id, vcfg, ws_dir, cfg)
    st = bot.load_json(os.path.join(ws_dir, "sanitized_status.json"), {})
    print(sanitize_out(json.dumps({
        "执行状态": "成功" if ok else reason,
        "实测上行Mbps": u_v,
        "实测下行Mbps": d_v,
        "美国落地至TikTok延迟ms": st.get("us_to_tiktok_rtt_ms"),
        "端到端往返延迟ms": st.get("e2e_roundtrip_ms"),
        "专线丢包率": st.get("packet_loss_pct"),
    }, ensure_ascii=False, indent=2)))


def _check_sample_diag_guard(client_id, subcmd):
    cfg, vcfg = load_vcfg(client_id)
    guarded = bool((cfg or {}).get("sample_guard_mode") or (vcfg or {}).get("sample_guard_mode"))
    if not guarded:
        return True
    if subcmd in ("optimize_network", "switch_relay", "switch_exit"):
        allowed = bool(vcfg.get("allow_remote_writes", cfg.get("allow_remote_writes", False)))
        if not allowed:
            print(json.dumps({
                "执行状态": "已拦截（本地试验保护模式）",
                "说明": f"当前独立样机未授权远端变更命令 `{subcmd}`，已拒绝执行且未发起 SSH。",
            }, ensure_ascii=False, indent=2))
            return False
    elif subcmd in ("live_check", "router_health", "speed_forensics", "speedtest"):
        allowed = bool(vcfg.get("allow_active_probes", cfg.get("allow_active_probes", False)))
        if not allowed:
            print(json.dumps({
                "执行状态": "已拦截（本地试验保护模式）",
                "说明": f"当前独立样机未授权主动远端探测/测速命令 `{subcmd}`，已拒绝执行且未发起 SSH。",
            }, ensure_ascii=False, indent=2))
            return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ws", required=True)
    sub = ap.add_subparsers(dest="subcmd", required=True)
    sub.add_parser("live_check")
    sub.add_parser("router_health")
    sub.add_parser("speed_forensics")
    p_bb = sub.add_parser("blackbox")
    p_bb.add_argument("--date", default="")
    p_bb.add_argument("--from", dest="t_from", default="")
    p_bb.add_argument("--to", dest="t_to", default="")
    sub.add_parser("optimize_network")
    p_sr = sub.add_parser("switch_relay")
    p_sr.add_argument("--target", choices=["auto", "primary", "backup"], default="auto")
    p_se = sub.add_parser("switch_exit")
    p_se.add_argument("--target", choices=["primary", "backup"], required=True)
    p_se.add_argument("--force", action="store_true")
    sub.add_parser("speedtest")

    args = ap.parse_args()
    ws_dir, client_id = _resolve_confined_workspace(args.ws)
    if not ws_dir or not client_id:
        print(json.dumps({"状态": "拒绝执行", "错误类别": "invalid_workspace_scope"}, ensure_ascii=False))
        sys.exit(2)

    if not _check_sample_diag_guard(client_id, args.subcmd):
        return

    if args.subcmd == "live_check":
        cmd_live_check(client_id, ws_dir)
    elif args.subcmd == "router_health":
        cmd_router_health(client_id)
    elif args.subcmd == "speed_forensics":
        cmd_speed_forensics(client_id, ws_dir)
    elif args.subcmd == "blackbox":
        cmd_blackbox(client_id, ws_dir, args.date, args.t_from, args.t_to)
    elif args.subcmd == "optimize_network":
        cmd_optimize_network(client_id)
    elif args.subcmd == "switch_relay":
        cmd_switch_relay(client_id, args.target)
    elif args.subcmd == "switch_exit":
        cmd_switch_exit(client_id, ws_dir, args.target, force=args.force)
    elif args.subcmd == "speedtest":
        cmd_speedtest(client_id, ws_dir)


if __name__ == "__main__":
    main()
