#!/usr/bin/env python3
"""
exit-rec v2.1: Multi-tenant passive read-only forensics recorder on US Exit nodes (E1/E2/...).
Zero packets sent to TikTok; zero firewall/tunnel changes.
Outputs:
  1. Backward-compatible aggregate log: /var/log/exit-rec/exit-YYYYMMDD.log (CST+8)
  2. Per-client isolated 1Hz/10s log:  /var/log/exit-rec/client-<IP>-YYYYMMDD.log (CST+8)
     Automatically tracks all /30 customer live tunnels (10.99.x.<8n+2>: .2, .10, .18, .26...)
     while excluding all /30 exit gateways (%4==1), wg_probe peers (%8==6), and internal DNS (10.99.255.53).
"""
import collections
import glob
import gzip
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime, timezone, timedelta

CST = timezone(timedelta(hours=8))
LOG_DIR = "/var/log/exit-rec"
WG_IF = "wg0"
LIVE_KBPS = 400
HOLD_S = 120
CAP_MB = 300
KEEP_DAYS = 30

STATIC_EXCLUDED_IPS = {
    "10.99.0.1", "10.99.0.5", "10.99.0.6",
    "10.99.1.1",
    "10.99.2.1", "10.99.2.5",
    "10.99.255.53",
}


def is_excluded_wg_ip(ip_str):
    if ip_str in STATIC_EXCLUDED_IPS or not ip_str.startswith("10.99."):
        return True
    parts = ip_str.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return True
    o2, o3 = int(parts[2]), int(parts[3])
    if o2 == 255 or o3 in (0, 1, 255):
        return True
    # Any /30 client address has (o3 % 4) == 2 (.2, .6, .10, .14, .18...); gateways/network/broadcast have %4 in (0, 1, 3)
    if (o3 % 4) != 2:
        return True
    return False


os.makedirs(LOG_DIR, exist_ok=True)


def detect_wan_if():
    for cand in ("eth0", "ens17", "ens3", "enp1s0"):
        if os.path.exists(f"/sys/class/net/{cand}/statistics/tx_bytes"):
            return cand
    try:
        r = subprocess.run(["/usr/sbin/ip", "route", "show", "default"], capture_output=True, text=True, timeout=1.5)
        m = re.search(r"\bdev\s+(\S+)", r.stdout)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "eth0"


WAN_IF = detect_wan_if()

cf_lock = threading.Lock()
cf_last_rtt = -1.0
cf_loss_cnt = 0


def cf_probe_loop():
    global cf_last_rtt, cf_loss_cnt
    while True:
        try:
            r = subprocess.run(
                ["/usr/bin/ping", "-n", "-c", "1", "-W", "1", "1.1.1.1"],
                capture_output=True, text=True, timeout=2.5,
            )
            m = re.search(r"time=([0-9.]+)", r.stdout)
            with cf_lock:
                if m:
                    cf_last_rtt = float(m.group(1))
                else:
                    cf_last_rtt = -1.0
                    cf_loss_cnt += 1
        except Exception:
            with cf_lock:
                cf_last_rtt = -1.0
                cf_loss_cnt += 1
        time.sleep(2.0)


def discover_wg_clients():
    """Discover configured /32 customer traffic peers on wg0 (excluding gateways & wg_probe peers)."""
    found = {}
    try:
        r = subprocess.run(
            ["/usr/bin/wg", "show", WG_IF, "allowed-ips"],
            capture_output=True, text=True, timeout=1.5,
        )
        for line in r.stdout.splitlines():
            parts = line.split()
            for tok in parts[1:]:
                ip_str = tok.split("/")[0].strip()
                if not is_excluded_wg_ip(ip_str):
                    try:
                        found[socket.inet_aton(ip_str)] = ip_str
                    except Exception:
                        pass
    except Exception:
        pass
    return found


def read_net_bytes(ifname):
    try:
        with open(f"/sys/class/net/{ifname}/statistics/tx_bytes") as f:
            tx = int(f.read().strip())
        with open(f"/sys/class/net/{ifname}/statistics/rx_bytes") as f:
            rx = int(f.read().strip())
        return tx, rx
    except Exception:
        return 0, 0


def read_wan_qdrop():
    try:
        r = subprocess.run(
            ["/usr/sbin/tc", "-s", "qdisc", "show", "dev", WAN_IF],
            capture_output=True, text=True, timeout=1.5,
        )
        m = re.search(r"\(dropped\s+(\d+)", r.stdout)
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def housekeep(today_str):
    for p in glob.glob(f"{LOG_DIR}/*.log"):
        if today_str in p:
            continue
        try:
            with open(p, "rb") as fi, gzip.open(p + ".gz", "wb") as fo:
                shutil.copyfileobj(fi, fo)
            os.remove(p)
        except Exception:
            pass
    now_t = time.time()
    files = sorted(glob.glob(f"{LOG_DIR}/*"), key=lambda x: os.path.getmtime(x))
    for p in list(files):
        try:
            if (now_t - os.path.getmtime(p)) > KEEP_DAYS * 86400:
                os.remove(p)
                files.remove(p)
        except Exception:
            pass
    while True:
        total = sum(os.path.getsize(p) for p in files if os.path.exists(p))
        if total <= CAP_MB * 1024 * 1024 or not files:
            break
        old = files.pop(0)
        try:
            os.remove(old)
        except Exception:
            pass


def seq_diff(a, b):
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def is_tk_media_udp(port):
    return port >= 1024 and port not in (443, 853, 5353)


class FlowState:
    __slots__ = ("max_end", "seen", "seen_q", "pend_ts", "last_ts", "up_bytes", "dn_bytes", "last_ack", "dupack_streak")

    def __init__(self, end_seq, now):
        self.max_end = end_seq
        self.seen = set()
        self.seen_q = collections.deque(maxlen=512)
        self.pend_ts = {}
        self.last_ts = now
        self.up_bytes = 0
        self.dn_bytes = 0
        self.last_ack = None
        self.dupack_streak = 0

    def add_seen(self, seq):
        if len(self.seen_q) == self.seen_q.maxlen:
            old = self.seen_q.popleft()
            self.seen.discard(old)
        self.seen_q.append(seq)
        self.seen.add(seq)


class ClientState:
    def __init__(self, ip_str, now):
        self.ip_str = ip_str
        self.flows = {}
        self.tcp_up = 0
        self.udp_up = 0
        self.tcp_dn = 0
        self.udp_dn = 0
        self.tk_udp_up = 0
        self.tk_udp_dn = 0
        self.exit_retx = 0
        self.pre_ooo = 0
        self.pre_gap = 0
        self.dl_dupack = 0
        self.tk_rtts = []
        self.last_tk_udp_ts = None
        self.udp_max_gap_ms = 0.0
        self.last_tk_sport = 0
        self.sec_up_bytes = 0
        self.ema_kbps = 0.0
        self.last_live = -999999.0
        self.t_log = now
        self.log_fp = None
        self.cur_day = ""

    def close(self):
        if self.log_fp:
            try:
                self.log_fp.close()
            except Exception:
                pass
            self.log_fp = None


def main():
    try:
        with open(f"/proc/{os.getpid()}/oom_score_adj", "w") as f:
            f.write("500\n")
    except Exception:
        pass

    t_probe = threading.Thread(target=cf_probe_loop, daemon=True)
    t_probe.start()

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind((WG_IF, 0))
    sock.settimeout(0.25)

    t0 = time.monotonic()
    client_ips = discover_wg_clients()
    clients = {b: ClientState(ip_s, t0) for b, ip_s in client_ips.items()}
    t_discover = t0

    agg = ClientState("ALL", t0)
    etx_prev, erx_prev = read_net_bytes(WAN_IF)
    qd_prev = read_wan_qdrop()
    with cf_lock:
        cfl_prev = cf_loss_cnt

    cli_qd_prev = {b: qd_prev for b in clients}
    cli_cfl_prev = {b: cfl_prev for b in clients}

    sec_tick = t0
    cur_housekeep_day = ""

    while True:
        now = time.monotonic()
        if now - t_discover >= 60.0:
            new_map = discover_wg_clients()
            for b, ip_s in new_map.items():
                if b not in clients:
                    clients[b] = ClientState(ip_s, now)
                    cli_qd_prev[b] = read_wan_qdrop()
                    with cf_lock:
                        cli_cfl_prev[b] = cf_loss_cnt
            client_ips.update(new_map)
            t_discover = now

        try:
            pkt, _ = sock.recvfrom(88)
        except socket.timeout:
            pkt = None
        except Exception:
            time.sleep(0.2)
            pkt = None

        if pkt and len(pkt) >= 20 and (pkt[0] >> 4) == 4:
            now = time.monotonic()
            ihl = (pkt[0] & 0x0F) * 4
            tot_len = struct.unpack_from("!H", pkt, 2)[0]
            proto = pkt[9]
            src = pkt[12:16]
            dst = pkt[16:20]

            if src not in clients and src[:2] == b"\x0a\x63":
                ip_s = socket.inet_ntoa(src)
                if not is_excluded_wg_ip(ip_s):
                    client_ips[src] = ip_s
                    clients[src] = ClientState(ip_s, now)
                    cli_qd_prev[src] = read_wan_qdrop()
                    with cf_lock:
                        cli_cfl_prev[src] = cf_loss_cnt

            if src in clients:
                cs = clients[src]
                for target in (cs, agg):
                    target.sec_up_bytes += tot_len
                    if proto == 6 and len(pkt) >= ihl + 20:
                        target.tcp_up += tot_len
                        sport, dport, seq, ack, doff_fl, win = struct.unpack_from("!HHIIHH", pkt, ihl)
                        tcphl = (doff_fl >> 12) * 4
                        flags = doff_fl & 0x3F
                        plen = max(0, tot_len - ihl - tcphl)
                        key = (src, sport, dst, dport)
                        st = target.flows.get(key)
                        end_seq = (seq + plen) & 0xFFFFFFFF
                        if st is None:
                            if len(target.flows) >= 256:
                                oldest_k = min(target.flows, key=lambda k: target.flows[k].last_ts)
                                target.flows.pop(oldest_k, None)
                            st = FlowState(end_seq, now)
                            target.flows[key] = st
                            if plen > 0:
                                st.add_seen(seq)
                                st.pend_ts[end_seq] = now
                        else:
                            st.last_ts = now
                            if (flags & 0x07) != 0:
                                st.max_end = end_seq
                                st.seen.clear()
                                st.seen_q.clear()
                                st.pend_ts.clear()
                            elif plen > 0:
                                d = seq_diff(end_seq, st.max_end)
                                if d <= 0:
                                    st.pend_ts.pop(end_seq, None)
                                    if seq in st.seen:
                                        target.exit_retx += 1
                                    else:
                                        target.pre_ooo += 1
                                        st.add_seen(seq)
                                else:
                                    if seq_diff(seq, st.max_end) > 0:
                                        target.pre_gap += 1
                                    st.max_end = end_seq
                                    st.add_seen(seq)
                                    if len(st.pend_ts) < 64:
                                        st.pend_ts[end_seq] = now
                        st.up_bytes += tot_len
                    elif proto == 17 and len(pkt) >= ihl + 8:
                        target.udp_up += tot_len
                        sport, dport = struct.unpack_from("!HH", pkt, ihl)
                        if dport != 53:
                            if is_tk_media_udp(dport):
                                target.tk_udp_up += tot_len
                                if tot_len >= 200:
                                    target.last_tk_sport = sport
                                    if target.last_tk_udp_ts is not None:
                                        g_ms = (now - target.last_tk_udp_ts) * 1000.0
                                        if g_ms < 5000.0 and g_ms > target.udp_max_gap_ms:
                                            target.udp_max_gap_ms = g_ms
                                    target.last_tk_udp_ts = now
                            key = (src, sport, dst, dport | 0x10000)
                            st = target.flows.get(key)
                            if st is None and len(target.flows) < 256:
                                st = FlowState(0, now)
                                target.flows[key] = st
                            if st:
                                st.last_ts = now
                                st.up_bytes += tot_len

            elif dst in clients:
                cs = clients[dst]
                for target in (cs, agg):
                    if proto == 6 and len(pkt) >= ihl + 20:
                        target.tcp_dn += tot_len
                        sport, dport, seq, ack, doff_fl, win = struct.unpack_from("!HHIIHH", pkt, ihl)
                        tcphl = (doff_fl >> 12) * 4
                        flags = doff_fl & 0x3F
                        plen = max(0, tot_len - ihl - tcphl)
                        key = (dst, dport, src, sport)
                        st = target.flows.get(key)
                        if st is not None:
                            st.last_ts = now
                            st.dn_bytes += tot_len
                            t_sent = st.pend_ts.pop(ack, None)
                            if t_sent is not None and (flags & 0x10):
                                rtt_ms = (now - t_sent) * 1000.0
                                if 0.2 <= rtt_ms <= 1000.0:
                                    target.tk_rtts.append(rtt_ms)
                            if len(st.pend_ts) > 48:
                                st.pend_ts.clear()
                            if plen == 0 and (flags & 0x17) == 0x10:
                                if st.last_ack == ack:
                                    st.dupack_streak += 1
                                    if st.dupack_streak == 3:
                                        target.dl_dupack += 1
                                else:
                                    st.last_ack = ack
                                    st.dupack_streak = 0
                    elif proto == 17 and len(pkt) >= ihl + 8:
                        target.udp_dn += tot_len
                        sport, dport = struct.unpack_from("!HH", pkt, ihl)
                        if sport != 53:
                            if is_tk_media_udp(sport):
                                target.tk_udp_dn += tot_len
                            key = (dst, dport, src, sport | 0x10000)
                            st = target.flows.get(key)
                            if st:
                                st.last_ts = now
                                st.dn_bytes += tot_len

        now = time.monotonic()
        if now - sec_tick >= 1.0:
            dt_s = now - sec_tick
            for target in list(clients.values()) + [agg]:
                inst_kbps = (target.sec_up_bytes * 8.0 / 1000.0) / dt_s
                target.ema_kbps = 0.9 * target.ema_kbps + 0.1 * inst_kbps
                dn_kbps = (target.tcp_dn + target.udp_dn) * 8.0 / 1000.0 / max(1.0, now - target.t_log)
                if target.ema_kbps >= LIVE_KBPS or dn_kbps >= 1200:
                    target.last_live = now
                target.sec_up_bytes = 0
            sec_tick = now

        dt_cst = datetime.now(CST)
        day_str = dt_cst.strftime("%Y%m%d")
        if day_str != cur_housekeep_day:
            cur_housekeep_day = day_str
            housekeep(day_str)

        agg_mode = "live" if (now - agg.last_live) <= HOLD_S else "idle"
        agg_intv = 1.0 if agg_mode == "live" else 10.0
        if now - agg.t_log >= agg_intv:
            dt = now - agg.t_log
            if day_str != agg.cur_day:
                agg.close()
                agg.cur_day = day_str
                lpath = f"{LOG_DIR}/exit-{day_str}.log"
                need_hdr = not os.path.exists(lpath)
                agg.log_fp = open(lpath, "a", buffering=1)
                if need_hdr:
                    agg.log_fp.write(
                        f"# time mode tcp_up_k udp_up_k tcp_dn_k udp_dn_k {WAN_IF}_other_up_k {WAN_IF}_other_dn_k "
                        f"{WAN_IF}_qdrop cf_rtt_ms cf_loss tk_rtt_avg_ms tk_rtt_max_ms exit_retx pre_ooo pre_gap dl_dupack top_flow udp_gap_ms\n"
                    )

            etx, erx = read_net_bytes(WAN_IF)
            qd = read_wan_qdrop()
            with cf_lock:
                cfr = cf_last_rtt
                cfl = cf_loss_cnt

            tup_k = int(agg.tcp_up * 8 / 1000 / dt)
            uup_k = int(agg.udp_up * 8 / 1000 / dt)
            tdn_k = int(agg.tcp_dn * 8 / 1000 / dt)
            udn_k = int(agg.udp_dn * 8 / 1000 / dt)
            eth_up_k = max(0, int((etx - etx_prev) * 8 / 1000 / dt))
            eth_dn_k = max(0, int((erx - erx_prev) * 8 / 1000 / dt))
            oth_up_k = max(0, eth_up_k - tup_k - uup_k)
            oth_dn_k = max(0, eth_dn_k - tdn_k - udn_k)
            dqd = qd - qd_prev if qd >= qd_prev else qd
            dcfl = cfl - cfl_prev

            if agg.tk_rtts:
                tkr_avg = f"{sum(agg.tk_rtts)/len(agg.tk_rtts):.1f}"
                tkr_max = f"{max(agg.tk_rtts):.1f}"
            else:
                tkr_avg = "-"
                tkr_max = "-"

            top_str = "-"
            best_b = 0
            stale = []
            for k, st in agg.flows.items():
                tot_b = st.up_bytes + st.dn_bytes
                if tot_b > best_b:
                    best_b = tot_b
                    cip = client_ips.get(k[0], "?")
                    p_str = "udp" if (k[3] & 0x10000) else "tcp"
                    if len(clients) <= 1:
                        top_str = f"{p_str}:{socket.inet_ntoa(k[2])}:{k[3] & 0xFFFF}"
                    else:
                        top_str = f"{cip}->{p_str}:{socket.inet_ntoa(k[2])}:{k[3] & 0xFFFF}"
                st.up_bytes = 0
                st.dn_bytes = 0
                if now - st.last_ts > 90.0:
                    stale.append(k)
            for k in stale:
                agg.flows.pop(k, None)

            cfr_s = f"{cfr:.1f}" if cfr >= 0 else "timeout"
            ugap_s = f"{agg.udp_max_gap_ms:.0f}" if int(agg.tk_udp_up * 8 / 1000 / dt) >= 200 else "-"
            agg.log_fp.write(
                f"{dt_cst.strftime('%H:%M:%S')} {agg_mode} {tup_k} {uup_k} {tdn_k} {udn_k} "
                f"{oth_up_k} {oth_dn_k} {dqd} {cfr_s} {dcfl} {tkr_avg} {tkr_max} "
                f"{agg.exit_retx} {agg.pre_ooo} {agg.pre_gap} {agg.dl_dupack} {top_str} {ugap_s}\n"
            )

            agg.tcp_up = agg.udp_up = agg.tcp_dn = agg.udp_dn = 0
            agg.tk_udp_up = agg.tk_udp_dn = 0
            agg.exit_retx = agg.pre_ooo = agg.pre_gap = agg.dl_dupack = 0
            agg.udp_max_gap_ms = 0.0
            if uup_k < 50:
                agg.last_tk_udp_ts = None
            agg.tk_rtts.clear()
            etx_prev, erx_prev = etx, erx
            qd_prev = qd
            cfl_prev = cfl
            agg.t_log = now

        for b, cs in list(clients.items()):
            c_mode = "live" if (now - cs.last_live) <= HOLD_S else "idle"
            c_intv = 1.0 if c_mode == "live" else 10.0
            if now - cs.t_log >= c_intv:
                dt = now - cs.t_log
                if day_str != cs.cur_day:
                    cs.close()
                    cs.cur_day = day_str
                    cpath = f"{LOG_DIR}/client-{cs.ip_str}-{day_str}.log"
                    need_hdr = not os.path.exists(cpath)
                    cs.log_fp = open(cpath, "a", buffering=1)
                    if need_hdr:
                        cs.log_fp.write(
                            "# time mode tcp_up_k udp_up_k tcp_dn_k udp_dn_k tk_udp_up_k tk_udp_dn_k "
                            "udp_gap_ms udp_sport wan_qdrop cf_rtt_ms cf_loss tk_rtt_avg_ms tk_rtt_max_ms "
                            "exit_retx pre_ooo pre_gap dl_dupack top_flow\n"
                        )

                qd = read_wan_qdrop()
                with cf_lock:
                    cfr = cf_last_rtt
                    cfl = cf_loss_cnt

                tup_k = int(cs.tcp_up * 8 / 1000 / dt)
                uup_k = int(cs.udp_up * 8 / 1000 / dt)
                tdn_k = int(cs.tcp_dn * 8 / 1000 / dt)
                udn_k = int(cs.udp_dn * 8 / 1000 / dt)
                tku_k = int(cs.tk_udp_up * 8 / 1000 / dt)
                tkd_k = int(cs.tk_udp_dn * 8 / 1000 / dt)

                prev_q = cli_qd_prev.get(b, qd)
                dqd = qd - prev_q if qd >= prev_q else qd
                cli_qd_prev[b] = qd

                prev_c = cli_cfl_prev.get(b, cfl)
                dcfl = cfl - prev_c
                cli_cfl_prev[b] = cfl

                if cs.tk_rtts:
                    tkr_avg = f"{sum(cs.tk_rtts)/len(cs.tk_rtts):.1f}"
                    tkr_max = f"{max(cs.tk_rtts):.1f}"
                else:
                    tkr_avg = "-"
                    tkr_max = "-"

                top_str = "-"
                best_b = 0
                stale = []
                for k, st in cs.flows.items():
                    tot_b = st.up_bytes + st.dn_bytes
                    if tot_b > best_b:
                        best_b = tot_b
                        p_str = "udp" if (k[3] & 0x10000) else "tcp"
                        top_str = f"{p_str}:{socket.inet_ntoa(k[2])}:{k[3] & 0xFFFF}"
                    st.up_bytes = 0
                    st.dn_bytes = 0
                    if now - st.last_ts > 90.0:
                        stale.append(k)
                for k in stale:
                    cs.flows.pop(k, None)

                cfr_s = f"{cfr:.1f}" if cfr >= 0 else "timeout"
                ugap_s = f"{cs.udp_max_gap_ms:.0f}" if tku_k >= 200 else "-"
                sport_s = str(cs.last_tk_sport) if tku_k >= 50 and cs.last_tk_sport else "-"

                cs.log_fp.write(
                    f"{dt_cst.strftime('%H:%M:%S')} {c_mode} {tup_k} {uup_k} {tdn_k} {udn_k} "
                    f"{tku_k} {tkd_k} {ugap_s} {sport_s} {dqd} {cfr_s} {dcfl} {tkr_avg} {tkr_max} "
                    f"{cs.exit_retx} {cs.pre_ooo} {cs.pre_gap} {cs.dl_dupack} {top_str}\n"
                )

                cs.tcp_up = cs.udp_up = cs.tcp_dn = cs.udp_dn = 0
                cs.tk_udp_up = cs.tk_udp_dn = 0
                cs.exit_retx = cs.pre_ooo = cs.pre_gap = cs.dl_dupack = 0
                cs.udp_max_gap_ms = 0.0
                if tku_k < 50:
                    cs.last_tk_udp_ts = None
                    cs.last_tk_sport = 0
                cs.tk_rtts.clear()
                cs.t_log = now


if __name__ == "__main__":
    main()
