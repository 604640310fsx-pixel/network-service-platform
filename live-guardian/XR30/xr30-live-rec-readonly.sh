#!/bin/sh
set -eu
exec </dev/null
LC_ALL=C
export LC_ALL
unset SSH_ORIGINAL_COMMAND || true
UTC_EPOCH="$(date -u +%s)"
LOCAL_STAMP="$(date +%Y%m%d_%H:%M:%S)"
DAY="${LOCAL_STAMP%%_*}"
LOCAL_DATE="$DAY"
LOCAL_HMS="${LOCAL_STAMP#*_}"
TZ_OFFSET="$(date +%z 2>/dev/null || true)"
case "$DAY" in
  [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) echo "ERR=router_clock_date_invalid" >&2; exit 30 ;;
esac
if [ -L /root ] || [ ! -d /root ]; then
  echo "ERR=router_root_invalid" >&2; exit 31
fi
REC_DIR="/root/live-rec"
if [ -L "$REC_DIR" ] || [ ! -d "$REC_DIR" ]; then
  echo "ERR=router_rec_dir_invalid" >&2; exit 31
fi
LOG_FILE="${REC_DIR}/rec-${DAY}.log"
if [ ! -e "$LOG_FILE" ] && [ ! -L "$LOG_FILE" ]; then
  printf 'NSP_XR30_RO_V1_BEGIN\n'
  printf 'STATUS=log_not_present_yet\n'
  printf 'DATE_NODASH=%s\n' "$DAY"
  printf 'REMOTE_UTC_EPOCH=%s\n' "$UTC_EPOCH"
  printf 'REMOTE_LOCAL_DATE=%s\n' "$LOCAL_DATE"
  printf 'REMOTE_LOCAL_HMS=%s\n' "$LOCAL_HMS"
  printf 'REMOTE_TZ_OFFSET=%s\n' "$TZ_OFFSET"
  printf 'TIME_SOURCE=openwrt_busybox_date\n'
  printf 'NSP_XR30_RO_V1_END\n'
  exit 0
fi
if [ -L "$LOG_FILE" ]; then
  echo "ERR=router_log_symlink" >&2; exit 32
fi
if [ ! -f "$LOG_FILE" ] || [ -p "$LOG_FILE" ] || [ -c "$LOG_FILE" ] || [ -b "$LOG_FILE" ] || [ -d "$LOG_FILE" ] || [ -S "$LOG_FILE" ]; then
  echo "ERR=router_log_not_regular" >&2; exit 32
fi
FILE_BYTES="$(wc -c < "$LOG_FILE" | tr -d ' \t\r\n')"
case "$FILE_BYTES" in
  ''|*[!0-9]*) echo "ERR=router_log_size_invalid" >&2; exit 33 ;;
esac
if [ "$FILE_BYTES" -gt 4194304 ]; then
  echo "ERR=router_log_too_large" >&2; exit 33
fi
RAW_LINES="$(wc -l < "$LOG_FILE" | tr -d ' \t\r\n')"
case "$RAW_LINES" in
  ''|*[!0-9]*) echo "ERR=router_log_lines_invalid" >&2; exit 34 ;;
esac
if [ "$RAW_LINES" -gt 100000 ]; then
  echo "ERR=router_log_too_many_lines" >&2; exit 34
fi
printf 'NSP_XR30_RO_V1_BEGIN\n'
printf 'STATUS=ok\n'
printf 'DATE_NODASH=%s\n' "$DAY"
printf 'FILE_BYTES=%s\n' "$FILE_BYTES"
printf 'REMOTE_UTC_EPOCH=%s\n' "$UTC_EPOCH"
printf 'REMOTE_LOCAL_DATE=%s\n' "$LOCAL_DATE"
printf 'REMOTE_LOCAL_HMS=%s\n' "$LOCAL_HMS"
printf 'REMOTE_TZ_OFFSET=%s\n' "$TZ_OFFSET"
printf 'TIME_SOURCE=openwrt_busybox_date\n'
printf 'ROWS_BEGIN\n'
awk '
  { gsub(/\r$/, "") }
  /^[ \t]*$/ { next }
  /^[ \t]*#/ { next }
  {
    seen++
    if (seen > 100000) { exit 35 }
    if (NF != 16) { exit 36 }
    if ($1 !~ /^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$/) { exit 36 }
    if ($2 !~ /^(LIVE|IDLE|STANDBY|INIT|WARMUP|live|idle|standby|init|warmup)$/) { exit 36 }
    for (k = 5; k <= 9; k++) {
      if ($k != "-" && ($k !~ /^[0-9]+$/ || length($k) > 10)) { exit 36 }
    }
    if ($10 == "-" || ($10 ~ /^[0-9]+$/ && length($10) <= 10)) { c10 = $10 } else { c10 = "-" }
    if ($11 != "-" && ($11 !~ /^[0-9]+$/ || length($11) > 10)) { exit 36 }
    if ($12 != "-" && ($12 !~ /^[0-9]+$/ || length($12) > 10)) { exit 36 }
    if ($13 != "nowifi" && $13 != "-") {
      if ($13 !~ /^-[0-9]+(\.[0-9]+)?$/ || length($13) > 7) { exit 36 }
      sig = $13 + 0
      if (sig < -120 || sig > -1) { exit 36 }
    }
    if ($13 == "nowifi" || $13 == "-") {
      c14 = "-"
    } else if ($14 == "-" || ($14 ~ /^[0-9]+(\.[0-9]+)?(M|Mbps|k|kbps)?$/ && length($14) <= 12)) {
      c14 = $14
    } else {
      c14 = "-"
    }
    if ($15 != "-" && ($15 !~ /^[0-9]+$/ || length($15) > 10)) { exit 36 }
    print $1, $2, "-", "-", $5, $6, $7, $8, $9, c10, $11, $12, $13, c14, $15, "-"
  }
' "$LOG_FILE"
printf 'ROWS_END\n'
printf 'NSP_XR30_RO_V1_END\n'
