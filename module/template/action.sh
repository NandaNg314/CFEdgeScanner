#!/system/bin/sh
# Magisk Action 按钮脚本：展示脱敏状态、尝试上报并触发一次微脉冲（纯 LF，兼容 mksh）

SCRIPT_PATH="$0"
case "$SCRIPT_PATH" in
  /*) SCRIPT_DIR="${SCRIPT_PATH%/*}" ;;
  *)  SCRIPT_DIR="$(CDPATH= cd -- "${SCRIPT_PATH%/*}" 2>/dev/null && pwd)" ;;
esac
[ -n "$SCRIPT_DIR" ] || SCRIPT_DIR="/data/adb/modules/cfedge_scanner"
MODDIR="$(CDPATH= cd -- "$SCRIPT_DIR" 2>/dev/null && pwd)"
[ -n "$MODDIR" ] || MODDIR="$SCRIPT_DIR"

cd / || exit 1

DAEMON="$MODDIR/bin/cfedge-daemon"
DATA_DIR="/data/adb/cfedge_scanner"

if [ ! -x "$DAEMON" ]; then
  echo "[!] Daemon binary not found: $DAEMON"
  exit 1
fi

STATUS_JSON=$("$DAEMON" --data-dir "$DATA_DIR" --status 2>/dev/null)

echo "========================================"
echo " CFEdge Scanner Daemon (v1.2.0)"
echo "========================================"

if command -v awk >/dev/null 2>&1; then
  # 用 awk 安全解析整型与布尔字段，规避 32 位 mksh 整数溢出
  extract_val() {
    printf '%s' "$STATUS_JSON" | awk -v key="\"$1\":" '
      {
        idx = index($0, key)
        if (idx == 0) { print ""; exit }
        s = substr($0, idx + length(key))
        if (substr(s, 1, 1) == "\"") {
          s = substr(s, 2)
          q = index(s, "\"")
          if (q > 0) print substr(s, 1, q - 1)
        } else {
          match(s, /^[-0-9a-zA-Z_.]+/)
          if (RLENGTH > 0) print substr(s, 1, RLENGTH)
        }
      }'
  }

  RUNNING=$(extract_val running)
  DISABLED=$(extract_val disabled)
  TOKEN_OK=$(extract_val token_configured)
  TOTAL_BYTES=$(extract_val today_total_bytes)
  CELL_BYTES=$(extract_val today_cell_bytes)
  HITS=$(extract_val hits_count)
  RES=$(extract_val residential_count)
  PENDING=$(extract_val pending_count)
  REASON=$(extract_val last_run_reason)
  NET=$(extract_val network)
  MAX_RTT=$(extract_val max_rtt_ms)
  SLOW_FLT=$(extract_val last_run_filtered_slow)
  WS_OK=$(extract_val ws_ok_count)
  V4_CNT=$(extract_val ipv4_count)
  V6_CNT=$(extract_val ipv6_count)

  [ -n "$TOTAL_BYTES" ] || TOTAL_BYTES=0
  [ -n "$CELL_BYTES" ] || CELL_BYTES=0
  [ -n "$HITS" ] || HITS=0
  [ -n "$RES" ] || RES=0
  [ -n "$PENDING" ] || PENDING=0
  [ -n "$MAX_RTT" ] || MAX_RTT=1000
  [ -n "$SLOW_FLT" ] || SLOW_FLT=0
  [ -n "$WS_OK" ] || WS_OK=0
  [ -n "$V4_CNT" ] || V4_CNT=0
  [ -n "$V6_CNT" ] || V6_CNT=0

  TOTAL_KB=$(awk -v b="$TOTAL_BYTES" 'BEGIN { printf "%.1f", b / 1024 }')
  CELL_KB=$(awk -v b="$CELL_BYTES" 'BEGIN { printf "%.1f", b / 1024 }')

  echo " 守护状态 / Running : ${RUNNING:-false} (disabled=${DISABLED:-false})"
  echo " 当前网络 / Network : ${NET:-unknown}"
  echo " 最近原因 / Reason  : ${REASON:-idle} (max_rtt=${MAX_RTT}ms, slow_filtered=${SLOW_FLT})"
  echo " 今日流量 / Traffic : ${TOTAL_KB} KB (蜂窝/Cell: ${CELL_KB} KB)"
  echo " 节点命中 / Hits    : ${HITS} (家宽/Res: ${RES}, v4=${V4_CNT}, v6=${V6_CNT}, ws=${WS_OK})"
  echo " 待上传数 / Pending : ${PENDING} (token=${TOKEN_OK:-false})"
else
  # awk 不可用时降级使用 sed/grep 或直接展示原始脱敏 JSON
  TOKEN_OK=$(printf '%s' "$STATUS_JSON" | sed -n 's/.*"token_configured":\([a-z]*\).*/\1/p')
  PENDING=$(printf '%s' "$STATUS_JSON" | sed -n 's/.*"pending_count":\([0-9]*\).*/\1/p')
  [ -n "$PENDING" ] || PENDING=0
  echo " Status JSON: $STATUS_JSON"
fi

echo "----------------------------------------"

if [ "$PENDING" != "0" ] && [ "$TOKEN_OK" = "true" ]; then
  echo "[*] 正在尝试上传待上报节点 / Uploading pending hits..."
  UP_RES=$("$DAEMON" --data-dir "$DATA_DIR" --upload-now 2>/dev/null)
  echo "    $UP_RES"
fi

echo "[*] 正在触发微脉冲探测 (限速平滑发包约 30~60s，请稍候) / Running micro-pulse probe..."
ONCE_RES=$("$DAEMON" --data-dir "$DATA_DIR" --once 2>/dev/null)
echo "    $ONCE_RES"
echo "========================================"
