#!/system/bin/sh
# 卸载清理脚本：校验 cmdline 停止真实 service.pid / daemon.pid 并清理运行目录（纯 LF，兼容 mksh）

cd / || exit 1

DATA_DIR="/data/adb/cfedge_scanner"
PID_FILE="$DATA_DIR/service.pid"
DAEMON_PID_FILE="$DATA_DIR/daemon.pid"

kill_if_ours() {
  _pid="$1"
  _sig="$2"
  [ -n "$_pid" ] || return 0
  kill -0 "$_pid" 2>/dev/null || return 0
  if [ -r "/proc/$_pid/cmdline" ]; then
    _cmd=$(tr '\000' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)
    case "$_cmd" in
      *cfedge*) kill -"$_sig" "$_pid" 2>/dev/null ;;
    esac
  fi
}

SVC_PID=$(cat "$PID_FILE" 2>/dev/null)
DMN_PID=$(cat "$DAEMON_PID_FILE" 2>/dev/null)

kill_if_ours "$SVC_PID" TERM
kill_if_ours "$DMN_PID" TERM

if command -v pidof >/dev/null 2>&1; then
  for p in $(pidof cfedge-daemon 2>/dev/null); do
    kill_if_ours "$p" TERM
  done
elif command -v pkill >/dev/null 2>&1; then
  pkill -TERM -f "cfedge-daemon" 2>/dev/null
fi

sleep 1

kill_if_ours "$SVC_PID" KILL
kill_if_ours "$DMN_PID" KILL

if command -v pidof >/dev/null 2>&1; then
  for p in $(pidof cfedge-daemon 2>/dev/null); do
    kill_if_ours "$p" KILL
  done
elif command -v pkill >/dev/null 2>&1; then
  pkill -KILL -f "cfedge-daemon" 2>/dev/null
fi

rm -rf "$DATA_DIR"
exit 0
