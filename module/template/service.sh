#!/system/bin/sh
# 开机延迟启动脚本：先解析 MODDIR 再 cd /，独立 watchdog + flock 单例锁 + 退避守护（纯 LF，兼容 mksh）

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
PID_FILE="$DATA_DIR/service.pid"
DAEMON_PID_FILE="$DATA_DIR/daemon.pid"
LOCK_FILE="$DATA_DIR/service.lock"

is_our_pid() {
  _pid="$1"
  [ -n "$_pid" ] || return 1
  kill -0 "$_pid" 2>/dev/null || return 1
  if [ -r "/proc/$_pid/cmdline" ]; then
    _cmd=$(tr '\000' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)
    case "$_cmd" in
      *cfedge*|*"$MODDIR"*) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

run_watchdog() {
  mkdir -p "$DATA_DIR"
  chmod 0700 "$DATA_DIR" 2>/dev/null

  # Android mksh 对 exec 9> 默认设 FD_CLOEXEC，Toybox flock 外部命令无法继承 fd 9；
  # 这里使用 PID 文件 + /proc/<pid>/cmdline 核验（daemon 进程本身另有 syscall.Flock 强单例锁）。
  if [ -f "$PID_FILE" ]; then
    OLD_PID=$(cat "$PID_FILE" 2>/dev/null)
    if [ "$OLD_PID" != "$$" ] && is_our_pid "$OLD_PID"; then
      exit 0
    fi
  fi

  echo "$$" > "$PID_FILE"
  CHILD_PID=""
  trap '[ -n "$CHILD_PID" ] && kill -TERM "$CHILD_PID" 2>/dev/null; rm -f "$PID_FILE" "$DAEMON_PID_FILE"; exit 0' INT TERM
  trap 'rm -f "$PID_FILE" "$DAEMON_PID_FILE"' EXIT

  BACKOFF=60
  USE_IONICE=0
  if command -v ionice >/dev/null 2>&1 && ionice -c 3 true >/dev/null 2>&1; then
    USE_IONICE=1
  fi

  while true; do
    # 模块待卸载则直接退出
    if [ -f "$MODDIR/remove" ]; then
      break
    fi
    # 停用状态安静休眠 120s
    if [ -f "$MODDIR/disable" ] || [ -f "$DATA_DIR/disabled" ]; then
      sleep 120
      continue
    fi
    [ -x "$DAEMON" ] || break

    START_TS=$(date +%s 2>/dev/null)
    [ -n "$START_TS" ] || START_TS=0

    if [ "$USE_IONICE" -eq 1 ]; then
      nice -n 19 ionice -c 3 "$DAEMON" --data-dir "$DATA_DIR" --daemon >/dev/null 2>&1 &
    else
      nice -n 19 "$DAEMON" --data-dir "$DATA_DIR" --daemon >/dev/null 2>&1 &
    fi
    CHILD_PID=$!
    echo "$CHILD_PID" > "$DAEMON_PID_FILE"

    # 提高 OOM 优先回收评分，内存吃紧时优先礼让前台应用
    if [ -w "/proc/$CHILD_PID/oom_score_adj" ]; then
      echo 500 > "/proc/$CHILD_PID/oom_score_adj" 2>/dev/null
    fi

    wait "$CHILD_PID"
    RC=$?
    rm -f "$DAEMON_PID_FILE"

    if [ "$RC" -eq 0 ]; then
      break
    fi

    END_TS=$(date +%s 2>/dev/null)
    [ -n "$END_TS" ] || END_TS=0
    if [ "$START_TS" -gt 0 ] && [ "$END_TS" -gt "$START_TS" ]; then
      ELAPSED=$((END_TS - START_TS))
      if [ "$ELAPSED" -ge 600 ]; then
        BACKOFF=60
      fi
    fi

    sleep "$BACKOFF"
    # 纯 POSIX case 递增退避（不依赖 awk）
    case "$BACKOFF" in
      60)  BACKOFF=120 ;;
      120) BACKOFF=300 ;;
      *)   BACKOFF=300 ;;
    esac
  done
  rm -f "$PID_FILE" "$DAEMON_PID_FILE"
  exit 0
}

# 支持独立进程模式调用，保证 $$ 为真实 watchdog PID
if [ "${1:-}" = "--watchdog" ]; then
  run_watchdog
fi

# 最多等待 120 秒直到系统启动完成
WAIT_COUNT=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
  WAIT_COUNT=$((WAIT_COUNT + 1))
  if [ "$WAIT_COUNT" -ge 60 ]; then
    break
  fi
done

# 开机后额外礼让 25 秒，避免抢占桌面/网络初始化
sleep 25

[ -x "$DAEMON" ] || exit 0
mkdir -p "$DATA_DIR"
chmod 0700 "$DATA_DIR" 2>/dev/null

if [ -f "$PID_FILE" ]; then
  OLD_PID=$(cat "$PID_FILE" 2>/dev/null)
  if is_our_pid "$OLD_PID"; then
    exit 0
  fi
fi

# 启动独立 watchdog 进程，确保 service.sh 迅速返回且 service.pid 记录真实 watchdog PID
"$MODDIR/service.sh" --watchdog >/dev/null 2>&1 </dev/null &
exit 0
