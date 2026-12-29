#!/system/bin/sh
# 模块安装脚本：检测架构、配置权限、保留旧数据无损升级（纯 LF，兼容 mksh）

SKIPUNZIP=1

DATA_DIR="/data/adb/cfedge_scanner"

if [ -z "$MODPATH" ]; then
  MODPATH="/data/adb/modules/cfedge_scanner"
fi

# 当被外部 install_module 设置 SKIPUNZIP=1 时手动解压
if [ -n "$ZIPFILE" ] && [ ! -f "$MODPATH/module.prop" ]; then
  unzip -o "$ZIPFILE" -x 'META-INF/*' -d "$MODPATH" >&2
fi

ui_print "- CFEdge Scanner Daemon: detecting CPU architecture..."
ABI=""
if [ -n "$ARCH" ]; then
  ABI="$ARCH"
else
  ABI=$(getprop ro.product.cpu.abi 2>/dev/null)
fi
if [ -z "$ABI" ]; then
  ABI=$(uname -m 2>/dev/null)
fi

case "$ABI" in
  arm64|arm64-v8a|aarch64)
    SRC_BIN="$MODPATH/bin/cfedge-daemon-arm64"
    ui_print "- Selected binary: arm64 ($ABI)"
    ;;
  x64|x86_64|amd64)
    SRC_BIN="$MODPATH/bin/cfedge-daemon-amd64"
    ui_print "- Selected binary: amd64 ($ABI)"
    ;;
  *)
    ui_print "! Unsupported architecture: $ABI"
    abort "! Only arm64 / amd64 are supported." 2>/dev/null || exit 1
    ;;
esac

if [ ! -f "$SRC_BIN" ]; then
  ui_print "! Missing daemon binary: $SRC_BIN"
  abort "! Incomplete module package." 2>/dev/null || exit 1
fi

mv -f "$SRC_BIN" "$MODPATH/bin/cfedge-daemon"
rm -f "$MODPATH/bin/cfedge-daemon-arm64" "$MODPATH/bin/cfedge-daemon-amd64"

# 严格设置模块文件权限（不创建任何 system/ 目录）
set_perm_recursive "$MODPATH" 0 0 0755 0644 2>/dev/null || {
  find "$MODPATH" -type d -exec chmod 0755 {} \;
  find "$MODPATH" -type f -exec chmod 0644 {} \;
}
chmod 0755 "$MODPATH/bin/cfedge-daemon"
chmod 0755 "$MODPATH/service.sh" "$MODPATH/action.sh" "$MODPATH/uninstall.sh" 2>/dev/null
[ -f "$MODPATH/customize.sh" ] && chmod 0755 "$MODPATH/customize.sh"

# 初始化数据目录并保留既有配置与凭据（无损覆盖升级）
mkdir -p "$DATA_DIR"
chmod 0700 "$DATA_DIR"

if [ -f "$MODPATH/config.default.json" ]; then
  cp -f "$MODPATH/config.default.json" "$DATA_DIR/config.default.json"
  chmod 0644 "$DATA_DIR/config.default.json"
  if [ ! -f "$DATA_DIR/config.json" ]; then
    cp -f "$MODPATH/config.default.json" "$DATA_DIR/config.json"
    chmod 0644 "$DATA_DIR/config.json"
    ui_print "- Initialized default config.json"
  else
    ui_print "- Preserved existing config.json"
  fi
fi

if [ -f "$DATA_DIR/secret.conf" ]; then
  chmod 0600 "$DATA_DIR/secret.conf"
  ui_print "- Preserved existing secret.conf (0600)"
fi

if [ ! -f "$DATA_DIR/custom_targets.txt" ]; then
  cat <<'EOF' > "$DATA_DIR/custom_targets.txt"
# Optional custom targets (one per line):
# AS13335
# 203.0.113.0/24
# 198.51.100.10:443
EOF
  chmod 0644 "$DATA_DIR/custom_targets.txt"
fi

# 检查并提醒重启以启用静默守护
ui_print "- Data directory: $DATA_DIR"
ui_print "- Reboot to start cfedge-daemon (zero WakeLock, nice 19)."
