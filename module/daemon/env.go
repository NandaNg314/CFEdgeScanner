package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// EnvSnapshot 记录本机电量、温度、负载与网络类型快照。
type EnvSnapshot struct {
	BatteryPct    int     `json:"battery_pct"`
	Charging      bool    `json:"charging"`
	BatteryStatus string  `json:"battery_status"`
	TempDeciDeg   int     `json:"temp_decideg"`
	Load1m        float64 `json:"load_1m"`
	Network       string  `json:"network"` // wifi | cellular | offline
	DefaultIface  string  `json:"default_iface"`
}

// ProbeEnv 低开销读取 sysfs 与 /proc 信息（目标 <1ms）。
func ProbeEnv() EnvSnapshot {
	env := EnvSnapshot{
		BatteryPct:    -1,
		Charging:      false,
		BatteryStatus: "unknown",
		Network:       "offline",
	}

	readBattery(&env)
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		env.Load1m = ParseLoadAvg(string(data))
	}

	iface := ""
	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		iface = ParseProcNetRoute(string(data))
	}
	// Android netd 策略路由不在 main 表，或 /proc/net/route 命中 dummy*/lo 时回退探测真实出站网卡。
	if iface == "" || ClassifyInterface(iface) == "offline" {
		if fb := probeDefaultIfaceFallback(); fb != "" {
			iface = fb
		}
	}
	env.DefaultIface = iface
	env.Network = ClassifyInterface(iface)
	return env
}

func readBattery(env *EnvSnapshot) {
	baseDir := findBatterySysfsDir()
	if baseDir == "" {
		// 无电池节点（如桌面/容器单测环境），视为插电以免误拦。
		env.Charging = true
		env.BatteryStatus = "unknown"
		return
	}
	if raw, err := os.ReadFile(filepath.Join(baseDir, "capacity")); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
			env.BatteryPct = v
		}
	}
	if raw, err := os.ReadFile(filepath.Join(baseDir, "status")); err == nil {
		status := strings.TrimSpace(string(raw))
		env.BatteryStatus = status
		lower := strings.ToLower(status)
		env.Charging = lower == "charging" || lower == "full"
	}
	if raw, err := os.ReadFile(filepath.Join(baseDir, "temp")); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
			env.TempDeciDeg = v
		}
	}
}

func findBatterySysfsDir() string {
	preferred := "/sys/class/power_supply/battery"
	if info, err := os.Stat(preferred); err == nil && info.IsDir() {
		return preferred
	}
	entries, err := os.ReadDir("/sys/class/power_supply")
	if err != nil {
		return ""
	}
	for _, e := range entries {
		dir := filepath.Join("/sys/class/power_supply", e.Name())
		tRaw, err := os.ReadFile(filepath.Join(dir, "type"))
		if err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(tRaw)), "Battery") {
			return dir
		}
	}
	return ""
}

// ParseLoadAvg 解析 /proc/loadavg 的 1 分钟平均负载。
func ParseLoadAvg(content string) float64 {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// ParseProcNetRoute 从 /proc/net/route 中提取默认路由网卡名（Destination == 00000000）。
func ParseProcNetRoute(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if i == 0 {
			continue // 跳过表头
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		iface := fields[0]
		dest := fields[1]
		flagsHex := fields[3]
		if dest != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 64)
		if err == nil && (flags&0x1) == 0 {
			continue // 非 UP 路由跳过
		}
		return iface
	}
	return ""
}

func probeDefaultIfaceFallback() string {
	// 优先零发包 UDP connect 反查系统真实选路网卡（兼容 Android netd 多路由表）
	if conn, err := net.DialTimeout("udp4", "223.5.5.5:53", 500*time.Millisecond); err == nil {
		localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if ok && localAddr != nil && localAddr.IP != nil {
			if name := findInterfaceByIP(localAddr.IP); name != "" {
				return name
			}
		}
	}
	// 兜底执行 ip route get 223.5.5.5 解析 dev <iface>
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "route", "get", "223.5.5.5").Output()
	if err != nil {
		return ""
	}
	return ParseIPRouteOutput(string(out))
}

func findInterfaceByIP(target net.IP) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			if ipNet.IP.Equal(target) {
				return ifc.Name
			}
		}
	}
	return ""
}

// ParseIPRouteOutput 从 `ip route` 输出中解析默认网卡。
func ParseIPRouteOutput(out string) string {
	fields := strings.Fields(out)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

// ClassifyInterface 按网卡前缀归类为 wifi / cellular / offline（防范 lo/dummy* 误判与 VPN 透传）。
func ClassifyInterface(iface string) string {
	name := strings.ToLower(strings.TrimSpace(iface))
	if name == "" || name == "lo" || strings.HasPrefix(name, "dummy") {
		return "offline"
	}
	// VPN 隧道网卡：回查底层活跃物理网卡以正确区分 Wi-Fi / 蜂窝计费桶
	if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "utun") {
		return classifyActivePhysicalInterface()
	}
	wifiPrefixes := []string{"wlan", "eth", "rndis", "en", "wl", "usb"}
	for _, p := range wifiPrefixes {
		if strings.HasPrefix(name, p) {
			return "wifi"
		}
	}
	cellPrefixes := []string{"rmnet", "ccmni", "wwan", "seth", "pdp", "rmnet_data"}
	for _, p := range cellPrefixes {
		if strings.HasPrefix(name, p) {
			return "cellular"
		}
	}
	return "wifi"
}

func classifyActivePhysicalInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "offline"
	}
	hasWifi := false
	hasCell := false
	for _, ifc := range ifaces {
		if (ifc.Flags & net.FlagUp) == 0 {
			continue
		}
		lname := strings.ToLower(ifc.Name)
		if lname == "lo" || strings.HasPrefix(lname, "dummy") ||
			strings.HasPrefix(lname, "tun") || strings.HasPrefix(lname, "wg") || strings.HasPrefix(lname, "utun") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		hasIP := false
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLoopback() {
				hasIP = true
				break
			}
		}
		if !hasIP {
			continue
		}
		for _, p := range []string{"wlan", "eth", "rndis", "en", "wl", "usb"} {
			if strings.HasPrefix(lname, p) {
				hasWifi = true
				break
			}
		}
		for _, p := range []string{"rmnet", "ccmni", "wwan", "seth", "pdp", "rmnet_data"} {
			if strings.HasPrefix(lname, p) {
				hasCell = true
				break
			}
		}
	}
	if hasWifi {
		return "wifi"
	}
	if hasCell {
		return "cellular"
	}
	return "offline"
}

// EvaluateGate 执行环境门禁检查，不满足时返回休眠原因。
func EvaluateGate(env EnvSnapshot, cfg Config) (bool, string) {
	if env.Network == "offline" {
		return false, "offline"
	}
	if !env.Charging && env.BatteryPct >= 0 && env.BatteryPct < cfg.MinBatteryPct {
		return false, "low_battery"
	}
	if env.TempDeciDeg > 0 && env.TempDeciDeg >= cfg.MaxTempDeciDeg {
		return false, "high_temp"
	}
	if env.Load1m > cfg.MaxLoad1m {
		return false, "high_cpu_load"
	}
	return true, ""
}
