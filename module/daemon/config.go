package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	DaemonVersion  = "1.2.0"
	DefaultDataDir = "/data/adb/cfedge_scanner"
	ModuleDirPath  = "/data/adb/modules/cfedge_scanner"
)

// RegionOrder 定义 7 大预设地区的固定展示与轮转顺序。
var RegionOrder = []string{"SG", "HK", "JP", "US", "KR", "TW", "EU"}

// CoreRegions 核心 4 区在加权轮转中享有 2 倍权重。
var CoreRegions = map[string]bool{
	"SG": true,
	"HK": true,
	"JP": true,
	"US": true,
}

// RegionIDCAsns 高密度精品机房 / VPS / 专线 ASN 列表（主力产出正常节点）。
var RegionIDCAsns = map[string][]int{
	"SG": {215859, 7473, 149440, 212336, 132203, 45102, 31898, 20473, 14061},
	"HK": {149440, 139659, 979, 212336, 55933, 209554, 61112, 42960},
	"JP": {212336, 51847, 9370, 3258, 205548, 142433, 61112},
	"US": {906, 1054, 25820, 979, 149440, 20473},
	"KR": {132203, 20473, 31898},
	"TW": {212336, 38136, 142433, 54801, 131642},
	"EU": {24940, 16276, 149440, 20473, 14061, 51167},
}

// RegionResAsns 家宽 ISP ASN 列表（保留小比例探索真家宽）。
var RegionResAsns = map[string][]int{
	"SG": {3758, 4657, 55430, 4773, 17547, 9506, 18106},
	"HK": {4760, 9269, 9304, 4515},
	"JP": {2527, 17511, 4713, 17676, 2516},
	"US": {7018, 7922, 22773, 20115, 701},
	"KR": {4766, 9318, 3786},
	"TW": {3462, 9924, 4780},
	"EU": {3320, 1136, 5089, 12322},
}

// RegionSeedCIDRs 公开常见高密度 /24 引导段，用于同段邻居扩散。
var RegionSeedCIDRs = map[string][]string{
	"SG": {"8.219.185.0/24", "45.77.33.0/24", "43.134.62.0/24", "5.223.93.0/24"},
	"HK": {"42.200.230.0/24", "42.200.173.0/24", "219.76.13.0/24", "119.236.162.0/24"},
	"JP": {"45.192.203.0/24", "61.124.15.0/24"},
	"US": {"23.236.77.0/24", "143.203.80.0/24", "186.241.105.0/24"},
	"KR": {"136.0.246.0/24"},
	"TW": {"165.154.194.0/24"},
	"EU": {},
}

// RegionCountryCodes 地区到公开源 ISO 国码集合映射。
var RegionCountryCodes = map[string]map[string]bool{
	"SG": {"SG": true},
	"HK": {"HK": true},
	"JP": {"JP": true},
	"US": {"US": true},
	"KR": {"KR": true},
	"TW": {"TW": true},
	"EU": {
		"DE": true, "NL": true, "GB": true, "FR": true, "CH": true,
		"AT": true, "SE": true, "FI": true, "NO": true, "DK": true,
		"PL": true, "IT": true, "ES": true, "IE": true, "BE": true,
		"CZ": true, "RO": true, "LV": true, "LT": true, "EE": true,
	},
}

// RegionPresets 合并后的 7 大地区 ASN 列表（兼容外部校验与地区合法性检查）。
var RegionPresets = map[string][]int{
	"SG": {215859, 7473, 149440, 212336, 132203, 45102, 31898, 20473, 14061, 3758, 4657, 55430, 4773, 17547, 9506, 18106},
	"HK": {149440, 139659, 979, 212336, 55933, 209554, 61112, 42960, 4760, 9269, 9304, 4515},
	"JP": {212336, 51847, 9370, 3258, 205548, 142433, 61112, 2527, 17511, 4713, 17676, 2516},
	"US": {906, 1054, 25820, 979, 149440, 20473, 7018, 7922, 22773, 20115, 701},
	"KR": {132203, 20473, 31898, 4766, 9318, 3786},
	"TW": {212336, 38136, 142433, 54801, 131642, 3462, 9924, 4780},
	"EU": {24940, 16276, 149440, 20473, 14061, 51167, 3320, 1136, 5089, 12322},
}

// Config 存储守护进程的持久化配置。
type Config struct {
	Strategy               string   `json:"strategy"`
	Regions                []string `json:"regions"`
	DailyLimitMB           int      `json:"daily_limit_mb"`
	CellularLimitMB        int      `json:"cellular_limit_mb"`
	MinBatteryPct          int      `json:"min_battery_pct"`
	MaxTempDeciDeg         int      `json:"max_temp_decideg"`
	MaxLoad1m              float64  `json:"max_load_1m"`
	ProbeMode              string   `json:"probe_mode"`
	SNIHost                string   `json:"sni_host"`
	ProbePath              string   `json:"probe_path"`
	ExpectStatus           int      `json:"expect_status"`
	ExpectHeader           string   `json:"expect_header"`
	WsProbe                bool     `json:"ws_probe"`
	WsPath                 string   `json:"ws_path"`
	MaxRTTMs               int      `json:"max_rtt_ms"`
	MaxFraudScore          int      `json:"max_fraud_score"`
	OnlyResidential        bool     `json:"only_residential"`
	IncludeCFOfficial      bool     `json:"include_cf_official"`
	WorkerURL              string   `json:"worker_url"`
	Port                   int      `json:"port"`
	BatchUploadCount       int      `json:"batch_upload_count"`
	BatchUploadIntervalSec int      `json:"batch_upload_interval_sec"`
	CooldownDays           int      `json:"cooldown_days"`
	SeenPruneDays          int      `json:"seen_prune_days"`
}

// DataPaths 汇总数据目录下的全部文件路径。
type DataPaths struct {
	Dir           string
	Config        string
	ConfigDefault string
	Secret        string
	State         string
	Seen          string
	Hits          string
	ExportExtra   string
	PendingUpload string
	ASNCache      string
	FeedsCache    string
	CustomTargets string
	DaemonLock    string
	OnceLock      string
	Disabled      string
}

// NewDataPaths 根据根目录构造路径集合。
func NewDataPaths(dir string) DataPaths {
	return DataPaths{
		Dir:           dir,
		Config:        filepath.Join(dir, "config.json"),
		ConfigDefault: filepath.Join(dir, "config.default.json"),
		Secret:        filepath.Join(dir, "secret.conf"),
		State:         filepath.Join(dir, "state.json"),
		Seen:          filepath.Join(dir, "seen_ips.tsv"),
		Hits:          filepath.Join(dir, "hits.jsonl"),
		ExportExtra:   filepath.Join(dir, "export_extra.txt"),
		PendingUpload: filepath.Join(dir, "pending_upload.txt"),
		ASNCache:      filepath.Join(dir, "asn_cache.json"),
		FeedsCache:    filepath.Join(dir, "public_feeds_cache.json"),
		CustomTargets: filepath.Join(dir, "custom_targets.txt"),
		DaemonLock:    filepath.Join(dir, "daemon.lock"),
		OnceLock:      filepath.Join(dir, "once.lock"),
		Disabled:      filepath.Join(dir, "disabled"),
	}
}

// DefaultConfig 返回零硬编码私有信息的开源默认配置。
func DefaultConfig() Config {
	return Config{
		Strategy:               "eco",
		Regions:                slices.Clone(RegionOrder),
		DailyLimitMB:           12,
		CellularLimitMB:        3,
		MinBatteryPct:          30,
		MaxTempDeciDeg:         390,
		MaxLoad1m:              20.0,
		ProbeMode:              "GENERIC_TRACE",
		SNIHost:                "",
		ProbePath:              "/cdn-cgi/trace",
		ExpectStatus:           200,
		ExpectHeader:           "",
		WsProbe:                true,
		WsPath:                 "/",
		MaxRTTMs:               1000,
		MaxFraudScore:          60,
		OnlyResidential:        false,
		IncludeCFOfficial:      false,
		WorkerURL:              "",
		Port:                   443,
		BatchUploadCount:       5,
		BatchUploadIntervalSec: 1800,
		CooldownDays:           30,
		SeenPruneDays:          35,
	}
}

// ValidateConfig 校验配置项取值范围与安全性，拒绝负值、非法协议或注入字符。
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	switch cfg.Strategy {
	case "eco", "wifi_charging", "balanced":
	default:
		return fmt.Errorf("invalid strategy: %q", cfg.Strategy)
	}
	switch cfg.ProbeMode {
	case "GENERIC_TRACE", "CUSTOM_HTTP":
	default:
		return fmt.Errorf("invalid probe_mode: %q", cfg.ProbeMode)
	}
	if cfg.DailyLimitMB < 1 || cfg.DailyLimitMB > 5000 {
		return fmt.Errorf("daily_limit_mb out of range (1..5000): %d", cfg.DailyLimitMB)
	}
	if cfg.CellularLimitMB < 0 || cfg.CellularLimitMB > cfg.DailyLimitMB {
		return fmt.Errorf("cellular_limit_mb out of range (0..%d): %d", cfg.DailyLimitMB, cfg.CellularLimitMB)
	}
	if cfg.MinBatteryPct < 0 || cfg.MinBatteryPct > 100 {
		return fmt.Errorf("min_battery_pct out of range (0..100): %d", cfg.MinBatteryPct)
	}
	if cfg.MaxTempDeciDeg < 200 || cfg.MaxTempDeciDeg > 600 {
		return fmt.Errorf("max_temp_decideg out of range (200..600): %d", cfg.MaxTempDeciDeg)
	}
	if cfg.MaxLoad1m <= 0 || cfg.MaxLoad1m > 64 {
		return fmt.Errorf("max_load_1m out of range (0..64]: %.2f", cfg.MaxLoad1m)
	}
	if cfg.ExpectStatus < 100 || cfg.ExpectStatus > 599 {
		return fmt.Errorf("expect_status out of range (100..599): %d", cfg.ExpectStatus)
	}
	if cfg.MaxRTTMs < 100 || cfg.MaxRTTMs > 10000 {
		return fmt.Errorf("max_rtt_ms out of range (100..10000): %d", cfg.MaxRTTMs)
	}
	if cfg.MaxFraudScore < 0 || cfg.MaxFraudScore > 100 {
		return fmt.Errorf("max_fraud_score out of range (0..100): %d", cfg.MaxFraudScore)
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("port out of range (1..65535): %d", cfg.Port)
	}
	if cfg.BatchUploadCount < 1 || cfg.BatchUploadCount > 1000 {
		return fmt.Errorf("batch_upload_count out of range (1..1000): %d", cfg.BatchUploadCount)
	}
	if cfg.BatchUploadIntervalSec < 60 || cfg.BatchUploadIntervalSec > 86400*7 {
		return fmt.Errorf("batch_upload_interval_sec out of range (60..604800): %d", cfg.BatchUploadIntervalSec)
	}
	if cfg.CooldownDays < 1 || cfg.CooldownDays > 365 {
		return fmt.Errorf("cooldown_days out of range (1..365): %d", cfg.CooldownDays)
	}
	if cfg.SeenPruneDays < cfg.CooldownDays || cfg.SeenPruneDays > 730 {
		return fmt.Errorf("seen_prune_days out of range (%d..730): %d", cfg.CooldownDays, cfg.SeenPruneDays)
	}
	if hasASCIIControl(cfg.SNIHost) || strings.ContainsAny(cfg.SNIHost, " \t/@:") {
		return errors.New("sni_host contains invalid characters")
	}
	if hasASCIIControl(cfg.ExpectHeader) {
		return errors.New("expect_header contains control characters")
	}
	if cfg.ProbePath == "" {
		cfg.ProbePath = "/cdn-cgi/trace"
	}
	if !strings.HasPrefix(cfg.ProbePath, "/") || hasASCIIControl(cfg.ProbePath) || strings.ContainsAny(cfg.ProbePath, " \t") {
		return errors.New("probe_path must start with / and contain no whitespace or control characters")
	}
	if cfg.WsPath == "" {
		cfg.WsPath = "/"
	}
	if !strings.HasPrefix(cfg.WsPath, "/") || hasASCIIControl(cfg.WsPath) || strings.ContainsAny(cfg.WsPath, " \t") {
		return errors.New("ws_path must start with / and contain no whitespace or control characters")
	}
	if cfg.WorkerURL != "" {
		cfg.WorkerURL = strings.TrimRight(strings.TrimSpace(cfg.WorkerURL), "/")
		u, err := url.Parse(cfg.WorkerURL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid worker_url: %q", cfg.WorkerURL)
		}
		if u.Scheme == "https" {
			// 允许 https://
		} else if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
			// 仅本地回环地址允许 http:// 用于调试与单元测试
		} else {
			return fmt.Errorf("worker_url must use https:// (got %q)", u.Scheme)
		}
	}
	// 规范化并去重地区列表。
	seen := make(map[string]bool, len(cfg.Regions))
	cleanRegions := make([]string, 0, len(cfg.Regions))
	for _, r := range cfg.Regions {
		code := strings.ToUpper(strings.TrimSpace(r))
		if _, ok := RegionPresets[code]; !ok {
			return fmt.Errorf("unknown region: %q", r)
		}
		if !seen[code] {
			seen[code] = true
			cleanRegions = append(cleanRegions, code)
		}
	}
	if len(cleanRegions) == 0 {
		return errors.New("regions cannot be empty")
	}
	cfg.Regions = cleanRegions
	return nil
}

// LoadConfig 优先加载 config.json，缺失时回退 config.default.json 与内置默认值。
func LoadConfig(paths DataPaths) (Config, error) {
	cfg := DefaultConfig()
	candidates := []string{paths.ConfigDefault, paths.Config}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return cfg, err
		}
		if len(strings.TrimSpace(string(data))) == 0 {
			continue
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("parse %s: %w", p, err)
		}
		if p == paths.Config {
			break
		}
	}
	if err := ValidateConfig(&cfg); err != nil {
		// 配置异常时记录错误并拒绝运行无效参数。
		return cfg, err
	}
	return cfg, nil
}

// ApplyConfigPatch 在现有配置上增量合并 JSON 补丁并校验（深拷贝 Regions 切片防失败污染 base）。
func ApplyConfigPatch(base Config, patchJSON []byte) (Config, error) {
	cfg := base
	cfg.Regions = slices.Clone(base.Regions)
	if err := json.Unmarshal(patchJSON, &cfg); err != nil {
		return base, fmt.Errorf("invalid config json: %w", err)
	}
	if err := ValidateConfig(&cfg); err != nil {
		return base, err
	}
	return cfg, nil
}

// hasASCIIControl 检查字符串是否包含 ASCII 控制字符 (<0x20 或 0x7f)。
func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isLoopbackHost 判断主机是否为本地回环地址。
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// SaveConfig 原子写入 config.json。
func SaveConfig(paths DataPaths, cfg Config) error {
	if err := ValidateConfig(&cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(paths.Dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(paths.Config, data, 0644)
}

// ReadToken 读取 secret.conf 中的 Bearer Token（兼容纯文本与 TOKEN=... 格式，不剥离引号）。
func ReadToken(paths DataPaths) string {
	data, err := os.ReadFile(paths.Secret)
	if err != nil {
		return ""
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return ""
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(line), "TOKEN=") {
			return strings.TrimSpace(line[6:])
		}
		return line
	}
	return ""
}

// WriteToken 将 Token 以严格 0600 权限原子写入 secret.conf。
func WriteToken(paths DataPaths, raw string) error {
	token := strings.TrimSpace(raw)
	if strings.ContainsAny(token, "\r\n\x00") {
		return errors.New("token contains invalid control characters")
	}
	if err := os.MkdirAll(paths.Dir, 0700); err != nil {
		return err
	}
	if token == "" {
		return writeFileAtomic(paths.Secret, []byte{}, 0600)
	}
	return writeFileAtomic(paths.Secret, []byte("TOKEN="+token+"\n"), 0600)
}

// TokenMeta 返回脱敏状态（是否已配置及长度），绝不返回明文。
func TokenMeta(paths DataPaths) (bool, int) {
	tok := ReadToken(paths)
	return tok != "", len(tok)
}

// CustomTargets 解析 custom_targets.txt 中的自定义 ASN / CIDR / IP[:Port]。
type CustomTargets struct {
	ASNs  []int
	CIDRs []string
	IPs   []string
}

// LoadCustomTargets 读取并解析可选的 custom_targets.txt。
func LoadCustomTargets(path string) CustomTargets {
	var out CustomTargets
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "AS") {
			if n, err := strconv.Atoi(strings.TrimSpace(line[2:])); err == nil && n > 0 {
				out.ASNs = append(out.ASNs, n)
			}
			continue
		}
		if n, err := strconv.Atoi(line); err == nil && n > 0 {
			out.ASNs = append(out.ASNs, n)
			continue
		}
		if strings.Contains(line, "/") {
			out.CIDRs = append(out.CIDRs, line)
			continue
		}
		out.IPs = append(out.IPs, line)
	}
	return out
}

// IsDisabled 检查运行目录或模块目录下是否存在停用哨兵文件。
func IsDisabled(paths DataPaths) bool {
	if _, err := os.Stat(paths.Disabled); err == nil {
		return true
	}
	// 仅在默认生产数据目录时联动模块根目录的 disable 标记。
	if filepath.Clean(paths.Dir) == filepath.Clean(DefaultDataDir) {
		if _, err := os.Stat(filepath.Join(ModuleDirPath, "disable")); err == nil {
			return true
		}
	}
	return false
}
