package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	MaxHitsStored = 200
)

// State 持久化运行态、流量账本、轮转游标与最近一次执行摘要。
type State struct {
	Date              string  `json:"date"`
	TodayTotalBytes   int64   `json:"today_total_bytes"`
	TodayCellBytes    int64   `json:"today_cell_bytes"`
	TodayScanned      int     `json:"today_scanned"`
	TotalScanned      int64   `json:"total_scanned"`
	TotalHits         int64   `json:"total_hits"`
	ResidentialHits   int64   `json:"residential_hits"`
	SeenCount         int     `json:"seen_count"`
	RegionCursor      int     `json:"region_cursor"`
	LastRunTS         int64   `json:"last_run_ts"`
	LastRunReason     string  `json:"last_run_reason"`
	LastRunDurationMs int64   `json:"last_run_duration_ms"`
	LastRunNetwork    string  `json:"last_run_network"`
	LastRunRegion     string  `json:"last_run_region"`
	LastRunScanned       int     `json:"last_run_scanned"`
	LastRunHits          int     `json:"last_run_hits"`
	LastRunFilteredSlow  int     `json:"last_run_filtered_slow"`
	LastRunFilteredFraud int     `json:"last_run_filtered_fraud"`
	LastRunFilteredRes   int     `json:"last_run_filtered_res"`
	LastRunFilteredSelf  int     `json:"last_run_filtered_self"`
	LastRunWsOK          int     `json:"last_run_ws_ok"`
	LastUploadTS         int64   `json:"last_upload_ts"`
	LastUploadStatus  string  `json:"last_upload_status"`
	LastUploadCount   int     `json:"last_upload_count"`
	SelfIP            string  `json:"self_ip"`
	SelfIPTS          int64   `json:"self_ip_ts"`
	NextRunTS         int64   `json:"next_run_ts"`
	BatteryPct        int     `json:"battery_pct"`
	Charging          bool    `json:"charging"`
	TempDeciDeg       int     `json:"temp_decideg"`
	Load1m            float64 `json:"load_1m"`
	Network           string  `json:"network"`
	WorkerStatus      string  `json:"worker_status"`
	DaemonPID         int     `json:"daemon_pid"`
	Running           bool    `json:"running"`
	UpdatedAt         int64   `json:"updated_at"`
}

// writeFileAtomic 通过同目录临时文件 + Sync + Rename 实现原子落盘，避免断电/强杀损坏数据。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// LoadState 读取 state.json，缺失时返回默认状态。
func LoadState(paths DataPaths) State {
	s := State{
		Date:       time.Now().Format("2006-01-02"),
		BatteryPct: -1,
		Network:    "unknown",
	}
	data, err := os.ReadFile(paths.State)
	if err != nil {
		return s
	}
	_ = json.Unmarshal(data, &s)
	today := time.Now().Format("2006-01-02")
	if s.Date != today {
		s.Date = today
		s.TodayTotalBytes = 0
		s.TodayCellBytes = 0
		s.TodayScanned = 0
	}
	return s
}

// SaveState 原子保存 state.json。
func SaveState(paths DataPaths, s State) error {
	s.UpdatedAt = time.Now().Unix()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(paths.State, data, 0644)
}

// LoadSeen 加载 seen_ips.tsv，返回处于冷却期内的 IP 集合，并自动清理超期记录。
func LoadSeen(path string, cooldownDays, pruneDays int, nowUnix int64) (map[string]int64, int, error) {
	cooldownCutoff := nowUnix - int64(cooldownDays)*86400
	pruneCutoff := nowUnix - int64(pruneDays)*86400

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]int64{}, 0, nil
		}
		return nil, 0, err
	}
	defer f.Close()

	kept := make(map[string]int64)
	active := make(map[string]int64)
	pruned := false
	totalLines := 0

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		totalLines++
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			pruned = true
			continue
		}
		ip := strings.TrimSpace(parts[0])
		ts, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil || ip == "" {
			pruned = true
			continue
		}
		if ts < pruneCutoff {
			pruned = true
			continue
		}
		if prev, ok := kept[ip]; !ok || ts > prev {
			kept[ip] = ts
		}
		if ts >= cooldownCutoff {
			if prev, ok := active[ip]; !ok || ts > prev {
				active[ip] = ts
			}
		}
	}

	if err := sc.Err(); err != nil {
		return active, len(kept), err
	}

	// 当发现超期记录或严重重复行时重写文件以保持磁盘紧凑。
	if pruned || totalLines > len(kept)+200 {
		var sb strings.Builder
		for ip, ts := range kept {
			sb.WriteString(ip)
			sb.WriteByte('\t')
			sb.WriteString(strconv.FormatInt(ts, 10))
			sb.WriteByte('\n')
		}
		_ = writeFileAtomic(path, []byte(sb.String()), 0644)
	}
	return active, len(kept), nil
}

// AppendSeen 追加本轮已探测 IP 到 seen_ips.tsv。
func AppendSeen(path string, ips []string, nowUnix int64) error {
	if len(ips) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	var sb strings.Builder
	tsStr := strconv.FormatInt(nowUnix, 10)
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		sb.WriteString(ip)
		sb.WriteByte('\t')
		sb.WriteString(tsStr)
		sb.WriteByte('\n')
	}
	_, err = f.WriteString(sb.String())
	return err
}

// FormatExportLine 生成 extra.txt 标准格式 ip:port#cc=XX。
func FormatExportLine(h Hit) string {
	cc := strings.ToUpper(strings.TrimSpace(h.CountryCode))
	if cc == "" {
		cc = "XX"
	}
	return fmt.Sprintf("%s:%d#cc=%s", h.IP, h.Port, cc)
}

// NormalizeHit 为旧版记录补齐 exit_ip_family 字段。
func NormalizeHit(h *Hit) {
	if h == nil {
		return
	}
	if h.ExitIPFamily == "" && h.ExitIP != "" {
		h.ExitIPFamily = ExitIPFamily(h.ExitIP)
	}
}

// LoadHits 读取 hits.jsonl。
func LoadHits(path string) []Hit {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var hits []Hit
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var h Hit
		if err := json.Unmarshal([]byte(line), &h); err == nil && h.IP != "" {
			NormalizeHit(&h)
			hits = append(hits, h)
		}
	}
	return hits
}

// MergeAndSaveHits 按 ip:port 去重保留最新记录，使用默认延迟门槛排序，最多保留 200 条。
func MergeAndSaveHits(paths DataPaths, existing, added []Hit) ([]Hit, error) {
	return MergeAndSaveHitsWithMaxRTT(paths, existing, added, DefaultMaxRTTMs)
}

// MergeAndSaveHitsWithMaxRTT 按 ip:port 去重并依速度门槛、纯 IPv4 出口优先、家宽与欺诈分排序，最多保留 200 条。
func MergeAndSaveHitsWithMaxRTT(paths DataPaths, existing, added []Hit, maxRTTMs int) ([]Hit, error) {
	byKey := make(map[string]Hit, len(existing)+len(added))
	for _, h := range existing {
		NormalizeHit(&h)
		k := fmt.Sprintf("%s:%d", h.IP, h.Port)
		byKey[k] = h
	}
	for _, h := range added {
		NormalizeHit(&h)
		k := fmt.Sprintf("%s:%d", h.IP, h.Port)
		if prev, ok := byKey[k]; !ok || h.Timestamp >= prev.Timestamp {
			byKey[k] = h
		}
	}
	merged := make([]Hit, 0, len(byKey))
	for _, h := range byKey {
		merged = append(merged, h)
	}
	sortHitsWithMaxRTT(merged, maxRTTMs)
	if len(merged) > MaxHitsStored {
		merged = merged[:MaxHitsStored]
	}

	var sb strings.Builder
	for _, h := range merged {
		b, err := json.Marshal(h)
		if err != nil {
			continue
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := writeFileAtomic(paths.Hits, []byte(sb.String()), 0644); err != nil {
		return merged, err
	}
	if err := SaveExportExtra(paths.ExportExtra, merged); err != nil {
		return merged, err
	}
	return merged, nil
}

func exitFamilyRank(h Hit) int {
	fam := h.ExitIPFamily
	if fam == "" && h.ExitIP != "" {
		fam = ExitIPFamily(h.ExitIP)
	}
	switch fam {
	case "ipv4":
		return 0
	case "ipv6":
		return 1
	default:
		return 2
	}
}

func sortHits(hits []Hit) {
	sortHitsWithMaxRTT(hits, DefaultMaxRTTMs)
}

func sortHitsWithMaxRTT(hits []Hit, maxRTTMs int) {
	sort.Slice(hits, func(i, j int) bool {
		// 1. 超过 max_rtt_ms 的历史慢节点沉底
		if maxRTTMs > 0 {
			slowI := hits[i].RTTMs > int64(maxRTTMs)
			slowJ := hits[j].RTTMs > int64(maxRTTMs)
			if slowI != slowJ {
				return !slowI
			}
		}
		// 2. 纯 IPv4 直连出口优先于 IPv6（规避 IPv6 假 fraud_score=0 挤占榜首）及未知地址族
		fi, fj := exitFamilyRank(hits[i]), exitFamilyRank(hits[j])
		if fi != fj {
			return fi < fj
		}
		// 3. 家宽优先于机房
		if hits[i].IsResidential != hits[j].IsResidential {
			return hits[i].IsResidential
		}
		// 4. 已知合法欺诈分 (>=0) 优先于未知 (-1)，再按分数升序
		knownI := hits[i].FraudScore >= 0
		knownJ := hits[j].FraudScore >= 0
		if knownI != knownJ {
			return knownI
		}
		if hits[i].FraudScore != hits[j].FraudScore {
			return hits[i].FraudScore < hits[j].FraudScore
		}
		// 5. 通过 RFC 6455 WS 101 验证优先
		if hits[i].WsOK != hits[j].WsOK {
			return hits[i].WsOK
		}
		// 6. 延迟升序，最后按时间倒序
		if hits[i].RTTMs != hits[j].RTTMs {
			return hits[i].RTTMs < hits[j].RTTMs
		}
		return hits[i].Timestamp > hits[j].Timestamp
	})
}

// SaveExportExtra 原子写出 export_extra.txt。
func SaveExportExtra(path string, hits []Hit) error {
	var sb strings.Builder
	seen := make(map[string]struct{}, len(hits))
	for _, h := range hits {
		line := FormatExportLine(h)
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(sb.String()), 0644)
}

// LoadPending 读取 pending_upload.txt 中去重后的待上传行。
func LoadPending(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}
	return out
}

// SavePending 原子写回 pending_upload.txt。
func SavePending(path string, lines []string) error {
	if len(lines) == 0 {
		return writeFileAtomic(path, []byte{}, 0644)
	}
	var sb strings.Builder
	seen := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(sb.String()), 0644)
}

// AppendPending 合并新增行到 pending_upload.txt。
func AppendPending(path string, added []string) error {
	if len(added) == 0 {
		return nil
	}
	cur := LoadPending(path)
	cur = append(cur, added...)
	return SavePending(path, cur)
}
