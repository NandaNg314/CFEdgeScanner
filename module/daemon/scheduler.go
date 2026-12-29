package main

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// StrategyPlan 定义单次微脉冲探测的并发、速率、预算与休眠间隔。
type StrategyPlan struct {
	Allowed   bool
	Reason    string
	Interval  time.Duration
	MaxIPs    int
	TCPConc   int
	TLSConc   int
	RatePerS  int
	EarlyStop int
}

// ComputeStrategyPlan 根据策略档位、网络类型与充电/温度状态生成执行计划。
func ComputeStrategyPlan(cfg Config, env EnvSnapshot) StrategyPlan {
	isChargingCool := env.Charging && (env.TempDeciDeg <= 0 || env.TempDeciDeg < 360)

	switch cfg.Strategy {
	case "wifi_charging":
		if env.Network == "wifi" && env.Charging {
			return StrategyPlan{
				Allowed:   true,
				Interval:  15 * time.Minute,
				MaxIPs:    300,
				TCPConc:   6,
				TLSConc:   3,
				RatePerS:  10,
				EarlyStop: 4,
			}
		}
		return StrategyPlan{
			Allowed:  false,
			Reason:   "waiting_wifi_charging",
			Interval: 15 * time.Minute,
		}

	case "balanced":
		if env.Network == "wifi" {
			return StrategyPlan{
				Allowed:   true,
				Interval:  15 * time.Minute,
				MaxIPs:    260,
				TCPConc:   6,
				TLSConc:   3,
				RatePerS:  10,
				EarlyStop: 4,
			}
		}
		return StrategyPlan{
			Allowed:   true,
			Interval:  45 * time.Minute,
			MaxIPs:    80,
			TCPConc:   4,
			TLSConc:   2,
			RatePerS:  4,
			EarlyStop: 2,
		}

	default: // eco
		if env.Network == "wifi" {
			if isChargingCool {
				return StrategyPlan{
					Allowed:   true,
					Interval:  15 * time.Minute,
					MaxIPs:    280,
					TCPConc:   6,
					TLSConc:   3,
					RatePerS:  10,
					EarlyStop: 4,
				}
			}
			return StrategyPlan{
				Allowed:   true,
				Interval:  25 * time.Minute,
				MaxIPs:    160,
				TCPConc:   6,
				TLSConc:   3,
				RatePerS:  6,
				EarlyStop: 4,
			}
		}
		return StrategyPlan{
			Allowed:   true,
			Interval:  60 * time.Minute,
			MaxIPs:    60,
			TCPConc:   4,
			TLSConc:   2,
			RatePerS:  4,
			EarlyStop: 2,
		}
	}
}

// BuildWeightedRotation 生成加权地区轮转序列（SG/HK/JP/US 享 2 倍权重）。
func BuildWeightedRotation(selected []string) []string {
	selMap := make(map[string]bool, len(selected))
	for _, r := range selected {
		selMap[strings.ToUpper(strings.TrimSpace(r))] = true
	}
	var rot []string
	for _, code := range RegionOrder {
		if !selMap[code] {
			continue
		}
		rot = append(rot, code)
		if CoreRegions[code] {
			rot = append(rot, code)
		}
	}
	if len(rot) == 0 {
		return []string{"SG"}
	}
	return rot
}

// PickNextRegion 按轮转游标选择本轮地区并返回新游标。
func PickNextRegion(selected []string, cursor int) (string, int) {
	rot := BuildWeightedRotation(selected)
	if cursor < 0 {
		cursor = 0
	}
	region := rot[cursor%len(rot)]
	return region, (cursor + 1) % len(rot)
}

// RunResult 单轮微脉冲探测结果摘要。
type RunResult struct {
	Reason      string        `json:"reason"`
	Network     string        `json:"network"`
	Region      string        `json:"region"`
	Scanned     int           `json:"scanned"`
	CleanHits   int           `json:"clean_hits"`
	ResHits     int           `json:"residential_hits"`
	Uploaded    int           `json:"uploaded"`
	DurationMs  int64         `json:"duration_ms"`
	NextSleep   time.Duration `json:"-"`
	NextSleepS  int64         `json:"next_sleep_sec"`
	SkippedGate bool          `json:"skipped_gate"`
}

// RunOnce 执行一次有界微脉冲探测与攒批上传尝试。
func RunOnce(ctx context.Context, paths DataPaths, trigger string) (RunResult, error) {
	start := time.Now()
	lock, err := acquireFileLock(paths.OnceLock)
	if err != nil {
		return RunResult{Reason: "busy", NextSleep: 2 * time.Minute, NextSleepS: 120}, nil
	}
	defer releaseFileLock(lock)

	cfg, err := LoadConfig(paths)
	if err != nil {
		return RunResult{Reason: "config_error", NextSleep: 15 * time.Minute, NextSleepS: 900}, err
	}
	state := LoadState(paths)

	if IsDisabled(paths) {
		state.LastRunReason = "disabled"
		state.LastRunTS = start.Unix()
		_ = SaveState(paths, state)
		return RunResult{Reason: "disabled", NextSleep: 15 * time.Minute, NextSleepS: 900, SkippedGate: true}, nil
	}

	env := ProbeEnv()
	state.BatteryPct = env.BatteryPct
	state.Charging = env.Charging
	state.TempDeciDeg = env.TempDeciDeg
	state.Load1m = env.Load1m
	state.Network = env.Network

	meter := NewTrafficMeter(state.Date, state.TodayTotalBytes, state.TodayCellBytes)
	meter.SetCellular(env.Network == "cellular")
	meter.SetLimits(cfg.DailyLimitMB, cfg.CellularLimitMB)

	// 手动触发也严格遵守每日流量封顶，防止误操作超额。
	if ok, capReason := meter.CheckBudget(cfg.DailyLimitMB, cfg.CellularLimitMB); !ok {
		sleep := durationUntilNextMidnight()
		state.LastRunTS = start.Unix()
		state.LastRunReason = capReason
		state.LastRunNetwork = env.Network
		state.NextRunTS = time.Now().Add(sleep).Unix()
		_ = SaveState(paths, state)
		return RunResult{Reason: capReason, Network: env.Network, NextSleep: sleep, NextSleepS: int64(sleep.Seconds()), SkippedGate: true}, nil
	}

	if allowed, reason := EvaluateGate(env, cfg); !allowed {
		sleep := 15 * time.Minute
		if reason == "offline" {
			sleep = 10 * time.Minute
		}
		state.LastRunTS = start.Unix()
		state.LastRunReason = reason
		state.LastRunNetwork = env.Network
		state.NextRunTS = time.Now().Add(sleep).Unix()
		_ = SaveState(paths, state)
		return RunResult{Reason: reason, Network: env.Network, NextSleep: sleep, NextSleepS: int64(sleep.Seconds()), SkippedGate: true}, nil
	}

	plan := ComputeStrategyPlan(cfg, env)
	if !plan.Allowed && trigger != "manual" {
		state.LastRunTS = start.Unix()
		state.LastRunReason = plan.Reason
		state.LastRunNetwork = env.Network
		state.NextRunTS = time.Now().Add(plan.Interval).Unix()
		_ = SaveState(paths, state)
		return RunResult{Reason: plan.Reason, Network: env.Network, NextSleep: plan.Interval, NextSleepS: int64(plan.Interval.Seconds()), SkippedGate: true}, nil
	}
	// 手动触发在 wifi_charging 策略下退化为轻量探测，但仍受预算与门禁保护。
	if !plan.Allowed && trigger == "manual" {
		plan = StrategyPlan{
			Allowed:   true,
			Interval:  15 * time.Minute,
			MaxIPs:    60,
			TCPConc:   4,
			TLSConc:   2,
			RatePerS:  4,
			EarlyStop: 2,
		}
	}

	region, nextCursor := PickNextRegion(cfg.Regions, state.RegionCursor)
	state.RegionCursor = nextCursor

	nowUnix := start.Unix()
	seenActive, seenTotal, _ := LoadSeen(paths.Seen, cfg.CooldownDays, cfg.SeenPruneDays, nowUnix)
	state.SeenCount = seenTotal

	dialer := NewCountingDialer(meter, TCPProbeTimeout)
	asnClient := NewASNClient(paths.ASNCache, dialer)

	// 汇总自定义目标与当前轮转地区 ASN 前缀。
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	custom := LoadCustomTargets(paths.CustomTargets)
	candidates := make([]string, 0, plan.MaxIPs)
	candPort := make(map[string]int, len(custom.IPs))

	for _, rawIP := range custom.IPs {
		host := rawIP
		port := cfg.Port
		if h, pStr, err := net.SplitHostPort(rawIP); err == nil {
			host = h
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
				port = p
			}
		}
		if IsFilteredIP(host) {
			continue
		}
		if _, cool := seenActive[host]; cool {
			continue
		}
		candPort[host] = port
		candidates = append(candidates, host)
		if len(candidates) >= plan.MaxIPs {
			break
		}
	}

	var cidrs []string
	cidrs = append(cidrs, custom.CIDRs...)
	targetASNs := append([]int{}, custom.ASNs...)
	if asns, ok := RegionPresets[region]; ok {
		targetASNs = append(targetASNs, asns...)
	}
	// 每轮随机挑最多 3 个 ASN 刷新/抽取，进一步控制元数据请求流量。
	rng.Shuffle(len(targetASNs), func(i, j int) {
		targetASNs[i], targetASNs[j] = targetASNs[j], targetASNs[i]
	})
	if len(targetASNs) > 3 {
		targetASNs = targetASNs[:3]
	}
	for _, asn := range targetASNs {
		if ctx.Err() != nil {
			break
		}
		if ok, _ := meter.CheckBudget(cfg.DailyLimitMB, cfg.CellularLimitMB); !ok {
			break
		}
		pfxs, err := asnClient.FetchPrefixes(ctx, asn)
		if err == nil {
			cidrs = append(cidrs, pfxs...)
		}
	}

	remaining := plan.MaxIPs - len(candidates)
	if remaining > 0 && len(cidrs) > 0 {
		sampled := SampleAcrossSlash24(cidrs, remaining, seenActive, rng)
		candidates = append(candidates, sampled...)
	}

	if len(candidates) == 0 {
		dur := time.Since(start).Milliseconds()
		dateStr, totalB, cellB := meter.Snapshot()
		state.Date = dateStr
		state.TodayTotalBytes = totalB
		state.TodayCellBytes = cellB
		state.LastRunTS = start.Unix()
		state.LastRunReason = "no_candidates"
		state.LastRunNetwork = env.Network
		state.LastRunRegion = region
		state.LastRunDurationMs = dur
		state.NextRunTS = time.Now().Add(plan.Interval).Unix()
		_ = SaveState(paths, state)
		return RunResult{
			Reason:     "no_candidates",
			Network:    env.Network,
			Region:     region,
			DurationMs: dur,
			NextSleep:  plan.Interval,
			NextSleepS: int64(plan.Interval.Seconds()),
		}, nil
	}

	// 获取本机公网 IP 以拦截 self_exit 假出口节点。
	selfIP := FetchSelfIP(ctx, &state, dialer)

	// 有界并发 + 限速 + 随机抖动（80~180ms）+ 早停。
	tcpConc := max(1, plan.TCPConc)
	tlsSem := make(chan struct{}, max(1, plan.TLSConc))
	jobs := make(chan string, len(candidates))
	for _, ip := range candidates {
		jobs <- ip
	}
	close(jobs)

	var (
		mu        sync.Mutex
		scannedIP []string
		newHits   []Hit
		cleanCnt  atomic.Int32
		resCnt    atomic.Int32
		stopFlag  atomic.Bool
		stopCause atomic.Value
	)
	stopCause.Store("ok")

	rateInterval := time.Second / time.Duration(max(1, plan.RatePerS))
	ticker := time.NewTicker(rateInterval)
	defer ticker.Stop()

	pctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for w := 0; w < tcpConc; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			localRng := rand.New(rand.NewSource(time.Now().UnixNano() + int64(workerID)*7919))
			for {
				if stopFlag.Load() || pctx.Err() != nil {
					return
				}
				ip, ok := <-jobs
				if !ok {
					return
				}
				if okBudget, capReason := meter.CheckBudget(cfg.DailyLimitMB, cfg.CellularLimitMB); !okBudget {
					stopCause.Store(capReason)
					stopFlag.Store(true)
					cancel()
					return
				}
				// 全局限速 + 80~180ms 随机抖动平滑发包。
				select {
				case <-ticker.C:
				case <-pctx.Done():
					return
				}
				jitter := time.Duration(80+localRng.Intn(101)) * time.Millisecond
				jt := time.NewTimer(jitter)
				select {
				case <-jt.C:
				case <-pctx.Done():
					jt.Stop()
					return
				}

				port := cfg.Port
				if p, has := candPort[ip]; has {
					port = p
				}

				mu.Lock()
				scannedIP = append(scannedIP, ip)
				mu.Unlock()

				if _, err := TCPReachable(pctx, ip, port, dialer); err != nil {
					continue
				}

				// 进入 TLS 初筛信号量。
				select {
				case tlsSem <- struct{}{}:
				case <-pctx.Done():
					return
				}
				colo, rttMs, wsOK, pass := ProbeHTTPAndWS(pctx, ip, port, cfg, dialer)
				if !pass {
					<-tlsSem
					continue
				}
				info, ipErr := ProbeIPPure(pctx, ip, port, dialer)
				<-tlsSem
				if ipErr != nil {
					continue
				}
				isSelf := selfIP != "" && info.IP == selfIP
				if isSelf {
					continue // 拦截 self_exit 假出口
				}
				if info.FraudScore > cfg.MaxFraudScore {
					continue
				}
				if cfg.OnlyResidential && !info.IsResidential {
					continue
				}

				hit := Hit{
					IP:            ip,
					Port:          port,
					RTTMs:         rttMs,
					Colo:          colo,
					CountryCode:   info.CountryCode,
					ASN:           info.ASN,
					Org:           info.AsOrg,
					FraudScore:    info.FraudScore,
					IsResidential: info.IsResidential,
					IsBroadcast:   info.IsBroadcast,
					ExitIP:        info.IP,
					IsSelfExit:    false,
					ProbeMode:     cfg.ProbeMode,
					WsOK:          wsOK,
					Timestamp:     time.Now().Unix(),
					Region:        region,
				}
				mu.Lock()
				newHits = append(newHits, hit)
				mu.Unlock()
				if info.IsResidential {
					resCnt.Add(1)
				}
				if int(cleanCnt.Add(1)) >= plan.EarlyStop {
					stopCause.Store("early_stop_clean")
					stopFlag.Store(true)
					cancel()
					return
				}
			}
		}(w)
	}
	wg.Wait()

	// 持久化本轮冷却记录与命中结果。
	_ = AppendSeen(paths.Seen, scannedIP, time.Now().Unix())
	existingHits := LoadHits(paths.Hits)
	allHits, _ := MergeAndSaveHits(paths, existingHits, newHits)
	if len(newHits) > 0 {
		lines := make([]string, 0, len(newHits))
		for _, h := range newHits {
			lines = append(lines, FormatExportLine(h))
		}
		_ = AppendPending(paths.PendingUpload, lines)
	}

	// 统计累计与家宽数量。
	resTotal := int64(0)
	for _, h := range allHits {
		if h.IsResidential {
			resTotal++
		}
	}

	reasonStr, _ := stopCause.Load().(string)
	if reasonStr == "" {
		reasonStr = "ok"
	}

	// 若因流量硬封顶停止，跳过上报以防超额消耗。
	uploaded := 0
	if reasonStr != "daily_traffic_cap" && reasonStr != "cellular_traffic_cap" {
		uploaded, _ = UploadPending(ctx, paths, cfg, &state, allHits, dialer, false)
	}

	dateStr, totalB, cellB := meter.Snapshot()
	dur := time.Since(start).Milliseconds()

	nextSleep := plan.Interval
	if reasonStr == "daily_traffic_cap" || reasonStr == "cellular_traffic_cap" {
		nextSleep = durationUntilNextMidnight()
	}

	state.Date = dateStr
	state.TodayTotalBytes = totalB
	state.TodayCellBytes = cellB
	state.TodayScanned += len(scannedIP)
	state.TotalScanned += int64(len(scannedIP))
	state.TotalHits = int64(len(allHits))
	state.ResidentialHits = resTotal
	state.SeenCount = seenTotal + len(scannedIP)
	state.LastRunTS = start.Unix()
	state.LastRunReason = reasonStr
	state.LastRunDurationMs = dur
	state.LastRunNetwork = env.Network
	state.LastRunRegion = region
	state.LastRunScanned = len(scannedIP)
	state.LastRunHits = len(newHits)
	state.NextRunTS = time.Now().Add(nextSleep).Unix()
	_ = SaveState(paths, state)

	return RunResult{
		Reason:     reasonStr,
		Network:    env.Network,
		Region:     region,
		Scanned:    len(scannedIP),
		CleanHits:  len(newHits),
		ResHits:    int(resCnt.Load()),
		Uploaded:   uploaded,
		DurationMs: dur,
		NextSleep:  nextSleep,
		NextSleepS: int64(nextSleep.Seconds()),
	}, nil
}

func durationUntilNextMidnight() time.Duration {
	now := time.Now()
	next := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 2, 0, 0, now.Location())
	d := time.Until(next)
	if d < 5*time.Minute {
		return 5 * time.Minute
	}
	// 上限 1 小时唤醒复核一次日期与状态（零流量），避免长时间状态过期。
	if d > time.Hour {
		return time.Hour
	}
	return d
}

// RunDaemon 零 WakeLock 的单线程休眠调度循环，仅依赖 CLOCK_MONOTONIC 定时器。
func RunDaemon(ctx context.Context, paths DataPaths) error {
	lock, err := acquireFileLock(paths.DaemonLock)
	if err != nil {
		return fmt.Errorf("daemon already running: %w", err)
	}
	defer releaseFileLock(lock)

	state := LoadState(paths)
	state.DaemonPID = os.Getpid()
	state.Running = true
	_ = SaveState(paths, state)

	defer func() {
		// 短暂尝试获取 once.lock 以防覆盖并发写入的 state.json。
		var lk *os.File
		for i := 0; i < 10; i++ {
			if f, err := acquireFileLock(paths.OnceLock); err == nil {
				lk = f
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if lk != nil {
			defer releaseFileLock(lk)
		}
		s := LoadState(paths)
		if s.DaemonPID == os.Getpid() {
			s.Running = false
			s.DaemonPID = 0
			_ = SaveState(paths, s)
		}
	}()

	// 首次启动先短暂礼让 3 秒，随后按门禁与策略执行微脉冲。
	nextWait := 3 * time.Second
	for {
		timer := time.NewTimer(nextWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}

		res, _ := RunOnce(ctx, paths, "schedule")
		if ctx.Err() != nil {
			return nil
		}
		if res.NextSleep <= 0 {
			nextWait = 15 * time.Minute
		} else {
			nextWait = res.NextSleep
		}
	}
}
