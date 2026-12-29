package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// StatusOutput 定义 --status 输出的脱敏状态 JSON（严禁包含明文 Token）。
type StatusOutput struct {
	Version          string   `json:"version"`
	Running          bool     `json:"running"`
	Probing          bool     `json:"probing"`
	PID              int      `json:"pid"`
	Disabled         bool     `json:"disabled"`
	TokenConfigured  bool     `json:"token_configured"`
	TokenLen         int      `json:"token_len"`
	Config           Config   `json:"config"`
	State            State    `json:"state"`
	PendingCount     int      `json:"pending_count"`
	HitsCount        int      `json:"hits_count"`
	ResidentialCount int      `json:"residential_count"`
	IPv4Count        int      `json:"ipv4_count"`
	IPv6Count        int      `json:"ipv6_count"`
	WsOKCount        int      `json:"ws_ok_count"`
	Hits             []Hit    `json:"hits"`
	ExtraLines       []string `json:"extra_lines"`
}

func main() {
	InitAndroidRuntime()

	dataDirFlag := flag.String("data-dir", DefaultDataDir, "data directory path")
	daemonFlag := flag.Bool("daemon", false, "run silent background scheduler loop")
	onceFlag := flag.Bool("once", false, "run one micro-pulse probe cycle")
	uploadNowFlag := flag.Bool("upload-now", false, "force batch upload pending hits")
	statusFlag := flag.Bool("status", false, "print redacted status JSON")
	setConfigFlag := flag.String("set-config", "", "merge JSON config patch and save")
	setTokenStdinFlag := flag.Bool("set-token-stdin", false, "read Bearer token from stdin and save 0600 secret.conf")
	clearHitsFlag := flag.Bool("clear-hits", false, "clear hits.jsonl, export_extra.txt and pending_upload.txt")
	clearSeenFlag := flag.Bool("clear-seen", false, "clear seen_ips.tsv cooldown pool")
	versionFlag := flag.Bool("version", false, "print daemon version")
	flag.Parse()

	// 在 chdir("/") 前先把 --data-dir 解析为绝对路径，避免相对路径失联。
	absDataDir, err := filepath.Abs(*dataDirFlag)
	if err != nil {
		absDataDir = *dataDirFlag
	}
	// 启动即切到根目录，绝不占用 /data 挂载点。
	_ = os.Chdir("/")

	if *versionFlag {
		fmt.Println(DaemonVersion)
		return
	}

	paths := NewDataPaths(absDataDir)
	_ = os.MkdirAll(paths.Dir, 0700)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch {
	case *setTokenStdinFlag:
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			fatalJSON("read_stdin_failed", err)
		}
		if err := WriteToken(paths, string(raw)); err != nil {
			fatalJSON("write_token_failed", err)
		}
		ok, length := TokenMeta(paths)
		printJSON(map[string]any{"ok": true, "token_configured": ok, "token_len": length})

	case *setConfigFlag != "":
		cur, err := LoadConfig(paths)
		if err != nil {
			cur = DefaultConfig()
		}
		updated, err := ApplyConfigPatch(cur, []byte(*setConfigFlag))
		if err != nil {
			fatalJSON("invalid_config", err)
		}
		if err := SaveConfig(paths, updated); err != nil {
			fatalJSON("save_config_failed", err)
		}
		printJSON(map[string]any{"ok": true, "config": updated})

	case *clearHitsFlag:
		lk, err := acquireFileLock(paths.OnceLock)
		if err != nil {
			printJSON(map[string]any{"ok": false, "code": "busy", "error": "busy"})
			os.Exit(1)
		}
		defer releaseFileLock(lk)
		_ = writeFileAtomic(paths.Hits, []byte{}, 0644)
		_ = writeFileAtomic(paths.ExportExtra, []byte{}, 0644)
		_ = writeFileAtomic(paths.PendingUpload, []byte{}, 0644)
		s := LoadState(paths)
		s.TotalHits = 0
		s.ResidentialHits = 0
		_ = SaveState(paths, s)
		printJSON(map[string]any{"ok": true})

	case *clearSeenFlag:
		lk, err := acquireFileLock(paths.OnceLock)
		if err != nil {
			printJSON(map[string]any{"ok": false, "code": "busy", "error": "busy"})
			os.Exit(1)
		}
		defer releaseFileLock(lk)
		_ = writeFileAtomic(paths.Seen, []byte{}, 0644)
		s := LoadState(paths)
		s.SeenCount = 0
		_ = SaveState(paths, s)
		printJSON(map[string]any{"ok": true})

	case *statusFlag:
		cfg, err := LoadConfig(paths)
		if err != nil {
			cfg = DefaultConfig()
		}
		state := LoadState(paths)
		hits := LoadHits(paths.Hits)
		sortHitsWithMaxRTT(hits, cfg.MaxRTTMs)
		pending := LoadPending(paths.PendingUpload)
		tokOK, tokLen := TokenMeta(paths)

		resCount := 0
		ipv4Count := 0
		ipv6Count := 0
		wsOKCount := 0
		for _, h := range hits {
			if h.IsResidential {
				resCount++
			}
			switch h.ExitIPFamily {
			case "ipv4":
				ipv4Count++
			case "ipv6":
				ipv6Count++
			}
			if h.WsOK {
				wsOKCount++
			}
		}
		showHits := hits
		if len(showHits) > 50 {
			showHits = showHits[:50]
		}
		extraLines := make([]string, 0, len(hits))
		for _, h := range hits {
			extraLines = append(extraLines, FormatExportLine(h))
		}
		// 通过尝试获取 daemon.lock / once.lock 判断守护与探测是否真正在运行，避免僵尸 PID 误报。
		running := false
		if lk, err := acquireFileLock(paths.DaemonLock); err == nil {
			releaseFileLock(lk)
			running = false
		} else {
			running = true
		}
		probing := false
		if lk, err := acquireFileLock(paths.OnceLock); err == nil {
			releaseFileLock(lk)
			probing = false
		} else {
			probing = true
		}

		out := StatusOutput{
			Version:          DaemonVersion,
			Running:          running,
			Probing:          probing,
			PID:              state.DaemonPID,
			Disabled:         IsDisabled(paths),
			TokenConfigured:  tokOK,
			TokenLen:         tokLen,
			Config:           cfg,
			State:            state,
			PendingCount:     len(pending),
			HitsCount:        len(hits),
			ResidentialCount: resCount,
			IPv4Count:        ipv4Count,
			IPv6Count:        ipv6Count,
			WsOKCount:        wsOKCount,
			Hits:             showHits,
			ExtraLines:       extraLines,
		}
		if out.Hits == nil {
			out.Hits = []Hit{}
		}
		if out.ExtraLines == nil {
			out.ExtraLines = []string{}
		}
		printJSON(out)

	case *uploadNowFlag:
		lk, err := acquireFileLock(paths.OnceLock)
		if err != nil {
			printJSON(map[string]any{"ok": false, "code": "busy", "error": "busy"})
			os.Exit(1)
		}
		defer releaseFileLock(lk)
		cfg, err := LoadConfig(paths)
		if err != nil {
			fatalJSON("config_error", err)
		}
		state := LoadState(paths)
		hits := LoadHits(paths.Hits)
		meter := NewTrafficMeter(state.Date, state.TodayTotalBytes, state.TodayCellBytes)
		env := ProbeEnv()
		meter.SetCellular(env.Network == "cellular")
		meter.SetLimits(cfg.DailyLimitMB, cfg.CellularLimitMB)
		dialer := NewCountingDialer(meter, 5*time.Second)

		uploaded, err := UploadPending(ctx, paths, cfg, &state, hits, dialer, true)
		dateStr, totalB, cellB := meter.Snapshot()
		state.Date = dateStr
		state.TodayTotalBytes = totalB
		state.TodayCellBytes = cellB
		_ = SaveState(paths, state)
		if err != nil {
			printJSON(map[string]any{"ok": false, "uploaded": uploaded, "error": err.Error(), "pending_count": len(LoadPending(paths.PendingUpload))})
			os.Exit(1)
		}
		printJSON(map[string]any{"ok": true, "uploaded": uploaded, "pending_count": len(LoadPending(paths.PendingUpload))})

	case *onceFlag:
		res, err := RunOnce(ctx, paths, "manual")
		if err != nil {
			printJSON(map[string]any{"ok": false, "result": res, "error": err.Error()})
			os.Exit(1)
		}
		printJSON(map[string]any{"ok": true, "result": res})

	case *daemonFlag:
		if err := RunDaemon(ctx, paths); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}

	default:
		flag.Usage()
		os.Exit(2)
	}
}

func printJSON(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		fmt.Println(`{"ok":false,"error":"marshal_failed"}`)
		return
	}
	fmt.Println(string(b))
}

func fatalJSON(code string, err error) {
	msg := strings.ReplaceAll(err.Error(), "\n", " ")
	b, _ := json.Marshal(map[string]any{"ok": false, "code": code, "error": msg})
	fmt.Println(string(b))
	os.Exit(1)
}
