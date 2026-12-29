package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFilterAndDNSCount(t *testing.T) {
	if len(cfOfficialCIDRs) != 15 {
		t.Fatalf("expected 15 CF official CIDRs, got %d", len(cfOfficialCIDRs))
	}
	if len(publicDNSList) != 25 {
		t.Fatalf("expected 25 public DNS IPs, got %d", len(publicDNSList))
	}

	blocked := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "100.64.0.1",
		"169.254.1.1", "224.0.0.1", "240.0.0.1", "198.18.0.1", "192.0.2.10",
		"104.16.0.1", "172.64.10.20", "173.245.48.1", "131.0.72.5",
		"1.1.1.1", "8.8.8.8", "9.9.9.9", "223.5.5.5", "114.114.114.114", "185.222.222.222",
	}
	for _, ip := range blocked {
		if !IsFilteredIP(ip) {
			t.Errorf("expected %s to be filtered", ip)
		}
	}

	allowed := []string{"203.116.5.10", "45.76.10.20", "118.24.33.44", "150.109.1.2"}
	for _, ip := range allowed {
		if IsFilteredIP(ip) {
			t.Errorf("expected %s to be allowed", ip)
		}
	}
}

func TestSampleAcrossSlash24(t *testing.T) {
	cidrs := []string{"150.109.0.0/21", "45.76.0.0/22"}
	exclude := map[string]int64{"150.109.0.5": time.Now().Unix()}
	rng := rand.New(rand.NewSource(42))
	got := SampleAcrossSlash24(cidrs, 12, exclude, rng)
	if len(got) != 12 {
		t.Fatalf("expected 12 sampled IPs, got %d", len(got))
	}
	slash24s := map[string]bool{}
	for _, ip := range got {
		if ip == "150.109.0.5" {
			t.Fatalf("excluded IP appeared: %s", ip)
		}
		if IsFilteredIP(ip) {
			t.Fatalf("filtered IP appeared: %s", ip)
		}
		parts := strings.Split(ip, ".")
		slash24s[strings.Join(parts[:3], ".")] = true
	}
	if len(slash24s) < 10 {
		t.Fatalf("expected wide /24 dispersion (>=10), got %d", len(slash24s))
	}
}

func TestTrafficMeterAndBudget(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.Local)
	m := NewTrafficMeter(now.Format("2006-01-02"), 0, 0)
	m.nowFn = func() time.Time { return now }

	m.SetCellular(false)
	m.Add(512 * 1024)
	if ok, reason := m.CheckBudget(1, 1); !ok || reason != "" {
		t.Fatalf("unexpected cap: %v %s", ok, reason)
	}

	m.SetCellular(true)
	m.Add(1024 * 1024)
	if ok, reason := m.CheckBudget(12, 1); ok || reason != "cellular_traffic_cap" {
		t.Fatalf("expected cellular_traffic_cap, got %v %s", ok, reason)
	}

	// Test total daily cap on Wi-Fi
	m.SetCellular(false)
	m.Add(12 * 1024 * 1024)
	if ok, reason := m.CheckBudget(12, 3); ok || reason != "daily_traffic_cap" {
		t.Fatalf("expected daily_traffic_cap, got %v %s", ok, reason)
	}

	// Date rollover resets counters
	now = now.Add(24 * time.Hour)
	date, total, cell := m.Snapshot()
	if date != "2026-12-30" || total != 0 || cell != 0 {
		t.Fatalf("expected rollover reset, got %s %d %d", date, total, cell)
	}
}

func TestCountingDialerOverhead(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(buf[:n])
	}()

	m := NewTrafficMeter(time.Now().Format("2006-01-02"), 0, 0)
	d := NewCountingDialer(m, 2*time.Second)
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	_, _ = conn.Read(buf)
	_ = conn.Close()

	_, total, _ := m.Snapshot()
	expected := int64(HeaderOverheadPerConn + 4 + 4)
	if total != expected {
		t.Fatalf("expected %d counted bytes, got %d", expected, total)
	}
}

func TestEnvParsingAndGate(t *testing.T) {
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n" +
		"rmnet_data0\t00000000\t0101010A\t0003\t0\t0\t10\t00000000\n"
	iface := ParseProcNetRoute(route)
	if iface != "wlan0" {
		t.Fatalf("expected wlan0, got %q", iface)
	}
	if ClassifyInterface(iface) != "wifi" {
		t.Fatalf("expected wifi classification")
	}
	if ClassifyInterface("rmnet_data1") != "cellular" || ClassifyInterface("ccmni0") != "cellular" {
		t.Fatalf("expected cellular classification")
	}
	if ClassifyInterface("") != "offline" {
		t.Fatalf("expected offline classification")
	}
	if got := ParseIPRouteOutput("default via 192.168.1.1 dev wlan0 proto dhcp"); got != "wlan0" {
		t.Fatalf("expected wlan0 from ip route, got %q", got)
	}
	if got := ParseLoadAvg("2.35 1.90 1.20 2/310 1234"); got != 2.35 {
		t.Fatalf("expected load 2.35, got %v", got)
	}

	cfg := DefaultConfig()
	if ok, r := EvaluateGate(EnvSnapshot{Network: "offline"}, cfg); ok || r != "offline" {
		t.Fatalf("expected offline gate, got %v %s", ok, r)
	}
	if ok, r := EvaluateGate(EnvSnapshot{Network: "wifi", BatteryPct: 20, Charging: false}, cfg); ok || r != "low_battery" {
		t.Fatalf("expected low_battery gate, got %v %s", ok, r)
	}
	if ok, _ := EvaluateGate(EnvSnapshot{Network: "wifi", BatteryPct: 20, Charging: true, TempDeciDeg: 320, Load1m: 1.0}, cfg); !ok {
		t.Fatalf("expected charging device to bypass low_battery gate")
	}
	if ok, r := EvaluateGate(EnvSnapshot{Network: "wifi", BatteryPct: 80, TempDeciDeg: 390, Load1m: 1.0}, cfg); ok || r != "high_temp" {
		t.Fatalf("expected high_temp gate, got %v %s", ok, r)
	}
	if ok, r := EvaluateGate(EnvSnapshot{Network: "wifi", BatteryPct: 80, TempDeciDeg: 300, Load1m: 22.5}, cfg); ok || r != "high_cpu_load" {
		t.Fatalf("expected high_cpu_load gate, got %v %s", ok, r)
	}
}

func TestProbeVerifiers(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Server", "cloudflare")
	hdr.Set("Cf-Ray", "9012345678abcdef-SIN")
	body := "fl=12f34\nh=example.com\nip=203.0.113.10\ncolo=SIN\n"

	colo, ok := VerifyGenericTrace(200, hdr, body, "example.com")
	if !ok || colo != "SIN" {
		t.Fatalf("expected generic trace pass SIN, got %v %q", ok, colo)
	}
	if _, ok := VerifyGenericTrace(200, hdr, body, "other.com"); ok {
		t.Fatalf("expected host mismatch failure")
	}

	hdr.Set("Location", "/login")
	colo, ok = VerifyCustomHTTP(302, hdr, 302, "/login")
	if !ok || colo != "SIN" {
		t.Fatalf("expected custom http pass SIN, got %v %q", ok, colo)
	}
	if _, ok := VerifyCustomHTTP(200, hdr, 302, "/login"); ok {
		t.Fatalf("expected status mismatch failure")
	}
	if _, ok := VerifyCustomHTTP(302, hdr, 302, "/missing"); ok {
		t.Fatalf("expected header mismatch failure")
	}

	// RFC 6455 known test vector
	want := "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got := ComputeWsAccept("dGhlIHNhbXBsZSBub25jZQ=="); got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}

	info, err := ParseIPPureJSON([]byte(`{"ip":"1.2.3.4","fraudScore":12,"isResidential":true,"isBroadcast":false,"countryCode":"sg","asn":3758,"asOrganization":"Singtel"}`))
	if err != nil || !info.IsResidential || info.CountryCode != "SG" || info.FraudScore != 12 {
		t.Fatalf("unexpected ippure parse result: %+v err=%v", info, err)
	}
}

func TestConfigValidationAndTokenSecurity(t *testing.T) {
	cfg := DefaultConfig()
	if err := ValidateConfig(&cfg); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	badCases := []string{
		`{"daily_limit_mb":-1}`,
		`{"cellular_limit_mb":99}`,
		`{"strategy":"turbo"}`,
		`{"worker_url":"javascript:alert(1)"}`,
		`{"worker_url":"http://ingest.example.com"}`,
		`{"worker_url":"http://10.0.0.1:8080"}`,
		`{"probe_path":"/health\u0007"}`,
		`{"ws_path":"/ws\r\nX-Test:1"}`,
		`{"sni_host":"bad/host.com"}`,
		`{"sni_host":"user@host.com"}`,
		`{"sni_host":"host.com:443"}`,
		`{"expect_header":"ok\u0000bad"}`,
		`{"port":70000}`,
		`{"regions":[]}`,
		`{"regions":["MARS"]}`,
	}
	for _, tc := range badCases {
		if _, err := ApplyConfigPatch(cfg, []byte(tc)); err == nil {
			t.Errorf("expected error for patch %s", tc)
		}
	}

	// 允许 https:// 与本地回环 http://
	goodURLs := []string{
		`{"worker_url":"https://ingest.example.com"}`,
		`{"worker_url":"http://127.0.0.1:8787"}`,
		`{"worker_url":"http://localhost:8787"}`,
	}
	for _, tc := range goodURLs {
		if _, err := ApplyConfigPatch(cfg, []byte(tc)); err != nil {
			t.Errorf("expected valid patch %s, got err=%v", tc, err)
		}
	}

	dir := t.TempDir()
	paths := NewDataPaths(dir)
	secret := `"tok_test_example_secret_value_12345"`
	if err := WriteToken(paths, secret); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(paths.Secret)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 permission, got %o", fi.Mode().Perm())
		}
	}
	// ReadToken 不剥离首尾引号
	if got := ReadToken(paths); got != secret {
		t.Fatalf("token roundtrip mismatch: got %q want %q", got, secret)
	}
	ok, length := TokenMeta(paths)
	if !ok || length != len(secret) {
		t.Fatalf("unexpected token meta: %v %d", ok, length)
	}
	outBytes, _ := json.Marshal(StatusOutput{
		Version:         DaemonVersion,
		TokenConfigured: ok,
		TokenLen:        length,
		Config:          cfg,
	})
	if strings.Contains(string(outBytes), secret) {
		t.Fatalf("status output leaked token")
	}
}

func TestStorageSeenAndHits(t *testing.T) {
	dir := t.TempDir()
	paths := NewDataPaths(dir)
	now := time.Now().Unix()

	// Write old (>35d), cooldown (10d), and fresh (1d) entries
	content := strings.Join([]string{
		"1.2.3.4\t" + strconv.FormatInt(now-40*86400, 10),
		"5.6.7.8\t" + strconv.FormatInt(now-10*86400, 10),
		"9.10.11.12\t" + strconv.FormatInt(now-32*86400, 10),
	}, "\n") + "\n"
	if err := os.WriteFile(paths.Seen, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	active, total, err := LoadSeen(paths.Seen, 30, 35, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := active["5.6.7.8"]; !ok {
		t.Fatalf("expected 5.6.7.8 in active cooldown")
	}
	if _, ok := active["9.10.11.12"]; ok {
		t.Fatalf("expected 9.10.11.12 expired from 30d cooldown")
	}
	if total != 2 {
		t.Fatalf("expected 2 kept after >35d prune, got %d", total)
	}

	hits := []Hit{
		{IP: "20.20.20.1", Port: 443, CountryCode: "JP", FraudScore: 5, IsResidential: false, RTTMs: 40, Timestamp: now},
		{IP: "20.20.20.2", Port: 443, CountryCode: "SG", FraudScore: 20, IsResidential: true, RTTMs: 80, Timestamp: now},
	}
	merged, err := MergeAndSaveHits(paths, nil, hits)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 2 || !merged[0].IsResidential {
		t.Fatalf("expected residential hit sorted first, got %+v", merged)
	}
	extra, err := os.ReadFile(paths.ExportExtra)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(extra), "20.20.20.2:443#cc=SG") {
		t.Fatalf("unexpected export_extra content: %s", string(extra))
	}
}

func TestSchedulerStrategiesAndWeights(t *testing.T) {
	cfg := DefaultConfig()
	pEcoWifi := ComputeStrategyPlan(cfg, EnvSnapshot{Network: "wifi", Charging: false, TempDeciDeg: 320})
	if !pEcoWifi.Allowed || pEcoWifi.MaxIPs != 160 || pEcoWifi.RatePerS != 6 {
		t.Fatalf("unexpected eco wifi plan: %+v", pEcoWifi)
	}
	pEcoNight := ComputeStrategyPlan(cfg, EnvSnapshot{Network: "wifi", Charging: true, TempDeciDeg: 330})
	if !pEcoNight.Allowed || pEcoNight.MaxIPs != 280 || pEcoNight.RatePerS != 10 {
		t.Fatalf("unexpected eco charging plan: %+v", pEcoNight)
	}
	pEcoCell := ComputeStrategyPlan(cfg, EnvSnapshot{Network: "cellular"})
	if !pEcoCell.Allowed || pEcoCell.MaxIPs != 60 || pEcoCell.RatePerS != 4 {
		t.Fatalf("unexpected eco cellular plan: %+v", pEcoCell)
	}

	cfg.Strategy = "wifi_charging"
	pWC := ComputeStrategyPlan(cfg, EnvSnapshot{Network: "wifi", Charging: false})
	if pWC.Allowed || pWC.Reason != "waiting_wifi_charging" {
		t.Fatalf("expected wifi_charging sleep, got %+v", pWC)
	}

	cfg.Strategy = "balanced"
	pBal := ComputeStrategyPlan(cfg, EnvSnapshot{Network: "cellular"})
	if !pBal.Allowed || pBal.MaxIPs != 80 {
		t.Fatalf("unexpected balanced cellular plan: %+v", pBal)
	}

	rot := BuildWeightedRotation(RegionOrder)
	counts := map[string]int{}
	for _, r := range rot {
		counts[r]++
	}
	if counts["SG"] != 2 || counts["HK"] != 2 || counts["JP"] != 2 || counts["US"] != 2 {
		t.Fatalf("expected core regions 2x weight, got %v", counts)
	}
	if counts["KR"] != 1 || counts["TW"] != 1 || counts["EU"] != 1 {
		t.Fatalf("expected secondary regions 1x weight, got %v", counts)
	}
}

func TestUploaderBatchAndFailureRetention(t *testing.T) {
	dir := t.TempDir()
	paths := NewDataPaths(dir)
	token := "unit_test_bearer_token"
	_ = WriteToken(paths, token)
	_ = SavePending(paths.PendingUpload, []string{"20.20.20.1:443#cc=SG", "20.20.20.2:443#cc=JP"})

	var gotAuth string
	var gotRaw map[string]any
	failMode := true

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/ingest" {
			if failMode {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&gotRaw)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"accepted":2,"added":1,"duplicate":1,"rejected":0,"queue_count":1}`))
			return
		}
		if r.URL.Path == "/status" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"queue_count":0,"total_ingested":10,"last_consumed_at":"2026-12-29T12:31:56Z"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.WorkerURL = srv.URL
	cfg.BatchUploadCount = 5
	state := LoadState(paths)
	state.LastUploadTS = time.Now().Unix() // prevent interval trigger

	if ShouldUpload(2, state.LastUploadTS, time.Now().Unix(), cfg, false) {
		t.Fatalf("should not trigger upload before batch count or interval")
	}

	m := NewTrafficMeter(state.Date, 0, 0)
	d := NewCountingDialer(m, 2*time.Second)

	// Failure retains pending_upload.txt
	if _, err := UploadPending(context.Background(), paths, cfg, &state, nil, d, true); err == nil {
		t.Fatalf("expected upload failure on 500")
	}
	if len(LoadPending(paths.PendingUpload)) != 2 {
		t.Fatalf("pending items must be retained on failure")
	}

	// Success clears sent entries, strictly uses {"entries": [...]} and parses status summary
	failMode = false
	hits := []Hit{{IP: "20.20.20.1", Port: 443, CountryCode: "SG", IsResidential: true, FraudScore: 10}}
	n, err := UploadPending(context.Background(), paths, cfg, &state, hits, d, true)
	if err != nil || n != 2 {
		t.Fatalf("expected uploaded=2 err=nil, got n=%d err=%v", n, err)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if _, hasLines := gotRaw["lines"]; hasLines {
		t.Fatalf("payload must not contain legacy 'lines' field: %+v", gotRaw)
	}
	if _, hasItems := gotRaw["items"]; hasItems {
		t.Fatalf("payload must not contain legacy 'items' field: %+v", gotRaw)
	}
	entries, ok := gotRaw["entries"].([]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("expected entries array of len 2, got %+v", gotRaw)
	}
	if len(LoadPending(paths.PendingUpload)) != 0 {
		t.Fatalf("expected pending cleared after success")
	}
	if !strings.Contains(state.LastUploadStatus, "accepted=2") || !strings.Contains(state.LastUploadStatus, "added=1") {
		t.Fatalf("unexpected LastUploadStatus: %q", state.LastUploadStatus)
	}
	wantStatus := "queue=0 ingested=10 consumed=2026-12-29T12:31:56Z"
	if state.WorkerStatus != wantStatus {
		t.Fatalf("expected WorkerStatus %q, got %q", wantStatus, state.WorkerStatus)
	}
}

func TestUploaderChunking500AndPartialFailure(t *testing.T) {
	makeLines := func(n int) []string {
		lines := make([]string, 0, n)
		for i := 0; i < n; i++ {
			lines = append(lines, fmt.Sprintf("20.20.%d.%d:443#cc=SG", i/250, (i%250)+1))
		}
		return lines
	}

	// Case A: 600 条全部成功，自动拆成 500 + 100 两批
	dirA := t.TempDir()
	pathsA := NewDataPaths(dirA)
	_ = WriteToken(pathsA, "chunk_test_token")
	_ = SavePending(pathsA.PendingUpload, makeLines(600))

	var batchSizesA []int
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ingest" {
			var p IngestPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			batchSizesA = append(batchSizesA, len(p.Entries))
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"ok":true,"accepted":%d,"added":%d,"duplicate":0,"rejected":0,"queue_count":%d}`, len(p.Entries), len(p.Entries), len(p.Entries))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"queue_count":600,"total_ingested":600,"last_consumed_at":""}`))
	}))
	defer srvA.Close()

	cfgA := DefaultConfig()
	cfgA.WorkerURL = srvA.URL
	stateA := LoadState(pathsA)
	dA := NewCountingDialer(NewTrafficMeter(stateA.Date, 0, 0), 2*time.Second)

	n, err := UploadPending(context.Background(), pathsA, cfgA, &stateA, nil, dA, true)
	if err != nil || n != 600 {
		t.Fatalf("expected 600 uploaded err=nil, got n=%d err=%v", n, err)
	}
	if len(batchSizesA) != 2 || batchSizesA[0] != 500 || batchSizesA[1] != 100 {
		t.Fatalf("expected batches [500 100], got %v", batchSizesA)
	}
	if len(LoadPending(pathsA.PendingUpload)) != 0 {
		t.Fatalf("expected pending cleared after 600 upload")
	}

	// Case B: 第 1 批 (500) 成功、第 2 批 (100) 返回 500，仅保留第 2 批 100 条
	dirB := t.TempDir()
	pathsB := NewDataPaths(dirB)
	_ = WriteToken(pathsB, "chunk_test_token")
	allLines := makeLines(600)
	_ = SavePending(pathsB.PendingUpload, allLines)

	callIdx := 0
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ingest" {
			callIdx++
			var p IngestPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			if callIdx == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"ok":true,"accepted":%d,"added":%d,"duplicate":0,"rejected":0,"queue_count":%d}`, len(p.Entries), len(p.Entries), len(p.Entries))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvB.Close()

	cfgB := DefaultConfig()
	cfgB.WorkerURL = srvB.URL
	stateB := LoadState(pathsB)
	dB := NewCountingDialer(NewTrafficMeter(stateB.Date, 0, 0), 2*time.Second)

	n, err = UploadPending(context.Background(), pathsB, cfgB, &stateB, nil, dB, true)
	if err == nil || n != 500 {
		t.Fatalf("expected partial upload n=500 with error, got n=%d err=%v", n, err)
	}
	rem := LoadPending(pathsB.PendingUpload)
	if len(rem) != 100 || rem[0] != allLines[500] || rem[99] != allLines[599] {
		t.Fatalf("expected exact remaining 100 entries, got len=%d", len(rem))
	}

	// Case C: 全部被 Worker 硬拒绝（ok=true, accepted=0, rejected=2）仍移除避免死卡
	dirC := t.TempDir()
	pathsC := NewDataPaths(dirC)
	_ = WriteToken(pathsC, "chunk_test_token")
	_ = SavePending(pathsC.PendingUpload, []string{"bad-1", "bad-2"})

	srvC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"accepted":0,"added":0,"duplicate":0,"rejected":2,"queue_count":0}`))
	}))
	defer srvC.Close()

	cfgC := DefaultConfig()
	cfgC.WorkerURL = srvC.URL
	stateC := LoadState(pathsC)
	dC := NewCountingDialer(NewTrafficMeter(stateC.Date, 0, 0), 2*time.Second)

	if _, err := UploadPending(context.Background(), pathsC, cfgC, &stateC, nil, dC, true); err != nil {
		t.Fatalf("expected hard-rejected batch to be acknowledged, got err=%v", err)
	}
	if len(LoadPending(pathsC.PendingUpload)) != 0 {
		t.Fatalf("expected queue cleared after ok=true rejected=2")
	}
	if !strings.Contains(stateC.LastUploadStatus, "rejected=2") {
		t.Fatalf("expected rejected=2 in status, got %q", stateC.LastUploadStatus)
	}
}

func TestASNClientFallbackAndCache(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "asn_cache.json")

	ripeHits := 0
	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ripeHits++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ripeSrv.Close()

	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("AS3758\n150.109.0.0/22\n2001:db8::/32\n45.76.0.0/22\n"))
	}))
	defer backupSrv.Close()

	m := NewTrafficMeter(time.Now().Format("2006-01-02"), 0, 0)
	client := NewASNClient(cachePath, NewCountingDialer(m, 2*time.Second))
	client.RipeBaseURL = ripeSrv.URL + "/?asn=%d"
	client.BackupBaseURL = backupSrv.URL + "/?asn=%d"

	pfxs, err := client.FetchPrefixes(context.Background(), 3758)
	if err != nil {
		t.Fatalf("expected fallback success, got %v", err)
	}
	if len(pfxs) != 2 || pfxs[0] != "150.109.0.0/22" {
		t.Fatalf("unexpected prefixes: %v", pfxs)
	}

	// Second call hits 7d cache without calling RIPE again
	pfxs2, err := client.FetchPrefixes(context.Background(), 3758)
	if err != nil || len(pfxs2) != 2 || ripeHits != 1 {
		t.Fatalf("expected cache hit with ripeHits=1, got ripeHits=%d pfxs=%v err=%v", ripeHits, pfxs2, err)
	}
}

func TestDialerBudgetBlockAndFailedOverhead(t *testing.T) {
	// 1. 拨号失败计入 FailedDialOverhead (100B)
	m := NewTrafficMeter(time.Now().Format("2006-01-02"), 0, 0)
	m.SetLimits(1, 1)
	d := NewCountingDialer(m, 300*time.Millisecond)
	// 先找一个空闲端口立刻关闭确保拨号被拒绝
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	if _, err := d.DialContext(context.Background(), "tcp", closedAddr); err == nil {
		t.Fatalf("expected dial error on closed port")
	}
	_, total, _ := m.Snapshot()
	if total != FailedDialOverhead {
		t.Fatalf("expected failed dial overhead %d, got %d", FailedDialOverhead, total)
	}

	// 2. 达到流量上限后，拨号前置拦截零发包
	m.Add(1024 * 1024)
	if _, err := d.DialContext(context.Background(), "tcp", closedAddr); err == nil {
		t.Fatalf("expected budget exceeded error")
	} else if _, ok := err.(*BudgetExceededError); !ok {
		t.Fatalf("expected *BudgetExceededError, got %T: %v", err, err)
	}
}

func TestUploaderBlocksRedirect(t *testing.T) {
	dir := t.TempDir()
	paths := NewDataPaths(dir)
	_ = WriteToken(paths, "redirect_test_token")
	_ = SavePending(paths.PendingUpload, []string{"20.20.20.9:443#cc=SG"})

	targetHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()

	cfg := DefaultConfig()
	cfg.WorkerURL = redirSrv.URL
	state := LoadState(paths)
	m := NewTrafficMeter(state.Date, 0, 0)
	d := NewCountingDialer(m, 2*time.Second)

	if _, err := UploadPending(context.Background(), paths, cfg, &state, nil, d, true); err == nil {
		t.Fatalf("expected redirect response to be rejected")
	}
	if targetHit {
		t.Fatalf("uploader must NOT follow HTTP redirects")
	}
	if len(LoadPending(paths.PendingUpload)) != 1 {
		t.Fatalf("pending upload must be retained when redirect rejected")
	}
}

func TestAndroidRuntimeAndIfaceClassify(t *testing.T) {
	if ClassifyInterface("lo") != "offline" {
		t.Fatalf("expected lo -> offline")
	}
	if ClassifyInterface("dummy0") != "offline" {
		t.Fatalf("expected dummy0 -> offline")
	}
	if ClassifyInterface("dummy1") != "offline" {
		t.Fatalf("expected dummy1 -> offline")
	}
	if GetRootCAs() == nil {
		t.Fatalf("expected GetRootCAs() to return non-nil cert pool")
	}
	if parseResolvConfHasNameserver("") {
		t.Fatalf("empty resolv.conf must return false")
	}
	if parseResolvConfHasNameserver("# comment only\nsearch local\n") {
		t.Fatalf("comment-only resolv.conf must return false")
	}
	if !parseResolvConfHasNameserver("# dns\nnameserver 1.1.1.1\n") {
		t.Fatalf("valid resolv.conf must return true")
	}
}

func TestFeedsParserAndAllowCF(t *testing.T) {
	sample := strings.Join([]string{
		"# comment",
		"45.77.33.228",
		"45.192.203.14:8443:JP",
		"219.76.13.166#HK香港",
		"3.0.50.69:443#SG1 [tag]",
		"165.227.26.242:2087#CM | 美国 US | 165.227.26.242:2087",
		"23.236.77.172:80:US",
	}, "\n")
	parsed := ParseFeedLines(sample, "ANY")
	if len(parsed) != 5 {
		t.Fatalf("expected 5 parsed feed items (port 80 skipped), got %d: %+v", len(parsed), parsed)
	}
	want := []string{
		"45.77.33.228:443:ANY",
		"45.192.203.14:8443:JP",
		"219.76.13.166:443:HK",
		"3.0.50.69:443:SG",
		"165.227.26.242:2087:US",
	}
	for i, w := range want {
		got := fmt.Sprintf("%s:%d:%s", parsed[i].IP, parsed[i].Port, parsed[i].CC)
		if got != w {
			t.Fatalf("item %d: expected %s, got %s", i, w, got)
		}
	}

	cfIP := net.ParseIP("104.16.10.20")
	if !IsCFOfficialIP(cfIP) {
		t.Fatalf("expected 104.16.10.20 to be recognized as CF official")
	}
	if IsValidPublicIPv4WithOpt(cfIP, false) {
		t.Fatalf("CF official must be blocked when allowCF=false")
	}
	if !IsValidPublicIPv4WithOpt(cfIP, true) {
		t.Fatalf("CF official must be allowed when allowCF=true")
	}
	if IsValidPublicIPv4WithOpt(net.ParseIP("1.1.1.1"), true) {
		t.Fatalf("public DNS 1.1.1.1 must ALWAYS be blocked even when allowCF=true")
	}
	if IsValidPublicIPv4WithOpt(net.ParseIP("192.168.1.1"), true) {
		t.Fatalf("private IP must ALWAYS be blocked even when allowCF=true")
	}
	rng := rand.New(rand.NewSource(42))
	sampled := SampleAcrossSlash24WithOpt([]string{"104.16.0.0/24"}, 5, nil, rng, true)
	if len(sampled) != 5 {
		t.Fatalf("expected 5 CF official samples when allowCF=true, got %d", len(sampled))
	}
}

func TestConfigMaxRTTAndWsDefault(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MaxRTTMs != 1000 {
		t.Fatalf("expected default max_rtt_ms=1000, got %d", cfg.MaxRTTMs)
	}
	if !cfg.WsProbe {
		t.Fatalf("expected default ws_probe=true in v1.2.0")
	}
	if DaemonVersion != "1.2.0" {
		t.Fatalf("expected DaemonVersion=1.2.0, got %q", DaemonVersion)
	}
	for _, bad := range []string{`{"max_rtt_ms":0}`, `{"max_rtt_ms":50}`, `{"max_rtt_ms":20000}`} {
		if _, err := ApplyConfigPatch(cfg, []byte(bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
	updated, err := ApplyConfigPatch(cfg, []byte(`{"max_rtt_ms":650}`))
	if err != nil || updated.MaxRTTMs != 650 {
		t.Fatalf("expected max_rtt_ms=650, got %d err=%v", updated.MaxRTTMs, err)
	}
}

func TestRankingIPv4VsIPv6AndSlowDeprioritize(t *testing.T) {
	now := time.Now().Unix()
	hits := []Hit{
		// IPv6 exit with fake fraud_score=0 and low RTT must NOT beat clean pure IPv4 direct exit
		{IP: "20.20.20.1", Port: 443, ExitIP: "2a06:98c0:3600::103", FraudScore: 0, IsResidential: false, RTTMs: 90, Timestamp: now},
		// Slow IPv4 hit exceeding max_rtt_ms (1000ms) must sink below fast nodes
		{IP: "20.20.20.2", Port: 443, ExitIP: "203.0.113.2", FraudScore: 1, IsResidential: true, RTTMs: 1450, Timestamp: now},
		// Pure IPv4 clean IDC with ws_ok=false
		{IP: "20.20.20.3", Port: 443, ExitIP: "203.0.113.3", FraudScore: 18, IsResidential: false, WsOK: false, RTTMs: 120, Timestamp: now},
		// Pure IPv4 clean IDC with same score and ws_ok=true (must beat ws_ok=false)
		{IP: "20.20.20.4", Port: 443, ExitIP: "203.0.113.4", FraudScore: 18, IsResidential: false, WsOK: true, RTTMs: 250, Timestamp: now},
		// Pure IPv4 unknown fraud_score (-1) must rank below known valid fraud_score (>=0)
		{IP: "20.20.20.5", Port: 443, ExitIP: "203.0.113.5", FraudScore: -1, IsResidential: false, RTTMs: 80, Timestamp: now},
		// Pure IPv4 residential (must be #1)
		{IP: "20.20.20.6", Port: 443, ExitIP: "203.0.113.6", FraudScore: 22, IsResidential: true, RTTMs: 220, Timestamp: now},
	}

	dir := t.TempDir()
	paths := NewDataPaths(dir)
	merged, err := MergeAndSaveHitsWithMaxRTT(paths, nil, hits, 1000)
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{
		"20.20.20.6", // IPv4 residential
		"20.20.20.4", // IPv4 IDC known fraud=18 ws_ok=true
		"20.20.20.3", // IPv4 IDC known fraud=18 ws_ok=false
		"20.20.20.5", // IPv4 IDC unknown fraud=-1
		"20.20.20.1", // IPv6 fake fraud=0
		"20.20.20.2", // Slow legacy (>1000ms)
	}
	for i, wantIP := range wantOrder {
		if merged[i].IP != wantIP {
			t.Fatalf("rank %d: expected %s, got %s (full order: %+v)", i, wantIP, merged[i].IP, merged)
		}
	}
	if merged[0].ExitIPFamily != "ipv4" || merged[4].ExitIPFamily != "ipv6" {
		t.Fatalf("expected exit_ip_family backfill ipv4/ipv6, got %q / %q", merged[0].ExitIPFamily, merged[4].ExitIPFamily)
	}
}

func TestParseIPPureMissingFraudScore(t *testing.T) {
	missing, err := ParseIPPureJSON([]byte(`{"ip":"203.0.113.10","countryCode":"SG"}`))
	if err != nil || missing.FraudScore != -1 {
		t.Fatalf("expected missing fraudScore=-1, got %+v err=%v", missing, err)
	}
	nullVal, err := ParseIPPureJSON([]byte(`{"ip":"203.0.113.10","fraudScore":null,"countryCode":"SG"}`))
	if err != nil || nullVal.FraudScore != -1 {
		t.Fatalf("expected null fraudScore=-1, got %+v err=%v", nullVal, err)
	}
	zeroVal, err := ParseIPPureJSON([]byte(`{"ip":"203.0.113.10","fraudScore":0,"countryCode":"SG"}`))
	if err != nil || zeroVal.FraudScore != 0 {
		t.Fatalf("expected explicit fraudScore=0 preserved, got %+v err=%v", zeroVal, err)
	}
}

func TestProbeIPPureRetry(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ip":"203.0.113.88","fraudScore":14,"isResidential":true,"countryCode":"SG","asn":3758,"asOrganization":"TestISP"}`))
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	origFn := tlsRootCAsFn
	tlsRootCAsFn = func() *x509.CertPool { return pool }
	defer func() { tlsRootCAsFn = origFn }()

	addr := strings.TrimPrefix(srv.URL, "https://")
	m := NewTrafficMeter(time.Now().Format("2006-01-02"), 0, 0)
	d := NewCountingDialer(m, 2*time.Second)

	info, err := probeIPPureTarget(context.Background(), addr, "127.0.0.1", "/v1/info", d)
	if err != nil {
		t.Fatalf("expected retry success, got err=%v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected exactly 2 attempts, got %d", attempts.Load())
	}
	if info.IP != "203.0.113.88" || info.FraudScore != 14 || !info.IsResidential {
		t.Fatalf("unexpected info: %+v", info)
	}

	// 4xx must NOT retry
	var att404 atomic.Int32
	srv404 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att404.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv404.Close()
	pool404 := x509.NewCertPool()
	pool404.AddCert(srv404.Certificate())
	tlsRootCAsFn = func() *x509.CertPool { return pool404 }
	addr404 := strings.TrimPrefix(srv404.URL, "https://")
	if _, err := probeIPPureTarget(context.Background(), addr404, "127.0.0.1", "/v1/info", d); err == nil {
		t.Fatalf("expected 404 error")
	}
	if att404.Load() != 1 {
		t.Fatalf("expected 404 not retried (1 attempt), got %d", att404.Load())
	}
}

func TestProbeWebSocketRFC6455(t *testing.T) {
	mode := "ok"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "http200" {
			w.Header().Set("Server", "cloudflare")
			w.WriteHeader(http.StatusOK)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		key := r.Header.Get("Sec-WebSocket-Key")
		accept := ComputeWsAccept(key)
		if mode == "bad_accept" {
			accept = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		}
		upgradeHdr := "Upgrade: websocket\r\n"
		if mode == "no_upgrade" {
			upgradeHdr = ""
		}
		cfHdr := "Server: cloudflare\r\nCf-Ray: 123456-SIN\r\n"
		if mode == "no_cf" {
			cfHdr = "Server: nginx\r\n"
		}
		resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n%sSec-WebSocket-Accept: %s\r\n%s\r\n", upgradeHdr, accept, cfHdr)
		_, _ = conn.Write([]byte(resp))
		bw := bufio.NewWriter(conn)
		_ = bw.Flush()
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	origFn := tlsRootCAsFn
	tlsRootCAsFn = func() *x509.CertPool { return pool }
	defer func() { tlsRootCAsFn = origFn }()

	addr := strings.TrimPrefix(srv.URL, "https://")
	m := NewTrafficMeter(time.Now().Format("2006-01-02"), 0, 0)
	d := NewCountingDialer(m, 2*time.Second)

	if !probeWebSocket(context.Background(), addr, "127.0.0.1", "/ws", d) {
		t.Fatalf("expected valid RFC 6455 101 upgrade to pass")
	}
	_, totalBytes, _ := m.Snapshot()
	if totalBytes <= 0 {
		t.Fatalf("expected byte budget accounting > 0, got %d", totalBytes)
	}

	for _, tc := range []string{"http200", "bad_accept", "no_upgrade", "no_cf"} {
		mode = tc
		if probeWebSocket(context.Background(), addr, "127.0.0.1", "/ws", d) {
			t.Fatalf("expected mode=%s to fail RFC 6455 verification", tc)
		}
	}

	// Exhausted budget must return false without dialing
	mode = "ok"
	m.SetLimits(1, 1)
	m.Add(2 * 1024 * 1024)
	if ok := ProbeWebSocket(context.Background(), "127.0.0.1", 443, DefaultConfig(), d); ok {
		t.Fatalf("expected ProbeWebSocket to fail closed when budget exhausted")
	}
}

func TestShouldQueueForUploadPolicyParity(t *testing.T) {
	cases := []struct {
		name string
		hit  Hit
		max  int
		want bool
	}{
		{"clean_ipv4_score_0", Hit{IP: "203.0.113.1", FraudScore: 0}, 60, true},
		{"clean_ipv4_score_60", Hit{IP: "203.0.113.2", FraudScore: 60}, 60, true},
		{"high_fraud_61", Hit{IP: "203.0.113.3", FraudScore: 61}, 60, false},
		{"unscored_ipv6_neg1", Hit{IP: "203.0.113.4", ExitIP: "2a06:98c0::1", FraudScore: -1}, 60, false},
		{"cf_official_blocked", Hit{IP: "104.16.10.20", FraudScore: 10, IsCFOfficial: true}, 60, false},
	}
	for _, tc := range cases {
		if got := ShouldQueueForUpload(tc.hit, tc.max); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
