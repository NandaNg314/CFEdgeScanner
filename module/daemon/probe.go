package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	TCPProbeTimeout  = 1500 * time.Millisecond
	TLSProbeTimeout  = 4000 * time.Millisecond
	HTTPProbeTimeout = 4000 * time.Millisecond
	SelfIPCacheTTL   = 6 * 3600
	wsMagicGUID      = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	defaultTraceSNI  = "speed.cloudflare.com"
)

// Hit 记录通过初筛与 IPPure 风险校验的可用节点。
type Hit struct {
	IP            string `json:"ip"`
	Port          int    `json:"port"`
	RTTMs         int64  `json:"rtt_ms"`
	Colo          string `json:"colo"`
	CountryCode   string `json:"country_code"`
	ASN           int    `json:"asn"`
	Org           string `json:"org"`
	FraudScore    int    `json:"fraud_score"`
	IsResidential bool   `json:"is_residential"`
	IsBroadcast   bool   `json:"is_broadcast"`
	IsCFOfficial  bool   `json:"is_cf_official"`
	ExitIP        string `json:"exit_ip"`
	IsSelfExit    bool   `json:"is_self_exit"`
	ProbeMode     string `json:"probe_mode"`
	WsOK          bool   `json:"ws_ok"`
	Timestamp     int64  `json:"timestamp"`
	Region        string `json:"region"`
}

// IPPureInfo 映射 my.ippure.com/v1/info 响应字段。
type IPPureInfo struct {
	IP            string `json:"ip"`
	FraudScore    int    `json:"fraudScore"`
	IsResidential bool   `json:"isResidential"`
	IsBroadcast   bool   `json:"isBroadcast"`
	CountryCode   string `json:"countryCode"`
	ASN           int    `json:"asn"`
	AsOrg         string `json:"asOrganization"`
}

// ComputeWsAccept 按 RFC 6455 计算预期的 Sec-WebSocket-Accept。
func ComputeWsAccept(clientKey string) string {
	sum := sha1.Sum([]byte(clientKey + wsMagicGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// VerifyGenericTrace 校验 /cdn-cgi/trace 响应是否为合法 Cloudflare 入口且匹配 SNI。
func VerifyGenericTrace(status int, headers http.Header, body, expectedSNI string) (colo string, ok bool) {
	if status != http.StatusOK {
		return "", false
	}
	if !strings.Contains(strings.ToLower(headers.Get("Server")), "cloudflare") {
		return "", false
	}
	if strings.TrimSpace(headers.Get("Cf-Ray")) == "" {
		return "", false
	}
	var gotHost, gotColo string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if k, v, found := strings.Cut(line, "="); found {
			switch k {
			case "h":
				gotHost = strings.TrimSpace(v)
			case "colo":
				gotColo = strings.TrimSpace(v)
			}
		}
	}
	if !strings.EqualFold(gotHost, expectedSNI) {
		return "", false
	}
	if !isThreeUpperLetters(gotColo) {
		return "", false
	}
	return gotColo, true
}

func isThreeUpperLetters(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// VerifyCustomHTTP 校验自定义 HTTP 探针响应。
func VerifyCustomHTTP(status int, headers http.Header, expectStatus int, expectHeader string) (colo string, ok bool) {
	if status != expectStatus {
		return "", false
	}
	if !strings.Contains(strings.ToLower(headers.Get("Server")), "cloudflare") {
		return "", false
	}
	cfRay := strings.TrimSpace(headers.Get("Cf-Ray"))
	if cfRay == "" {
		return "", false
	}
	if expectHeader != "" {
		needle := strings.ToLower(expectHeader)
		matched := false
		for k, vals := range headers {
			if strings.Contains(strings.ToLower(k), needle) {
				matched = true
				break
			}
			for _, v := range vals {
				if strings.Contains(strings.ToLower(v), needle) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return "", false
		}
	}
	// CF-Ray 格式通常为 <rayid>-<COLO>。
	if idx := strings.LastIndexByte(cfRay, '-'); idx >= 0 && idx+4 <= len(cfRay) {
		candidate := strings.ToUpper(strings.TrimSpace(cfRay[idx+1:]))
		if isThreeUpperLetters(candidate) {
			colo = candidate
		}
	}
	return colo, true
}

// ParseIPPureJSON 解析 my.ippure.com/v1/info 响应体。
func ParseIPPureJSON(data []byte) (IPPureInfo, error) {
	var info IPPureInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return info, err
	}
	if strings.TrimSpace(info.IP) == "" {
		return info, errors.New("ippure response missing ip")
	}
	info.CountryCode = strings.ToUpper(strings.TrimSpace(info.CountryCode))
	return info, nil
}

// EffectiveSNI 返回当前模式实际使用的 SNI 域名。
func EffectiveSNI(cfg Config) string {
	sni := strings.TrimSpace(cfg.SNIHost)
	if sni != "" {
		return sni
	}
	return defaultTraceSNI
}

// FetchSelfIP 获取本机公网 IP（6 小时缓存，优先国内秒通且带域名 SNI 的源，每源独立 3s 超时）。
func FetchSelfIP(ctx context.Context, state *State, dialer *CountingDialer) string {
	now := time.Now().Unix()
	if state.SelfIP != "" && (now-state.SelfIPTS) < SelfIPCacheTTL {
		return state.SelfIP
	}
	if dialer == nil {
		return state.SelfIP
	}
	if dialer.Meter != nil {
		if ok, _ := dialer.Meter.CheckCurrentBudget(); !ok {
			return state.SelfIP
		}
	}
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: GetRootCAs(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 3 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	// 1. 主源：my.ippure.com/v1/info
	if ip := fetchIPFromIPPure(ctx, client, "https://my.ippure.com/v1/info"); ip != "" {
		state.SelfIP = ip
		state.SelfIPTS = now
		return ip
	}
	// 2. 备源：speed.cloudflare.com/cdn-cgi/trace（带域名 SNI）
	if ip := fetchIPFromTrace(ctx, client, "https://speed.cloudflare.com/cdn-cgi/trace"); ip != "" {
		state.SelfIP = ip
		state.SelfIPTS = now
		return ip
	}
	// 3. 兜底：checkip.amazonaws.com / api.ipify.org
	for _, ep := range []string{"https://checkip.amazonaws.com", "https://api.ipify.org"} {
		if ip := fetchSimpleIPWithTimeout(ctx, client, ep, 3*time.Second); ip != "" {
			state.SelfIP = ip
			state.SelfIPTS = now
			return ip
		}
	}
	return state.SelfIP
}

func fetchIPFromIPPure(ctx context.Context, client *http.Client, endpoint string) string {
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	info, err := ParseIPPureJSON(b)
	if err != nil {
		return ""
	}
	if parsed := net.ParseIP(strings.TrimSpace(info.IP)); parsed != nil {
		return parsed.String()
	}
	return ""
}

func fetchIPFromTrace(ctx context.Context, client *http.Client, endpoint string) string {
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == "ip" {
			if parsed := net.ParseIP(strings.TrimSpace(v)); parsed != nil {
				return parsed.String()
			}
		}
	}
	return ""
}

func fetchSimpleIPWithTimeout(ctx context.Context, client *http.Client, endpoint string, timeout time.Duration) string {
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return fetchSimpleIP(sctx, client, endpoint)
}

func fetchSimpleIP(ctx context.Context, client *http.Client, endpoint string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	ip := strings.TrimSpace(string(b))
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ""
}

// TCPReachable 仅执行 1500ms TCP 连通性与 RTT 测量。
func TCPReachable(ctx context.Context, ip string, port int, dialer *CountingDialer) (int64, error) {
	tctx, cancel := context.WithTimeout(ctx, TCPProbeTimeout)
	defer cancel()
	start := time.Now()
	conn, err := dialer.DialContext(tctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return time.Since(start).Milliseconds(), nil
}

// ProbeHTTPAndWS 对通过 TCP 的节点执行 HTTP 初筛及可选 RFC 6455 WS 握手验证。
func ProbeHTTPAndWS(ctx context.Context, ip string, port int, cfg Config, dialer *CountingDialer) (colo string, rttMs int64, wsOK bool, ok bool) {
	sni := EffectiveSNI(cfg)
	path := cfg.ProbePath
	if cfg.ProbeMode == "GENERIC_TRACE" {
		path = "/cdn-cgi/trace"
	}

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	pctx, cancel := context.WithTimeout(ctx, TLSProbeTimeout+HTTPProbeTimeout)
	defer cancel()

	start := time.Now()
	status, hdrs, body, err := doSingleTLSHTTPGet(pctx, addr, sni, path, dialer)
	if err != nil {
		return "", 0, false, false
	}
	rttMs = time.Since(start).Milliseconds()

	if cfg.ProbeMode == "GENERIC_TRACE" {
		colo, ok = VerifyGenericTrace(status, hdrs, body, sni)
	} else {
		colo, ok = VerifyCustomHTTP(status, hdrs, cfg.ExpectStatus, cfg.ExpectHeader)
	}
	if !ok {
		return "", rttMs, false, false
	}

	if cfg.WsProbe {
		if !probeWebSocket(pctx, addr, sni, cfg.WsPath, dialer) {
			return colo, rttMs, false, false
		}
		wsOK = true
	}
	return colo, rttMs, wsOK, true
}

func doSingleTLSHTTPGet(ctx context.Context, addr, serverName, reqPath string, dialer *CountingDialer) (int, http.Header, string, error) {
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, nil, "", err
	}
	if dl, hasDL := ctx.Deadline(); hasDL {
		_ = rawConn.SetDeadline(dl)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: serverName,
		RootCAs:    GetRootCAs(),
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, nil, "", err
	}

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cfedge-daemon/%s\r\nAccept: */*\r\nConnection: close\r\n\r\n", reqPath, serverName, DaemonVersion)
	if _, err := io.WriteString(tlsConn, req); err != nil {
		return 0, nil, "", err
	}
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	// 初筛仅读少量响应体以严格控制流量。
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, resp.Header, string(b), nil
}

// probeWebSocket 执行带真实 CA 证书校验的 RFC 6455 Upgrade 探测。
func probeWebSocket(ctx context.Context, addr, serverName, wsPath string, dialer *CountingDialer) bool {
	if wsPath == "" {
		wsPath = "/"
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	if dl, hasDL := ctx.Deadline(); hasDL {
		_ = rawConn.SetDeadline(dl)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: serverName,
		RootCAs:    GetRootCAs(),
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return false
	}
	clientKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	expectedAccept := ComputeWsAccept(clientKey)

	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: cfedge-daemon/%s\r\n\r\n",
		wsPath, serverName, clientKey, DaemonVersion,
	)
	if _, err := io.WriteString(tlsConn, req); err != nil {
		return false
	}
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")), expectedAccept) {
		return false
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") && strings.TrimSpace(resp.Header.Get("Cf-Ray")) == "" {
		return false
	}
	return true
}

// ProbeIPPure 通过候选入口直连 my.ippure.com/v1/info（真实 CA 验证），识别出口 IP、家宽与欺诈分。
func ProbeIPPure(ctx context.Context, ip string, port int, dialer *CountingDialer) (IPPureInfo, error) {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	status, _, body, err := doSingleTLSHTTPGet(pctx, addr, "my.ippure.com", "/v1/info", dialer)
	if err != nil {
		return IPPureInfo{}, err
	}
	if status != http.StatusOK {
		return IPPureInfo{}, fmt.Errorf("ippure status %d", status)
	}
	return ParseIPPureJSON([]byte(body))
}
