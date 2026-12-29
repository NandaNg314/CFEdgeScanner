package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	FeedsCacheTTLSec = 24 * 3600
	maxCompactFeedB  = 512 * 1024
	maxLargeFeedB    = 1024 * 1024
	maxCachedFeeds   = 12000
)

// FeedCandidate 表示公开活跃反代源解析出的候选节点。
type FeedCandidate struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	CC   string `json:"cc"`
}

type feedsCacheFile struct {
	UpdatedAt int64           `json:"updated_at"`
	Items     []FeedCandidate `json:"items"`
}

type feedSourceDef struct {
	URLs      []string
	DefaultCC string
	Large     bool
}

var (
	feedIPPortRe = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?`)
	feedColonCC  = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}:([A-Za-z]{2})\b`)
	feedHashCC   = regexp.MustCompile(`#([A-Za-z]{2})(?:\d|\s|\[|\||[^A-Za-z]|$)`)
	feedPipeCC   = regexp.MustCompile(`\|\s*[^|]*?\b([A-Z]{2})\s*(?:\||$)`)
	feedResCC    = map[string]bool{
		"CM": true, "CF": true, "XX": true, "ZZ": true,
		"T1": true, "A1": true, "A2": true, "O1": true,
	}
	feedCountryFiles = []string{"SG", "HK", "JP", "US", "KR", "TW", "DE", "NL", "GB", "FR"}
)

// FeedClient 负责拉取公开活跃反代候选源并做 24 小时磁盘缓存（严格走 CountingDialer 计费）。
type FeedClient struct {
	CachePath  string
	Dialer     *CountingDialer
	HTTPClient *http.Client
	NowFn      func() time.Time
}

// NewFeedClient 创建默认公开源客户端。
func NewFeedClient(cachePath string, dialer *CountingDialer) *FeedClient {
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: GetRootCAs(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 4 * time.Second,
		DisableKeepAlives:   true,
	}
	return &FeedClient{
		CachePath: cachePath,
		Dialer:    dialer,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   6 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		NowFn: time.Now,
	}
}

func (c *FeedClient) loadCache() feedsCacheFile {
	var cf feedsCacheFile
	data, err := os.ReadFile(c.CachePath)
	if err != nil {
		return cf
	}
	_ = json.Unmarshal(data, &cf)
	return cf
}

func (c *FeedClient) saveCache(cf feedsCacheFile) {
	if len(cf.Items) > maxCachedFeeds {
		cf.Items = cf.Items[:maxCachedFeeds]
	}
	data, err := json.Marshal(cf)
	if err != nil {
		return
	}
	_ = writeFileAtomic(c.CachePath, data, 0644)
}

// GetCandidatesForRegion 返回匹配目标地区 ISO 国码的活跃候选（缓存有效时 0 字节网络开销；
// 蜂窝网络刷新时跳过 410 KB 大列表并复用旧缓存条目）。
func (c *FeedClient) GetCandidatesForRegion(ctx context.Context, ccSet map[string]bool, isCellular bool, allowCF bool) []FeedCandidate {
	now := c.NowFn().Unix()
	cf := c.loadCache()
	items := cf.Items

	if len(items) == 0 || (now-cf.UpdatedAt) >= FeedsCacheTTLSec {
		fetched := c.fetchSources(ctx, isCellular, items)
		if len(fetched) > 0 {
			items = fetched
			c.saveCache(feedsCacheFile{UpdatedAt: now, Items: items})
		}
	}

	seen := make(map[string]struct{}, 256)
	out := make([]FeedCandidate, 0, 256)
	for _, it := range items {
		if IsFilteredIPWithOpt(it.IP, allowCF) {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(it.CC))
		if len(ccSet) > 0 && cc != "ANY" && !ccSet[cc] {
			continue
		}
		key := it.IP + ":" + strconv.Itoa(it.Port) + ":" + cc
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, FeedCandidate{IP: it.IP, Port: it.Port, CC: cc})
	}
	return out
}

func (c *FeedClient) fetchSources(ctx context.Context, isCellular bool, existing []FeedCandidate) []FeedCandidate {
	sources := make([]feedSourceDef, 0, 16)
	for _, cc := range feedCountryFiles {
		sources = append(sources, feedSourceDef{
			URLs: []string{
				"https://cdn.jsdelivr.net/gh/wanwushequ/ProxyIP@main/" + cc + ".txt",
				"https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/" + cc + ".txt",
			},
			DefaultCC: cc,
		})
	}
	sources = append(sources,
		feedSourceDef{
			URLs: []string{
				"https://cdn.jsdelivr.net/gh/CB-X2-Jun/cf-proxyip-lists@main/proxyip.txt",
				"https://raw.githubusercontent.com/CB-X2-Jun/cf-proxyip-lists/main/proxyip.txt",
			},
		},
		feedSourceDef{
			URLs: []string{
				"https://cdn.jsdelivr.net/gh/Wwuyi123/CF-Proxyip@main/ips_with_country/allowed_ips_with_country.txt",
				"https://raw.githubusercontent.com/Wwuyi123/CF-Proxyip/main/ips_with_country/allowed_ips_with_country.txt",
			},
		},
		feedSourceDef{
			URLs: []string{
				"https://cdn.jsdelivr.net/gh/wanwushequ/cfyxip@main/cmliu/all.txt",
				"https://raw.githubusercontent.com/wanwushequ/cfyxip/main/cmliu/all.txt",
			},
		},
		feedSourceDef{
			URLs: []string{
				"https://cdn.jsdelivr.net/gh/ymyuuu/IPDB@main/BestProxy/proxy.txt",
				"https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestProxy/proxy.txt",
			},
			DefaultCC: "ANY",
		},
		feedSourceDef{
			URLs: []string{
				"https://cdn.jsdelivr.net/gh/YiMing918/ym-cfip@main/data/relay.txt",
				"https://raw.githubusercontent.com/YiMing918/ym-cfip/main/data/relay.txt",
			},
			Large: true,
		},
	)

	merged := make(map[string]FeedCandidate, len(existing)+512)
	addItem := func(it FeedCandidate) {
		key := it.IP + ":" + strconv.Itoa(it.Port) + ":" + it.CC
		if _, exists := merged[key]; !exists {
			merged[key] = it
		}
	}

	for _, src := range sources {
		if ctx.Err() != nil {
			break
		}
		// 蜂窝网络下跳过 410 KB 大列表以严控流量，改用下方旧缓存补齐。
		if isCellular && src.Large {
			continue
		}
		if c.Dialer != nil && c.Dialer.Meter != nil {
			if ok, _ := c.Dialer.Meter.CheckCurrentBudget(); !ok {
				break
			}
		}
		limit := int64(maxCompactFeedB)
		if src.Large {
			limit = int64(maxLargeFeedB)
		}
		body := c.fetchFirstHTTPS(ctx, src.URLs, limit)
		if body == "" {
			continue
		}
		for _, it := range ParseFeedLines(body, src.DefaultCC) {
			addItem(it)
		}
	}

	// 蜂窝网络下或部分源失败时合并旧缓存保持覆盖率。
	if isCellular || len(merged) == 0 {
		for _, old := range existing {
			addItem(old)
		}
	}

	out := make([]FeedCandidate, 0, len(merged))
	for _, v := range merged {
		out = append(out, v)
	}
	return out
}

func (c *FeedClient) fetchFirstHTTPS(ctx context.Context, urls []string, maxBytes int64) string {
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") {
			continue
		}
		readLimit := maxBytes
		if c.Dialer != nil && c.Dialer.Meter != nil {
			rem := c.Dialer.Meter.RemainingBytes()
			if rem == 0 {
				return ""
			}
			if rem > 0 && rem < readLimit {
				readLimit = rem
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "cfedge-daemon/"+DaemonVersion)
		req.Header.Set("Accept", "text/plain,*/*")
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, readLimit))
		_ = resp.Body.Close()
		if readErr == nil && len(data) > 0 {
			return string(data)
		}
	}
	return ""
}

// ParseFeedLines 纯函数解析多种社区公开 ProxyIP 文本格式。
func ParseFeedLines(text, defaultCC string) []FeedCandidate {
	fallback := strings.ToUpper(strings.TrimSpace(defaultCC))
	if fallback == "" {
		fallback = "ANY"
	}
	out := make([]FeedCandidate, 0, 128)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		m := feedIPPortRe.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		ipStr := m[1]
		if parsed := net.ParseIP(ipStr); parsed == nil || parsed.To4() == nil {
			continue
		}
		port := 443
		if len(m) >= 3 && m[2] != "" {
			p, err := strconv.Atoi(m[2])
			if err != nil || p < 1 || p > 65535 || p == 80 {
				continue
			}
			port = p
		}
		cc := extractFeedCC(line, fallback)
		out = append(out, FeedCandidate{IP: ipStr, Port: port, CC: cc})
	}
	return out
}

func extractFeedCC(line, fallback string) string {
	if m := feedColonCC.FindStringSubmatch(line); len(m) >= 2 {
		c := strings.ToUpper(m[1])
		if !feedResCC[c] {
			return c
		}
	}
	if m := feedPipeCC.FindStringSubmatch(line); len(m) >= 2 {
		c := strings.ToUpper(m[1])
		if !feedResCC[c] {
			return c
		}
	}
	if m := feedHashCC.FindStringSubmatch(line); len(m) >= 2 {
		c := strings.ToUpper(m[1])
		if !feedResCC[c] {
			return c
		}
	}
	return fallback
}
