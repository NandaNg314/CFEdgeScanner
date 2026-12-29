package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	ASNCacheTTLSec          = 7 * 86400
	HackerTargetCooldownSec = 6 * 3600
)

// asnCacheEntry 单个 ASN 的缓存条目。
type asnCacheEntry struct {
	Prefixes  []string `json:"prefixes"`
	UpdatedAt int64    `json:"updated_at"`
	Source    string   `json:"source"`
}

// asnCacheFile asn_cache.json 文件结构。
type asnCacheFile struct {
	Entries                 map[string]asnCacheEntry `json:"entries"`
	HackerTargetBlockedTill int64                    `json:"hackertarget_blocked_till"`
}

// ASNClient 支持 RIPEstat 主源、hackertarget 备源（带配额熔断）及 7 天本地缓存。
type ASNClient struct {
	CachePath     string
	RipeBaseURL   string
	BackupBaseURL string
	Dialer        *CountingDialer
	HTTPClient    *http.Client
	NowFn         func() time.Time
}

// NewASNClient 创建默认 ASN 前缀查询客户端。
func NewASNClient(cachePath string, dialer *CountingDialer) *ASNClient {
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: GetRootCAs(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives:   true,
	}
	return &ASNClient{
		CachePath:     cachePath,
		RipeBaseURL:   "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d",
		BackupBaseURL: "https://api.hackertarget.com/aslookup/?q=AS%d",
		Dialer:        dialer,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		NowFn:         time.Now,
	}
}

func (c *ASNClient) bodyReadLimit(defaultLimit int64) (int64, error) {
	if c.Dialer != nil && c.Dialer.Meter != nil {
		if ok, reason := c.Dialer.Meter.CheckCurrentBudget(); !ok {
			return 0, &BudgetExceededError{Reason: reason}
		}
		rem := c.Dialer.Meter.RemainingBytes()
		if rem == 0 {
			return 0, &BudgetExceededError{Reason: "daily_traffic_cap"}
		}
		if rem > 0 && rem < defaultLimit {
			return rem, nil
		}
	}
	return defaultLimit, nil
}

func (c *ASNClient) loadCache() asnCacheFile {
	cf := asnCacheFile{Entries: map[string]asnCacheEntry{}}
	data, err := os.ReadFile(c.CachePath)
	if err != nil {
		return cf
	}
	_ = json.Unmarshal(data, &cf)
	if cf.Entries == nil {
		cf.Entries = map[string]asnCacheEntry{}
	}
	return cf
}

func (c *ASNClient) saveCache(cf asnCacheFile) {
	data, err := json.Marshal(cf)
	if err != nil {
		return
	}
	_ = writeFileAtomic(c.CachePath, data, 0644)
}

// FetchPrefixes 获取指定 ASN 的 IPv4 公告前缀，优先命中 7 天缓存。
func (c *ASNClient) FetchPrefixes(ctx context.Context, asn int) ([]string, error) {
	if asn <= 0 {
		return nil, fmt.Errorf("invalid asn: %d", asn)
	}
	now := c.NowFn().Unix()
	key := "AS" + strconv.Itoa(asn)
	cf := c.loadCache()

	if entry, ok := cf.Entries[key]; ok && len(entry.Prefixes) > 0 && (now-entry.UpdatedAt) < ASNCacheTTLSec {
		return entry.Prefixes, nil
	}

	// 主源：RIPEstat
	prefixes, err := c.fetchRIPEstat(ctx, asn)
	if err == nil && len(prefixes) > 0 {
		cf.Entries[key] = asnCacheEntry{
			Prefixes:  prefixes,
			UpdatedAt: now,
			Source:    "ripestat",
		}
		c.saveCache(cf)
		return prefixes, nil
	}

	// 备源：hackertarget（带配额熔断）
	var backupErr error
	if now >= cf.HackerTargetBlockedTill {
		var blocked bool
		prefixes, blocked, backupErr = c.fetchHackerTarget(ctx, asn)
		if blocked {
			cf.HackerTargetBlockedTill = now + HackerTargetCooldownSec
			c.saveCache(cf)
		}
		if backupErr == nil && len(prefixes) > 0 {
			cf.Entries[key] = asnCacheEntry{
				Prefixes:  prefixes,
				UpdatedAt: now,
				Source:    "hackertarget",
			}
			c.saveCache(cf)
			return prefixes, nil
		}
	} else {
		backupErr = fmt.Errorf("hackertarget cooldown active until %d", cf.HackerTargetBlockedTill)
	}

	// 若主备均失败但有旧缓存，降级使用旧缓存以保持可用性。
	if entry, ok := cf.Entries[key]; ok && len(entry.Prefixes) > 0 {
		return entry.Prefixes, nil
	}
	return nil, fmt.Errorf("asn %s failed (ripe: %v; backup: %v)", key, err, backupErr)
}

type ripeResponse struct {
	Data struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	} `json:"data"`
}

func (c *ASNClient) fetchRIPEstat(ctx context.Context, asn int) ([]string, error) {
	url := fmt.Sprintf(c.RipeBaseURL, asn)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cfedge-daemon/"+DaemonVersion)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	limit, err := c.bodyReadLimit(1024 * 1024)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	var parsed ripeResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(parsed.Data.Prefixes))
	seen := make(map[string]struct{}, len(parsed.Data.Prefixes))
	for _, p := range parsed.Data.Prefixes {
		pfx := strings.TrimSpace(p.Prefix)
		if pfx == "" || strings.Contains(pfx, ":") {
			continue // 仅收集 IPv4
		}
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}
		out = append(out, pfx)
	}
	return out, nil
}

func (c *ASNClient) fetchHackerTarget(ctx context.Context, asn int) (prefixes []string, quotaBlocked bool, err error) {
	url := fmt.Sprintf(c.BackupBaseURL, asn)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "cfedge-daemon/"+DaemonVersion)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
		return nil, true, fmt.Errorf("quota status %d", resp.StatusCode)
	}
	limit, err := c.bodyReadLimit(512 * 1024)
	if err != nil {
		return nil, false, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, false, err
	}
	text := string(body)
	lower := strings.ToLower(text)
	if strings.Contains(lower, "api count exceeded") || strings.Contains(lower, "rate limit") {
		return nil, true, fmt.Errorf("hackertarget quota exceeded")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("http %d", resp.StatusCode)
	}
	if strings.HasPrefix(lower, "error") {
		return nil, false, fmt.Errorf("hackertarget error: %s", strings.TrimSpace(text))
	}

	seen := make(map[string]struct{})
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, ":") {
			continue
		}
		// 跳过首行 ASN 号与 CSV 噪声，仅保留形如 x.x.x.x/y 的 IPv4 前缀。
		if !strings.Contains(line, "/") || !strings.Contains(line, ".") {
			continue
		}
		if idx := strings.IndexByte(line, ','); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		prefixes = append(prefixes, line)
	}
	return prefixes, false, nil
}
