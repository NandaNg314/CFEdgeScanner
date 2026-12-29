package main

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// androidFallbackDNS Android 无 /etc/resolv.conf 时使用的公共 DNS 轮询列表（纯 Go，零 cgo）。
var androidFallbackDNS = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"1.1.1.1:53",
	"8.8.8.8:53",
}

// androidCACertDirs 兼容 Android 7–13 (/system) 与 Android 14+/15+ (/apex) 系统 CA 目录。
var androidCACertDirs = []string{
	"/apex/com.android.conscrypt/cacerts",
	"/system/etc/security/cacerts",
}

var (
	rootCAOnce sync.Once
	rootCAPool *x509.CertPool
	dnsRRIndex atomic.Uint32
)

// InitAndroidRuntime 在纯静态 Linux Go 二进制启动于 Android 时补齐 DNS 解析器兜底。
func InitAndroidRuntime() {
	if resolvConfHasNameserver("/etc/resolv.conf") {
		return
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			idx := dnsRRIndex.Add(1) - 1
			target := androidFallbackDNS[int(idx)%len(androidFallbackDNS)]
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, network, target)
		},
	}
}

func resolvConfHasNameserver(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return parseResolvConfHasNameserver(string(data))
}

func parseResolvConfHasNameserver(content string) bool {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			if net.ParseIP(fields[1]) != nil {
				return true
			}
		}
	}
	return false
}

// GetRootCAs 返回带 sync.Once 缓存的系统根证书池，并在存在时追加 Android 系统 CA 目录。
func GetRootCAs() *x509.CertPool {
	rootCAOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		for _, dir := range androidCACertDirs {
			loadCertsFromDir(pool, dir)
		}
		rootCAPool = pool
	})
	return rootCAPool
}

func loadCertsFromDir(pool *x509.CertPool, dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	loaded := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() || fi.Size() <= 0 || fi.Size() > 128*1024 {
			continue
		}
		pemBytes, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if pool.AppendCertsFromPEM(pemBytes) {
			loaded++
		}
	}
	return loaded
}
