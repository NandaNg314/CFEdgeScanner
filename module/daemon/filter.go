package main

import (
	"encoding/binary"
	"math/rand"
	"net"
	"strings"
)

// cfOfficialCIDRs 15 个 Cloudflare 官方 IPv4 网段，初筛前直接跳过。
var cfOfficialCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
}

// nonPublicCIDRs 非公网/保留 IPv4 网段。
var nonPublicCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

// publicDNSList 25 个常见公共 DNS 解析器 IPv4 地址。
var publicDNSList = []string{
	"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
	"8.8.8.8", "8.8.4.4",
	"9.9.9.9", "149.112.112.112",
	"208.67.222.222", "208.67.220.220",
	"94.140.14.14", "94.140.15.15",
	"119.29.29.29", "182.254.116.116",
	"223.5.5.5", "223.6.6.6",
	"114.114.114.114", "114.114.115.115",
	"180.76.76.76",
	"4.2.2.1", "4.2.2.2",
	"76.76.2.0",
	"185.222.222.222",
}

var (
	parsedCFNets        []*net.IPNet
	parsedNonPublicNets []*net.IPNet
	publicDNSSet        map[string]struct{}
)

func init() {
	for _, s := range cfOfficialCIDRs {
		_, n, err := net.ParseCIDR(s)
		if err == nil {
			parsedCFNets = append(parsedCFNets, n)
		}
	}
	for _, s := range nonPublicCIDRs {
		_, n, err := net.ParseCIDR(s)
		if err == nil {
			parsedNonPublicNets = append(parsedNonPublicNets, n)
		}
	}
	publicDNSSet = make(map[string]struct{}, len(publicDNSList))
	for _, ip := range publicDNSList {
		publicDNSSet[ip] = struct{}{}
	}
}

// IsCFOfficialIP 判断 IPv4 是否落在 15 个 Cloudflare 官方 Anycast 网段内。
func IsCFOfficialIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	for _, n := range parsedCFNets {
		if n.Contains(v4) {
			return true
		}
	}
	return false
}

// IsValidPublicIPv4 检查 IPv4 是否属于可探测公网地址（默认排除非公网、CF 官方段及公共 DNS）。
func IsValidPublicIPv4(ip net.IP) bool {
	return IsValidPublicIPv4WithOpt(ip, false)
}

// IsValidPublicIPv4WithOpt 可选放行 Cloudflare 官方段，始终硬排除非公网与公共 DNS。
func IsValidPublicIPv4WithOpt(ip net.IP, allowCF bool) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	for _, n := range parsedNonPublicNets {
		if n.Contains(v4) {
			return false
		}
	}
	if !allowCF {
		for _, n := range parsedCFNets {
			if n.Contains(v4) {
				return false
			}
		}
	}
	if _, ok := publicDNSSet[v4.String()]; ok {
		return false
	}
	return true
}

// IsFilteredIP 判断字符串 IP 是否无效或命中过滤规则（默认排除 CF 官方段）。
func IsFilteredIP(ipStr string) bool {
	return IsFilteredIPWithOpt(ipStr, false)
}

// IsFilteredIPWithOpt 支持可选放行 CF 官方段。
func IsFilteredIPWithOpt(ipStr string, allowCF bool) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	return !IsValidPublicIPv4WithOpt(ip, allowCF)
}

func ipToUint32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v4)
}

func uint32ToIPStr(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return net.IP(b[:]).String()
}

type cidrRange struct {
	start uint32
	end   uint32
}

// SampleAcrossSlash24 按 /24 网段打散随机无放回抽样（默认排除 CF 官方段）。
func SampleAcrossSlash24(cidrs []string, maxCount int, exclude map[string]int64, rng *rand.Rand) []string {
	return SampleAcrossSlash24WithOpt(cidrs, maxCount, exclude, rng, false)
}

// SampleAcrossSlash24WithOpt 支持可选放行 CF 官方段的跨 /24 随机打散抽样。
func SampleAcrossSlash24WithOpt(cidrs []string, maxCount int, exclude map[string]int64, rng *rand.Rand, allowCF bool) []string {
	if maxCount <= 0 || len(cidrs) == 0 {
		return nil
	}
	if rng == nil {
		rng = rand.New(rand.NewSource(1))
	}

	// 将 CIDR 切分为独立的 /24 子网桶，单段极大时按随机起点抽取有限个 /24 桶防止 OOM。
	const maxBuckets = 4096
	buckets := make([]cidrRange, 0, min(len(cidrs)*4, maxBuckets))
	seenBucket := make(map[uint32]struct{}, 256)

	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.Contains(raw, ":") {
			continue
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			continue
		}
		v4 := ipNet.IP.To4()
		if v4 == nil {
			continue
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 || ones < 8 {
			continue
		}
		base := ipToUint32(v4)
		span := uint64(1) << uint(32-ones)
		last := base + uint32(span-1)

		if ones >= 24 {
			// 小于等于 /24，整体作为一个桶。
			bKey := base & 0xFFFFFF00
			if _, ok := seenBucket[bKey]; ok && ones == 24 {
				continue
			}
			// 检查是否整段被 CF/保留段过滤（采样首尾）。
			if !IsValidPublicIPv4WithOpt(v4, allowCF) && !IsValidPublicIPv4WithOpt(net.ParseIP(uint32ToIPStr(last)), allowCF) {
				continue
			}
			if ones == 24 {
				seenBucket[bKey] = struct{}{}
			}
			buckets = append(buckets, cidrRange{start: base, end: last})
			continue
		}

		// 大于 /24 的段拆成 /24 桶；若超过上限则随机抽样子桶。
		num24 := int(span >> 8)
		perCIDRCap := 128
		if num24 <= perCIDRCap {
			for i := 0; i < num24 && len(buckets) < maxBuckets; i++ {
				bStart := base + uint32(i<<8)
				if _, ok := seenBucket[bStart]; ok {
					continue
				}
				seenBucket[bStart] = struct{}{}
				mid := bStart + 128
				if !IsValidPublicIPv4WithOpt(net.ParseIP(uint32ToIPStr(mid)), allowCF) {
					continue
				}
				buckets = append(buckets, cidrRange{start: bStart, end: bStart + 255})
			}
		} else {
			attempts := 0
			added := 0
			for added < perCIDRCap && attempts < perCIDRCap*4 && len(buckets) < maxBuckets {
				attempts++
				idx := rng.Intn(num24)
				bStart := base + uint32(idx<<8)
				if _, ok := seenBucket[bStart]; ok {
					continue
				}
				seenBucket[bStart] = struct{}{}
				mid := bStart + 128
				if !IsValidPublicIPv4WithOpt(net.ParseIP(uint32ToIPStr(mid)), allowCF) {
					continue
				}
				buckets = append(buckets, cidrRange{start: bStart, end: bStart + 255})
				added++
			}
		}
	}

	if len(buckets) == 0 {
		return nil
	}

	rng.Shuffle(len(buckets), func(i, j int) {
		buckets[i], buckets[j] = buckets[j], buckets[i]
	})

	picked := make(map[string]struct{}, maxCount)
	result := make([]string, 0, maxCount)
	// 轮转桶逐个无放回抽取，最多 8 轮以保证跨 /24 分散性。
	maxRounds := 8
	for round := 0; round < maxRounds && len(result) < maxCount; round++ {
		progressed := false
		for _, b := range buckets {
			if len(result) >= maxCount {
				break
			}
			hostLo := b.start
			hostHi := b.end
			// /24 及更大范围跳过 .0 网络地址和 .255 广播地址。
			if hostHi-hostLo >= 3 {
				if hostLo&0xFF == 0 {
					hostLo++
				}
				if hostHi&0xFF == 255 {
					hostHi--
				}
			}
			if hostHi < hostLo {
				continue
			}
			span := hostHi - hostLo + 1
			// 单桶最多尝试 3 次避开已选或冷却 IP。
			for try := 0; try < 3; try++ {
				cand := hostLo + uint32(rng.Intn(int(span)))
				ipStr := uint32ToIPStr(cand)
				if _, dup := picked[ipStr]; dup {
					continue
				}
				if exclude != nil {
					if _, seen := exclude[ipStr]; seen {
						continue
					}
				}
				if !IsValidPublicIPv4WithOpt(net.ParseIP(ipStr), allowCF) {
					continue
				}
				picked[ipStr] = struct{}{}
				result = append(result, ipStr)
				progressed = true
				break
			}
		}
		if !progressed {
			break
		}
	}
	return result
}
