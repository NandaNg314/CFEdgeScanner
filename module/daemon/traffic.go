package main

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// HeaderOverheadPerConn 每新建一条 TCP 连接估算的 IP/TCP 握手与包头开销（字节）。
	HeaderOverheadPerConn = 240
	// FailedDialOverhead 拨号失败/超时时估算的 SYN 重传包头开销（字节）。
	FailedDialOverhead = 100
)

// BudgetExceededError 表示每日总/蜂窝流量硬封顶已被触发，拒绝继续发起拨号。
type BudgetExceededError struct {
	Reason string
}

func (e *BudgetExceededError) Error() string {
	return "traffic budget exceeded: " + e.Reason
}

// TrafficMeter 记录当日总流量与蜂窝流量，用于硬预算熔断。
type TrafficMeter struct {
	mu              sync.Mutex
	dateStr         string
	totalBytes      atomic.Int64
	cellBytes       atomic.Int64
	isCellular      atomic.Bool
	dailyLimitMB    atomic.Int64
	cellularLimitMB atomic.Int64
	limitsSet       atomic.Bool
	nowFn           func() time.Time
}

// NewTrafficMeter 构造流量计量器并恢复当日已有计数。
func NewTrafficMeter(dateStr string, totalBytes, cellBytes int64) *TrafficMeter {
	m := &TrafficMeter{
		dateStr: dateStr,
		nowFn:   time.Now,
	}
	today := m.today()
	if dateStr == today {
		m.totalBytes.Store(totalBytes)
		m.cellBytes.Store(cellBytes)
	} else {
		m.dateStr = today
	}
	return m
}

func (m *TrafficMeter) today() string {
	return m.nowFn().Format("2006-01-02")
}

// RolloverIfNeeded 跨本地日期时自动清零当日计数。
func (m *TrafficMeter) RolloverIfNeeded() {
	today := m.today()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dateStr != today {
		m.dateStr = today
		m.totalBytes.Store(0)
		m.cellBytes.Store(0)
	}
}

// SetCellular 设置当前计费是否记入蜂窝桶。
func (m *TrafficMeter) SetCellular(cellular bool) {
	m.isCellular.Store(cellular)
}

// SetLimits 配置每日总流量与蜂窝流量硬上限（MB），供 DialContext 前置拦截使用。
func (m *TrafficMeter) SetLimits(dailyLimitMB, cellularLimitMB int) {
	m.dailyLimitMB.Store(int64(dailyLimitMB))
	m.cellularLimitMB.Store(int64(cellularLimitMB))
	m.limitsSet.Store(true)
}

// CheckCurrentBudget 按当前已配置上限检查是否允许继续拨号。
func (m *TrafficMeter) CheckCurrentBudget() (bool, string) {
	if !m.limitsSet.Load() {
		return true, ""
	}
	return m.CheckBudget(int(m.dailyLimitMB.Load()), int(m.cellularLimitMB.Load()))
}

// RemainingBytes 返回当前网络下剩余可用字节数；未配置上限时返回 -1。
func (m *TrafficMeter) RemainingBytes() int64 {
	if !m.limitsSet.Load() {
		return -1
	}
	_, total, cell := m.Snapshot()
	dailyCap := m.dailyLimitMB.Load() * 1024 * 1024
	rem := int64(-1)
	if dailyCap > 0 {
		rem = dailyCap - total
		if rem < 0 {
			rem = 0
		}
	}
	if m.isCellular.Load() {
		cellCap := m.cellularLimitMB.Load() * 1024 * 1024
		cellRem := cellCap - cell
		if cellRem < 0 {
			cellRem = 0
		}
		if rem < 0 || cellRem < rem {
			rem = cellRem
		}
	}
	return rem
}

// Add 记录收发字节数。
func (m *TrafficMeter) Add(n int64) {
	if n <= 0 {
		return
	}
	m.RolloverIfNeeded()
	m.totalBytes.Add(n)
	if m.isCellular.Load() {
		m.cellBytes.Add(n)
	}
}

// Snapshot 返回当前日期、总字节与蜂窝字节快照。
func (m *TrafficMeter) Snapshot() (date string, total, cell int64) {
	m.RolloverIfNeeded()
	m.mu.Lock()
	date = m.dateStr
	m.mu.Unlock()
	return date, m.totalBytes.Load(), m.cellBytes.Load()
}

// CheckBudget 判断当前流量是否仍在每日总预算与蜂窝预算内。
func (m *TrafficMeter) CheckBudget(dailyLimitMB, cellularLimitMB int) (bool, string) {
	_, total, cell := m.Snapshot()
	if dailyLimitMB > 0 && total >= int64(dailyLimitMB)*1024*1024 {
		return false, "daily_traffic_cap"
	}
	if m.isCellular.Load() {
		if cellularLimitMB <= 0 || cell >= int64(cellularLimitMB)*1024*1024 {
			return false, "cellular_traffic_cap"
		}
	}
	return true, ""
}

// CountingConn 包装 net.Conn，实时统计读写字节。
type CountingConn struct {
	net.Conn
	meter *TrafficMeter
}

func (c *CountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.meter != nil {
		c.meter.Add(int64(n))
	}
	return n, err
}

func (c *CountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.meter != nil {
		c.meter.Add(int64(n))
	}
	return n, err
}

// CountingDialer 包装 net.Dialer，计入每次连接固定握手包头开销。
type CountingDialer struct {
	Dialer *net.Dialer
	Meter  *TrafficMeter
}

// NewCountingDialer 创建带默认超时与流量统计的 Dialer。
func NewCountingDialer(meter *TrafficMeter, timeout time.Duration) *CountingDialer {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	return &CountingDialer{
		Dialer: &net.Dialer{Timeout: timeout, KeepAlive: -1},
		Meter:  meter,
	}
}

func (d *CountingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.Meter != nil {
		if ok, reason := d.Meter.CheckCurrentBudget(); !ok {
			return nil, &BudgetExceededError{Reason: reason}
		}
	}
	conn, err := d.Dialer.DialContext(ctx, network, addr)
	if err != nil {
		if d.Meter != nil {
			d.Meter.Add(FailedDialOverhead)
		}
		return nil, err
	}
	if d.Meter != nil {
		d.Meter.Add(HeaderOverheadPerConn)
	}
	return &CountingConn{Conn: conn, meter: d.Meter}, nil
}
