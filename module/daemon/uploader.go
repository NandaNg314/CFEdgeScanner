package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// MaxIngestBatchSize 与 Worker POST /ingest 单批上限严格对齐。
const MaxIngestBatchSize = 500

// IngestPayload 定义对齐 Worker 契约的 POST /ingest 请求体。
type IngestPayload struct {
	Entries []string `json:"entries"`
}

// IngestResponse 解析 Worker POST /ingest 响应统计。
type IngestResponse struct {
	OK         *bool `json:"ok"`
	Accepted   int   `json:"accepted"`
	Added      int   `json:"added"`
	Duplicate  int   `json:"duplicate"`
	Rejected   int   `json:"rejected"`
	QueueCount int   `json:"queue_count"`
}

// WorkerStatusResponse 解析 Worker GET /status 摘要字段。
type WorkerStatusResponse struct {
	QueueCount     *int   `json:"queue_count"`
	TotalIngested  *int   `json:"total_ingested"`
	LastConsumedAt string `json:"last_consumed_at"`
}

// ShouldUpload 判断当前是否满足攒批延迟上传条件。
func ShouldUpload(pendingCount int, lastUploadTS, nowUnix int64, cfg Config, force bool) bool {
	if pendingCount <= 0 {
		return false
	}
	if force {
		return true
	}
	if pendingCount >= cfg.BatchUploadCount {
		return true
	}
	if lastUploadTS <= 0 || (nowUnix-lastUploadTS) >= int64(cfg.BatchUploadIntervalSec) {
		return true
	}
	return false
}

// UploadPending 按 Worker 契约每批最多 500 条分块发送 {"entries": chunk} 至 POST /ingest，
// 单批确认成功（2xx 且 ok != false）即增量移除该批，避免积压报错或中途失败整批重传。
func UploadPending(ctx context.Context, paths DataPaths, cfg Config, state *State, _ []Hit, dialer *CountingDialer, force bool) (int, error) {
	pending := LoadPending(paths.PendingUpload)
	if len(pending) == 0 {
		return 0, nil
	}
	now := time.Now().Unix()
	if !ShouldUpload(len(pending), state.LastUploadTS, now, cfg, force) {
		return 0, nil
	}
	if strings.TrimSpace(cfg.WorkerURL) == "" {
		return 0, fmt.Errorf("worker_url not configured")
	}
	token := ReadToken(paths)
	if token == "" {
		return 0, fmt.Errorf("token not configured")
	}

	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: GetRootCAs(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	endpoint := strings.TrimRight(cfg.WorkerURL, "/") + "/ingest"
	var (
		totalSent     int
		totalAccepted int
		totalAdded    int
		totalDup      int
		totalRejected int
	)

	for start := 0; start < len(pending); start += MaxIngestBatchSize {
		end := start + MaxIngestBatchSize
		if end > len(pending) {
			end = len(pending)
		}
		chunk := pending[start:end]

		bodyBytes, err := json.Marshal(IngestPayload{Entries: chunk})
		if err != nil {
			state.LastUploadStatus = "error: marshal_failed"
			return totalSent, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			state.LastUploadStatus = "error: " + sanitizeError(err.Error(), token)
			return totalSent, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "cfedge-daemon/"+DaemonVersion)

		resp, err := client.Do(req)
		if err != nil {
			sanitized := sanitizeError(err.Error(), token)
			state.LastUploadStatus = "error: " + sanitized
			return totalSent, fmt.Errorf("%s", sanitized)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := fmt.Sprintf("http %d", resp.StatusCode)
			state.LastUploadStatus = "error: " + msg
			return totalSent, fmt.Errorf("upload failed: %s", msg)
		}

		var parsed IngestResponse
		if len(bytes.TrimSpace(respBody)) > 0 {
			if err := json.Unmarshal(respBody, &parsed); err == nil {
				if parsed.OK != nil && !*parsed.OK {
					state.LastUploadStatus = "error: worker_rejected"
					return totalSent, fmt.Errorf("upload failed: worker returned ok=false")
				}
				totalAccepted += parsed.Accepted
				totalAdded += parsed.Added
				totalDup += parsed.Duplicate
				totalRejected += parsed.Rejected
			}
		}

		// 单批确认成功（含 Worker 硬拒绝的非法条目）后立刻增量移除该批，防止队列死卡或重复提交。
		removePendingChunk(paths.PendingUpload, chunk)
		totalSent += len(chunk)
		state.LastUploadTS = now
		state.LastUploadCount = totalSent
	}

	state.LastUploadStatus = fmt.Sprintf(
		"ok (accepted=%d, added=%d, dup=%d, rejected=%d)",
		totalAccepted, totalAdded, totalDup, totalRejected,
	)

	// 顺带同步一次 GET /status，失败不阻断上报成功状态。
	if statusText, err := syncWorkerStatus(ctx, client, cfg.WorkerURL, token); err == nil {
		state.WorkerStatus = statusText
	}
	return totalSent, nil
}

func removePendingChunk(pendingPath string, sent []string) {
	sentSet := make(map[string]struct{}, len(sent))
	for _, line := range sent {
		sentSet[line] = struct{}{}
	}
	latest := LoadPending(pendingPath)
	remaining := make([]string, 0, len(latest))
	for _, line := range latest {
		if _, done := sentSet[line]; !done {
			remaining = append(remaining, line)
		}
	}
	_ = SavePending(pendingPath, remaining)
}

// SyncWorkerStatusOnly 仅查询 Worker GET /status 返回脱敏摘要。
func SyncWorkerStatusOnly(ctx context.Context, paths DataPaths, cfg Config, dialer *CountingDialer) (string, error) {
	if strings.TrimSpace(cfg.WorkerURL) == "" {
		return "", fmt.Errorf("worker_url not configured")
	}
	token := ReadToken(paths)
	if token == "" {
		return "", fmt.Errorf("token not configured")
	}
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: GetRootCAs(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return syncWorkerStatus(ctx, client, cfg.WorkerURL, token)
}

func syncWorkerStatus(ctx context.Context, client *http.Client, workerURL, token string) (string, error) {
	endpoint := strings.TrimRight(workerURL, "/") + "/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "cfedge-daemon/"+DaemonVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s", sanitizeError(err.Error(), token))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status http %d", resp.StatusCode)
	}

	// 解析 Worker 标准字段输出简洁脱敏摘要。
	var ws WorkerStatusResponse
	if err := json.Unmarshal(body, &ws); err == nil && (ws.QueueCount != nil || ws.TotalIngested != nil || ws.LastConsumedAt != "") {
		parts := make([]string, 0, 3)
		if ws.QueueCount != nil {
			parts = append(parts, fmt.Sprintf("queue=%d", *ws.QueueCount))
		}
		if ws.TotalIngested != nil {
			parts = append(parts, fmt.Sprintf("ingested=%d", *ws.TotalIngested))
		}
		if ws.LastConsumedAt != "" {
			parts = append(parts, "consumed="+sanitizeError(ws.LastConsumedAt, token))
		}
		return strings.Join(parts, " "), nil
	}

	// 兼容非标准响应：仅做 Token 脱敏与长度截断。
	txt := sanitizeError(strings.TrimSpace(string(body)), token)
	if len(txt) > 240 {
		txt = txt[:240]
	}
	return txt, nil
}

func sanitizeError(msg, token string) string {
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "***")
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return msg
}
