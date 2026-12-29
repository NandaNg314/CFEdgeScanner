#!/usr/bin/env python3
"""
Generic Cloudflare KV Mobile Queue Consumer (Zero External Dependencies)
通用 Cloudflare KV 移动端候选队列消费脚本（零第三方依赖，纯 Python 3 标准库）

Features / 核心特性:
  1. Zero-write fast exit when the KV queue is empty (no CF CIDR fetch, <1s).
     空队列零 KV 写请求快速退出（不额外拉取 CF 网段，1 秒内完成）。
  2. Race-safe two-read diff writeback (GET1 -> local atomic save -> GET2 -> keep GET2 - GET1)
     so concurrent uploads from mobile devices during consumption are never lost.
     二次读差集回写防并发丢单，确保消费窗口内移动端并发上传的新候选不丢失。
  3. Strict IPv4 validation (public routable only, excludes Cloudflare official CIDRs,
     excludes common public DNS resolvers, port 1..65535 excluding 80, valid ISO #cc=XX),
     plus automatic garbage-line cleanup to avoid infinite loops.
     严格公网 IPv4 / 非 CF 官方段 / 非公共 DNS / 端口与国码校验，并自动清洗垃圾行防空转。
  4. Cross-process file lock, atomic writes, rolling retention window (default 48h),
     and optional cooldown-protected systemd service trigger.
     跨进程文件锁、原子落盘、48 小时滑动保留窗口与可选冷却防抖的 systemd 服务触发。

Environment Variables / 环境变量:
  CF_API_TOKEN         (required / 必填) Cloudflare API token with Workers KV Read/Write.
  CF_ACCOUNT_ID        (required / 必填) Cloudflare Account ID.
  CF_NAMESPACE_ID      (required / 必填) Cloudflare Workers KV Namespace ID.
  OUTPUT_FILE          (default: ./mobile_candidates.txt) Local output candidate file path.
  QUEUE_KEY            (default: MOBILE_QUEUE.txt) KV key for pending queue lines.
  META_KEY             (default: MOBILE_QUEUE_META.json) KV key for queue metadata JSON.
  TRIGGER_SERVICE      (optional / 可选) systemd unit name to trigger via `systemctl start --no-block`.
  TRIGGER_COOLDOWN_SEC (default: 1800) Minimum seconds between service triggers.
  RETENTION_HOURS      (default: 48) Local candidate file retention hours before expiration.
  MAX_CANDIDATES       (default: 2000) Maximum candidate entries retained locally and per batch.
  STATE_FILE           (optional / 可选) Path to trigger cooldown state JSON.
  ENV_FILE             (optional / 可选) Path to .env file to load missing env vars.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

CF_IPS_URL = "https://api.cloudflare.com/client/v4/ips"
FALLBACK_CF_CIDRS: tuple[str, ...] = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)

# Common public DNS resolvers excluded from proxy/edge candidates
# 常见公共 DNS 解析器 IP，硬排除防误判为可用代理候选
PUBLIC_DNS_IPS: frozenset[str] = frozenset({
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "223.5.5.5", "223.6.6.6",
    "119.29.29.29", "114.114.114.114", "114.114.115.115",
    "94.140.14.14", "94.140.15.15", "180.76.76.76", "2.2.2.2",
    "4.2.2.1", "4.2.2.2", "76.76.2.0", "76.76.10.0",
})

INVALID_CCS: frozenset[str] = frozenset({"XX", "ZZ", "T1", "A1", "A2", "O1"})
_CC_TAG_RE = re.compile(r"#cc=([A-Z]{2})$")


def load_env_file(path: str | Path | None) -> None:
    """Load KEY=VALUE pairs from a dotenv file without overriding existing env vars.
    从 .env 文件加载环境变量（不覆盖已存在的系统环境变量）。
    """
    if not path:
        return
    p = Path(path)
    if not p.is_file():
        return
    try:
        for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                os.environ.setdefault(k, v)
    except PermissionError:
        pass


def _utc_now_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _fix_ownership(path: Path) -> None:
    """Ensure 0644 mode and align owner/group with parent directory when run as root.
    设置 0644 权限；以 root 运行时自动对齐父目录属主，避免下游非 root 服务读取/写入失败。
    """
    try:
        os.chmod(path, 0o644)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            st = path.parent.stat()
            os.chown(path, st.st_uid, st.st_gid)
    except Exception:
        pass


@contextmanager
def _file_lock(path: Path):
    """Cross-process exclusive file lock via fcntl.flock (graceful no-op on Windows).
    基于 fcntl.flock 的跨进程独占文件锁（非 POSIX 平台优雅降级）。
    """
    if _fcntl is None:
        yield
        return
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = None
    try:
        fd = open(lock_path, "a+", encoding="utf-8")
        _fix_ownership(lock_path)
        _fcntl.flock(fd.fileno(), _fcntl.LOCK_EX)
        yield
    finally:
        if fd is not None:
            try:
                _fcntl.flock(fd.fileno(), _fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                fd.close()
            except Exception:
                pass


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 text via a temporary sibling file and rename.
    通过同目录临时文件 + 原子替换写入 UTF-8 文本，防止并发读到半截文件。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    _fix_ownership(tmp)
    tmp.replace(path)
    _fix_ownership(path)


def _atomic_write_json(path: Path, data: dict) -> None:
    _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def is_valid_cc(cc: str) -> bool:
    """Validate ISO 3166-1 alpha-2 country code (excluding reserved placeholders).
    校验是否为合法 ISO 2 字母国码（排除 XX/ZZ/T1/A1/A2/O1 保留码）。
    """
    c = (cc or "").strip().upper()
    return len(c) == 2 and c.isalpha() and c not in INVALID_CCS


def is_excluded_public_ip(ip: str) -> bool:
    return str(ip or "").strip() in PUBLIC_DNS_IPS


def fetch_cf_networks(timeout: float = 10.0) -> list[ipaddress.IPv4Network]:
    """Fetch official Cloudflare IPv4 CIDRs with built-in fallback list.
    拉取 Cloudflare 官方 IPv4 网段，网络失败时自动回退内置列表。
    """
    cidrs: list[str] = list(FALLBACK_CF_CIDRS)
    try:
        req = urllib.request.Request(
            CF_IPS_URL,
            headers={"User-Agent": "mobile-queue-consumer/1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        got = (data.get("result") or {}).get("ipv4_cidrs") or []
        valid = [c for c in got if isinstance(c, str) and "/" in c]
        if valid:
            cidrs = valid
    except Exception:
        pass
    nets: list[ipaddress.IPv4Network] = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
            if net.version == 4:
                nets.append(net)
        except ValueError:
            continue
    return nets


def is_cf_official(ip: str, cf_nets: list[ipaddress.IPv4Network]) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(addr in net for net in cf_nets)


def _kv_value_url(account_id: str, namespace_id: str, key: str) -> str:
    key_q = urllib.parse.quote(key, safe="")
    return (
        f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
        f"/storage/kv/namespaces/{namespace_id}/values/{key_q}"
    )


def kv_get_text(
    account_id: str,
    namespace_id: str,
    token: str,
    key: str,
    *,
    timeout: float = 15.0,
) -> str | None:
    """GET a Cloudflare Workers KV value as UTF-8 text; returns None on 404.
    读取 Cloudflare KV 文本值；404 返回 None，其他异常向上抛出。
    """
    url = _kv_value_url(account_id, namespace_id, key)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "mobile-queue-consumer/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            e.close()
            return None
        raise


def kv_put_text(
    account_id: str,
    namespace_id: str,
    token: str,
    key: str,
    text: str,
    *,
    content_type: str = "text/plain; charset=utf-8",
    timeout: float = 15.0,
) -> None:
    """PUT a UTF-8 value to Cloudflare Workers KV and assert API success.
    写入 Cloudflare KV 并校验接口返回 success=True。
    """
    url = _kv_value_url(account_id, namespace_id, key)
    req = urllib.request.Request(
        url,
        data=text.encode("utf-8"),
        method="PUT",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": content_type,
            "User-Agent": "mobile-queue-consumer/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except Exception as e:
        raise RuntimeError(f"KV PUT invalid JSON response for {key}") from e
    if not isinstance(data, dict) or not data.get("success"):
        raise RuntimeError(f"KV PUT failed for {key}: {data}")


def validate_candidate_line(
    raw_line: str,
    cf_nets: list[ipaddress.IPv4Network],
    *,
    exclude_cf: bool = True,
) -> tuple[tuple[str, int], str] | None:
    """Parse & validate one candidate line: public IPv4, optional :port (!=80), optional #cc=XX.
    解析并校验单行候选：公网 IPv4、非 CF 官方（可配）、非公共 DNS、端口 1..65535 且 !=80、合法 #cc=XX。
    """
    s = raw_line.strip()
    if not s or s.startswith("#"):
        return None

    cc = ""
    if "#" in s:
        body, frag = s.split("#", 1)
        m = _CC_TAG_RE.search("#" + frag)
        if m:
            cand_cc = m.group(1).upper()
            if is_valid_cc(cand_cc):
                cc = cand_cc
    else:
        body = s

    body = body.strip()
    if not body or "/" in body or any(ch.isspace() for ch in body):
        return None

    port = 443
    host = body
    if ":" in body:
        host, port_s = body.rsplit(":", 1)
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port_s):
            return None
        port = int(port_s)

    if port == 80 or not (1 <= port <= 65535):
        return None

    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        return None

    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return None

    ip_s = str(addr)
    if is_excluded_public_ip(ip_s):
        return None
    if exclude_cf and is_cf_official(ip_s, cf_nets):
        return None

    return (ip_s, port), cc


def parse_queue_text(
    text: str,
    cf_nets: list[ipaddress.IPv4Network],
    *,
    max_items: int | None = None,
    exclude_cf: bool = True,
) -> dict[tuple[str, int], str]:
    """Parse candidate text into an ordered {(ip, port): cc} dict with deduplication.
    解析多行候选文本为有序字典 {(ip, port): cc}，自动去重并保留最新有效国码。
    """
    parsed: dict[tuple[str, int], str] = {}
    if not text:
        return parsed
    for raw in text.splitlines():
        item = validate_candidate_line(raw, cf_nets, exclude_cf=exclude_cf)
        if item is None:
            continue
        key, cc = item
        if key in parsed:
            old_cc = parsed.pop(key)
            parsed[key] = cc if cc else old_cc
        else:
            parsed[key] = cc
    if max_items is not None and len(parsed) > max_items:
        parsed = dict(list(parsed.items())[-max_items:])
    return parsed


def format_candidates(entries: dict[tuple[str, int], str], *, header: str | None = None) -> str:
    """Serialize {(ip, port): cc} entries into normalized line format.
    将候选条目序列化为标准文本格式（每行 ip:port 或 ip:port#cc=XX）。
    """
    lines: list[str] = []
    if header:
        lines.append(header)
    for (ip, port), cc in entries.items():
        if cc:
            lines.append(f"{ip}:{port}#cc={cc}")
        else:
            lines.append(f"{ip}:{port}")
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _count_local_valid_lines(path: Path, now: float, retention_sec: int) -> tuple[int, bool]:
    if not path.is_file():
        return 0, False
    try:
        st = path.stat()
        cnt = sum(
            1
            for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )
        if (now - st.st_mtime) > retention_sec:
            return 0, cnt > 0
        return cnt, False
    except Exception:
        return 0, False


def _load_local_candidates_with_ts_unlocked(
    path: Path,
    state_file: Path,
    now: float,
    retention_sec: int,
    cf_nets: list[ipaddress.IPv4Network],
    max_items: int,
    exclude_cf: bool,
) -> tuple[dict[tuple[str, int], str], dict[str, float]]:
    if not path.is_file():
        return {}, {}
    try:
        st = path.stat()
        raw = path.read_text(encoding="utf-8", errors="ignore")
        parsed = parse_queue_text(raw, cf_nets, max_items=None, exclude_cf=exclude_cf)
        if not parsed:
            return {}, {}
        state = _load_state(state_file)
        raw_ts_map = state.get("entry_ts") if isinstance(state.get("entry_ts"), dict) else {}
        fallback_ts = float(st.st_mtime)
        kept: dict[tuple[str, int], str] = {}
        new_ts_map: dict[str, float] = {}
        for key, cc in parsed.items():
            ep = f"{key[0]}:{key[1]}"
            try:
                ets = float(raw_ts_map.get(ep, fallback_ts))
            except (TypeError, ValueError):
                ets = fallback_ts
            if (now - ets) <= retention_sec:
                kept[key] = cc
                new_ts_map[ep] = ets
        if len(kept) > max_items:
            kept = dict(list(kept.items())[-max_items:])
            new_ts_map = {f"{k[0]}:{k[1]}": new_ts_map[f"{k[0]}:{k[1]}"] for k in kept}
        return kept, new_ts_map
    except Exception:
        return {}, {}


def _save_entry_ts_map(state_file: Path, entry_ts_map: dict[str, float]) -> None:
    state = _load_state(state_file)
    state["entry_ts"] = entry_ts_map
    try:
        _atomic_write_json(state_file, state)
    except Exception as e:
        print(
            f"[mobile-queue] WARN save entry_ts failed: {type(e).__name__}: {e}",
            file=sys.stderr,
            flush=True,
        )


def _load_state(path: Path) -> dict:
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _maybe_trigger_service(
    state_file: Path,
    now: float,
    now_iso: str,
    consumed_count: int,
    cooldown_sec: int,
    service_name: str,
) -> tuple[bool, str]:
    """Trigger a systemd service with cooldown and active-state checks.
    按冷却时间与活动状态检查决定是否非阻塞触发目标 systemd 服务。
    """
    state = _load_state(state_file)
    try:
        last_ts = float(state.get("last_trigger_ts") or 0.0)
    except (TypeError, ValueError):
        last_ts = 0.0

    if last_ts > 0.0 and (now - last_ts) < cooldown_sec:
        return False, "cooldown"

    try:
        chk = subprocess.run(
            ["systemctl", "is-active", "--quiet", service_name],
            timeout=5,
            check=False,
        )
        if chk.returncode == 0:
            return False, "already_running"
        subprocess.run(
            ["systemctl", "start", "--no-block", service_name],
            timeout=10,
            check=True,
        )
    except Exception as e:
        print(
            f"[mobile-queue] WARN trigger {service_name} failed: {type(e).__name__}: {e}",
            file=sys.stderr,
            flush=True,
        )
        return False, f"error:{type(e).__name__}"

    state["last_trigger_ts"] = now
    state["last_trigger_at"] = now_iso
    state["last_consumed_count"] = consumed_count
    state["service"] = service_name
    try:
        _atomic_write_json(state_file, state)
    except Exception as e:
        print(
            f"[mobile-queue] WARN save state failed: {type(e).__name__}: {e}",
            file=sys.stderr,
            flush=True,
        )
    return True, "started"


def consume_once(
    *,
    trigger_service: bool = False,
    dry_run: bool = False,
    env_file: str | Path | None = None,
) -> dict:
    """Execute one race-safe consumption cycle from Cloudflare Workers KV.
    执行单次防竞态的 Cloudflare KV 队列消费周期。
    """
    load_env_file(env_file or os.environ.get("ENV_FILE", ""))

    token = os.environ.get("CF_API_TOKEN", "").strip()
    account_id = os.environ.get("CF_ACCOUNT_ID", "").strip()
    namespace_id = os.environ.get("CF_NAMESPACE_ID", "").strip()

    if not token:
        return {"ok": False, "error": "missing_cf_api_token", "consumed": 0, "triggered": False}
    if not account_id:
        return {"ok": False, "error": "missing_cf_account_id", "consumed": 0, "triggered": False}
    if not namespace_id:
        return {"ok": False, "error": "missing_cf_namespace_id", "consumed": 0, "triggered": False}

    output_file = Path(os.environ.get("OUTPUT_FILE", "./mobile_candidates.txt"))
    queue_key = os.environ.get("QUEUE_KEY", "MOBILE_QUEUE.txt").strip() or "MOBILE_QUEUE.txt"
    meta_key = os.environ.get("META_KEY", "MOBILE_QUEUE_META.json").strip() or "MOBILE_QUEUE_META.json"
    service_name = os.environ.get("TRIGGER_SERVICE", "").strip()
    cooldown_sec = max(0, int(os.environ.get("TRIGGER_COOLDOWN_SEC", "1800")))
    retention_hours = max(1, int(os.environ.get("RETENTION_HOURS", "48")))
    max_candidates = max(1, int(os.environ.get("MAX_CANDIDATES", "2000")))
    kv_timeout = float(os.environ.get("KV_TIMEOUT_SEC", "10"))
    exclude_cf = os.environ.get("EXCLUDE_CF_OFFICIAL", "1").lower() in ("1", "true", "yes")

    default_state = output_file.parent / ".mobile_queue_state.json"
    state_file = Path(os.environ.get("STATE_FILE", str(default_state)))
    retention_sec = retention_hours * 3600

    with _file_lock(output_file):
        now = time.time()
        now_iso = _utc_now_iso(now)

        # First read under lock (GET1): zero-write fast exit on empty queue
        # 锁内首次读取（GET1）：空队列零写请求立即退出
        try:
            raw1 = kv_get_text(account_id, namespace_id, token, queue_key, timeout=kv_timeout)
        except Exception as e:
            return {
                "ok": False,
                "error": f"kv_get1_failed:{type(e).__name__}: {e}",
                "consumed": 0,
                "triggered": False,
            }

        if not raw1 or not raw1.strip():
            kept_local, has_expired = _count_local_valid_lines(output_file, now, retention_sec)
            if has_expired and not dry_run:
                header = f"# mobile_candidates updated_at={now_iso} count=0 expired=true"
                _atomic_write_text(output_file, header + "\n")
            return {
                "ok": True,
                "consumed": 0,
                "kept_local": kept_local,
                "remaining_kv": 0,
                "triggered": False,
                "trigger_reason": "empty_queue",
                "dry_run": dry_run,
            }

        cf_nets = fetch_cf_networks() if exclude_cf else []
        batch1 = parse_queue_text(raw1, cf_nets, max_items=max_candidates, exclude_cf=exclude_cf)
        existing_local, entry_ts_map = _load_local_candidates_with_ts_unlocked(
            output_file, state_file, now, retention_sec, cf_nets, max_candidates, exclude_cf
        )

        # Merge existing valid entries with new batch (per-entry expiry avoids zombie keep-alive)
        # 合并本地未过期候选与本批新候选（逐条维护 entry_ts，杜绝单文件 mtime 无限续期僵尸 IP）
        merged: dict[tuple[str, int], str] = dict(existing_local)
        for key, cc in batch1.items():
            old_cc = merged.pop(key, "")
            merged[key] = cc if cc else old_cc
            entry_ts_map[f"{key[0]}:{key[1]}"] = now
        if len(merged) > max_candidates:
            merged = dict(list(merged.items())[-max_candidates:])
        entry_ts_map = {f"{k[0]}:{k[1]}": entry_ts_map.get(f"{k[0]}:{k[1]}", now) for k in merged}

        if not dry_run and (batch1 or (output_file.is_file() and not existing_local)):
            header = f"# mobile_candidates updated_at={now_iso} count={len(merged)}"
            _atomic_write_text(output_file, format_candidates(merged, header=header))
            _save_entry_ts_map(state_file, entry_ts_map)

        # Race-safe second read & diff writeback (preserves new items and #cc= upgrades after GET1)
        # 二次读差集回写（保留 GET1 之后并发上传的新条目与新补全的 #cc= 标签）
        remaining: dict[tuple[str, int], str] = {}
        if not dry_run:
            try:
                raw2 = kv_get_text(account_id, namespace_id, token, queue_key, timeout=kv_timeout) or ""
                batch2 = parse_queue_text(raw2, cf_nets, max_items=None, exclude_cf=exclude_cf)
                remaining = {
                    k: v
                    for k, v in batch2.items()
                    if (k not in batch1) or (not batch1[k] and v)
                }
                if len(remaining) > max_candidates:
                    remaining = dict(list(remaining.items())[-max_candidates:])
                kv_put_text(
                    account_id,
                    namespace_id,
                    token,
                    queue_key,
                    format_candidates(remaining),
                    content_type="text/plain; charset=utf-8",
                    timeout=kv_timeout,
                )
            except Exception as e:
                return {
                    "ok": False,
                    "error": f"kv_diff_write_failed:{type(e).__name__}: {e}",
                    "consumed": len(batch1),
                    "kept_local": len(merged),
                    "triggered": False,
                }

            # Preserve existing metadata fields while updating queue_count and consumption stats
            # 保留既有元数据字段（如 last_uploaded_at / total_ingested / queue_rev），仅刷新消费计数
            try:
                meta_raw = kv_get_text(account_id, namespace_id, token, meta_key, timeout=kv_timeout)
                meta: dict = {}
                if meta_raw:
                    try:
                        loaded = json.loads(meta_raw)
                        if isinstance(loaded, dict):
                            meta = loaded
                    except Exception:
                        meta = {}
                meta["queue_count"] = len(remaining)
                meta["last_consumed_at"] = now_iso
                meta["last_consumed_count"] = len(batch1)
                kv_put_text(
                    account_id,
                    namespace_id,
                    token,
                    meta_key,
                    json.dumps(meta, ensure_ascii=False),
                    content_type="application/json; charset=utf-8",
                    timeout=kv_timeout,
                )
            except Exception as e:
                print(
                    f"[mobile-queue] WARN update {meta_key} failed: {type(e).__name__}: {e}",
                    file=sys.stderr,
                    flush=True,
                )

        triggered = False
        trigger_reason = "disabled"
        if dry_run:
            trigger_reason = "dry_run"
        elif not trigger_service:
            trigger_reason = "disabled"
        elif not service_name:
            trigger_reason = "no_service_configured"
        elif len(batch1) == 0:
            trigger_reason = "no_valid_items"
        else:
            triggered, trigger_reason = _maybe_trigger_service(
                state_file,
                now,
                now_iso,
                len(batch1),
                cooldown_sec,
                service_name,
            )

        return {
            "ok": True,
            "consumed": len(batch1),
            "kept_local": len(merged),
            "remaining_kv": len(remaining),
            "triggered": triggered,
            "trigger_reason": trigger_reason,
            "dry_run": dry_run,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Consume Cloudflare KV mobile candidate queue / 消费 Cloudflare KV 移动端候选队列"
    )
    parser.add_argument(
        "--trigger",
        action="store_true",
        help="Trigger TRIGGER_SERVICE via systemd with cooldown after consuming valid items / 消费有效条目后按冷却策略触发服务",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Read and parse only without writing local file, KV, or triggering service / 仅模拟解析不落盘不回写不触发",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional .env file path / 可选 .env 配置文件路径",
    )
    args = parser.parse_args(argv)

    res = consume_once(
        trigger_service=args.trigger,
        dry_run=args.dry_run,
        env_file=args.env_file,
    )
    ts = _utc_now_iso()
    if res.get("ok"):
        print(
            f"[{ts}] mobile_queue ok=True consumed={res.get('consumed', 0)} "
            f"kept_local={res.get('kept_local', 0)} remaining_kv={res.get('remaining_kv', 0)} "
            f"triggered={res.get('triggered', False)} reason={res.get('trigger_reason', '')} "
            f"dry_run={res.get('dry_run', False)}",
            flush=True,
        )
        return 0

    print(
        f"[{ts}] ERROR mobile_queue ok=False error={res.get('error', 'unknown')} "
        f"consumed={res.get('consumed', 0)} triggered={res.get('triggered', False)}",
        file=sys.stderr,
        flush=True,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
