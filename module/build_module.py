#!/usr/bin/env python3
"""Build script for CFEdge Scanner Root Module (oss & personal editions)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = MODULE_ROOT.parent
DAEMON_DIR = MODULE_ROOT / "daemon"
TEMPLATE_DIR = MODULE_ROOT / "template"
BIN_DIR = TEMPLATE_DIR / "bin"
DIST_DIR = MODULE_ROOT / "dist"
PERSONAL_PROPS = PROJECT_ROOT / "local.personal.properties"


def find_bash() -> Path:
    """Locate a real POSIX bash executable cross-platform (avoiding System32 WSL stub)."""
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return git_bash
        alt = Path(r"C:\Program Files\Git\usr\bin\bash.exe")
        if alt.is_file():
            return alt
        raise RuntimeError(f"Git Bash not found: {git_bash}")
    found = shutil.which("bash")
    return Path(found) if found else Path("/bin/bash")

VERSION = "v1.2.0"
OSS_ZIP = DIST_DIR / f"CFEdgeScanner-Module-oss-{VERSION}.zip"
PERSONAL_ZIP = DIST_DIR / f"CFEdgeScanner-Module-personal-{VERSION}.zip"

EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\U00002600-\U000027BF"
    "\U00002B50"
    "\U0000231A-\U0000231B"
    "\U000023E9-\U000023F3"
    "]+",
    flags=re.UNICODE,
)


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, input_data: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_data,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_properties(path: Path) -> dict[str, str]:
    props: dict[str, str] = {}
    if not path.is_file():
        return props
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def build_base_config() -> dict[str, object]:
    return {
        "strategy": "eco",
        "regions": ["SG", "HK", "JP", "US", "KR", "TW", "EU"],
        "daily_limit_mb": 12,
        "cellular_limit_mb": 3,
        "min_battery_pct": 30,
        "max_temp_decideg": 390,
        "max_load_1m": 20.0,
        "probe_mode": "GENERIC_TRACE",
        "sni_host": "",
        "probe_path": "/cdn-cgi/trace",
        "expect_status": 200,
        "expect_header": "",
        "ws_probe": True,
        "ws_path": "/",
        "max_rtt_ms": 1000,
        "max_fraud_score": 60,
        "only_residential": False,
        "include_cf_official": False,
        "worker_url": "",
        "port": 443,
        "batch_upload_count": 5,
        "batch_upload_interval_sec": 1800,
        "cooldown_days": 30,
        "seen_prune_days": 35,
    }


def step_go_test() -> None:
    print("[1/7] Running Go unit tests...")
    proc = run_cmd(["go", "test", "-count=1", "-v", "./..."], cwd=DAEMON_DIR)
    print(proc.stdout.strip())


def step_cross_compile() -> dict[str, int]:
    print("[2/7] Cross-compiling static Linux binaries (arm64 / amd64)...")
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    sizes: dict[str, int] = {}
    for arch in ("arm64", "amd64"):
        out_path = BIN_DIR / f"cfedge-daemon-{arch}"
        env = os.environ.copy()
        env["GOOS"] = "linux"
        env["GOARCH"] = arch
        env["CGO_ENABLED"] = "0"
        run_cmd(
            ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(out_path), "."],
            cwd=DAEMON_DIR,
            env=env,
        )
        size = out_path.stat().st_size
        sizes[arch] = size
        print(f"  - {out_path.name}: {size:,} bytes ({size / 1024 / 1024:.2f} MiB)")
    return sizes


def step_check_scripts_and_lf() -> None:
    print("[3/7] Checking pure LF / no BOM and bash -n syntax...")
    text_files = [
        TEMPLATE_DIR / "module.prop",
        TEMPLATE_DIR / "customize.sh",
        TEMPLATE_DIR / "service.sh",
        TEMPLATE_DIR / "action.sh",
        TEMPLATE_DIR / "uninstall.sh",
        TEMPLATE_DIR / "webroot" / "index.html",
        TEMPLATE_DIR / "META-INF" / "com" / "google" / "android" / "update-binary",
        TEMPLATE_DIR / "META-INF" / "com" / "google" / "android" / "updater-script",
    ]
    for p in text_files:
        raw = p.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise RuntimeError(f"UTF-8 BOM detected: {p}")
        if b"\r" in raw:
            raise RuntimeError(f"CRLF/CR detected: {p}")

    shell_files = [
        TEMPLATE_DIR / "customize.sh",
        TEMPLATE_DIR / "service.sh",
        TEMPLATE_DIR / "action.sh",
        TEMPLATE_DIR / "uninstall.sh",
        TEMPLATE_DIR / "META-INF" / "com" / "google" / "android" / "update-binary",
    ]
    bash_bin = find_bash()
    if not bash_bin.is_file():
        raise RuntimeError(f"bash not found: {bash_bin}")
    for sf in shell_files:
        posix = sf.resolve().as_posix()
        run_cmd([str(bash_bin), "-n", posix])
        print(f"  - bash -n OK & pure LF: {sf.relative_to(MODULE_ROOT).as_posix()}")


def step_check_webui() -> None:
    print("[4/7] Validating WebUI (0 Emoji, 0 alert/confirm, node --check)...")
    html_path = TEMPLATE_DIR / "webroot" / "index.html"
    content = html_path.read_text(encoding="utf-8")
    emoji_match = EMOJI_RE.search(content)
    if emoji_match:
        raise RuntimeError(f"Emoji detected in WebUI: {emoji_match.group(0)!r}")
    if re.search(r"\b(alert|confirm)\s*\(", content):
        raise RuntimeError("Forbidden alert()/confirm() detected in WebUI")
    script_match = re.search(r"<script[^>]*>(.*?)</script>", content, flags=re.S | re.I)
    if not script_match:
        raise RuntimeError("Inline <script> not found in WebUI")
    js_code = script_match.group(1)
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
        tf.write(js_code)
        tmp_js = Path(tf.name)
    try:
        run_cmd(["node", "--check", str(tmp_js)])
    finally:
        tmp_js.unlink(missing_ok=True)
    print("  - WebUI checks passed (0 Emoji, 0 alert/confirm, JS syntax OK)")


def should_be_executable(arcname: str) -> bool:
    if arcname.endswith(".sh"):
        return True
    if arcname.endswith("META-INF/com/google/android/update-binary"):
        return True
    if arcname.startswith("bin/cfedge-daemon"):
        return True
    return False


def create_module_zip(out_zip: Path, default_cfg: dict[str, object]) -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    if out_zip.exists():
        out_zip.unlink()

    cfg_bytes = (json.dumps(default_cfg, indent=2) + "\n").encode("utf-8")

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for fpath in sorted(TEMPLATE_DIR.rglob("*")):
            if not fpath.is_file():
                continue
            rel = fpath.relative_to(TEMPLATE_DIR).as_posix()
            if rel.startswith("system/") or "/system/" in rel:
                raise RuntimeError(f"Forbidden system/ path detected: {rel}")

            zi = zipfile.ZipInfo(rel)
            zi.create_system = 3  # Unix
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if should_be_executable(rel) else 0o644
            zi.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(zi, fpath.read_bytes())

        # Write edition-specific config.default.json
        zi_cfg = zipfile.ZipInfo("config.default.json")
        zi_cfg.create_system = 3
        zi_cfg.compress_type = zipfile.ZIP_DEFLATED
        zi_cfg.external_attr = (stat.S_IFREG | 0o644) << 16
        zf.writestr(zi_cfg, cfg_bytes)


def verify_zip(zip_path: Path, is_oss: bool, extra_forbidden: list[bytes]) -> None:
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupted ZIP member in {zip_path.name}: {bad}")

        names = zf.namelist()
        if any(n.startswith("system/") or "/system/" in n for n in names):
            raise RuntimeError(f"Forbidden system/ directory inside {zip_path.name}")
        if "secret.conf" in names:
            raise RuntimeError(f"Forbidden secret.conf inside {zip_path.name}")

        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o777
            expected = 0o755 if should_be_executable(info.filename) else 0o644
            if mode != expected:
                raise RuntimeError(f"Permission mismatch for {info.filename} in {zip_path.name}: got {oct(mode)}, expected {oct(expected)}")

            data = zf.read(info.filename)
            # 扩大凭据扫描范围至 .json / .sh / .html
            if info.filename.endswith((".json", ".sh", ".html")):
                low_data = data.lower()
                if b"bearer " in low_data and info.filename.endswith(".json"):
                    raise RuntimeError(f"Possible bearer header inside {info.filename} of {zip_path.name}")
                if info.filename.endswith(".json") and b"\"token\"" in low_data:
                    raise RuntimeError(f"Possible token field inside {info.filename} of {zip_path.name}")
                if info.filename.endswith((".sh", ".html")) and re.search(rb"bearer\s+[A-Za-z0-9._\-]{16,}", data, flags=re.I):
                    raise RuntimeError(f"Possible hardcoded bearer token inside {info.filename} of {zip_path.name}")
                if info.filename.endswith(".sh") and re.search(rb"(?m)^\s*(?:export\s+)?TOKEN=['\"]?[A-Za-z0-9._\-]{16,}", data, flags=re.I):
                    raise RuntimeError(f"Possible hardcoded token assignment inside {info.filename} of {zip_path.name}")
                if info.filename.endswith(".html") and re.search(rb"\btoken\s*[:=]\s*['\"][A-Za-z0-9._\-]{20,}['\"]", data, flags=re.I):
                    raise RuntimeError(f"Possible hardcoded token literal inside {info.filename} of {zip_path.name}")

            if is_oss:
                low = data.lower()
                for sig in extra_forbidden:
                    if sig and sig.lower() in low:
                        raise RuntimeError(f"OSS leak detected in {zip_path.name}:{info.filename}")

    size = zip_path.stat().st_size
    digest = sha256_file(zip_path)
    print(f"  - Verified {zip_path.name}: {size:,} bytes | SHA256={digest}")


def step_package_and_verify() -> dict[str, tuple[int, str]]:
    print("[5/7] Packaging oss & personal module ZIPs...")
    oss_cfg = build_base_config()
    create_module_zip(OSS_ZIP, oss_cfg)

    props = parse_properties(PERSONAL_PROPS)
    personal_cfg = build_base_config()
    sni_host = props.get("personal.sniHost", "")
    probe_path = props.get("personal.probePath", "/cdn-cgi/trace")
    expect_header = props.get("personal.expectHeader", "")
    worker_url = props.get("personal.workerUrl", "")
    expect_status_raw = props.get("personal.expectStatus", "200")
    try:
        expect_status = int(expect_status_raw)
    except ValueError:
        expect_status = 200

    # Inject only non-secret defaults; NEVER inject any Token.
    if sni_host:
        personal_cfg["probe_mode"] = "CUSTOM_HTTP"
        personal_cfg["sni_host"] = sni_host
        personal_cfg["probe_path"] = probe_path or "/"
        personal_cfg["expect_status"] = expect_status
        personal_cfg["expect_header"] = expect_header
    if worker_url:
        personal_cfg["worker_url"] = worker_url

    create_module_zip(PERSONAL_ZIP, personal_cfg)

    print("[6/7] Running ZIP integrity, permission, zero-system, and leak gates...")
    # Load optional local blocklist entries from env or gitignored local.personal.properties (never hardcoded).
    forbidden: list[bytes] = []
    env_block = os.environ.get("OSS_FORBIDDEN_STRINGS", "")
    for item in env_block.split(","):
        s = item.strip()
        if s:
            forbidden.append(s.encode("utf-8"))
    for v in (sni_host, worker_url):
        if v:
            forbidden.append(v.encode("utf-8"))
    verify_zip(OSS_ZIP, is_oss=True, extra_forbidden=forbidden)
    verify_zip(PERSONAL_ZIP, is_oss=False, extra_forbidden=[])

    # Also double check personal config.default.json has expected keys and zero token keys.
    with zipfile.ZipFile(PERSONAL_ZIP, "r") as zf:
        pcfg = json.loads(zf.read("config.default.json").decode("utf-8"))
        for k in pcfg:
            if "token" in k.lower() or "secret" in k.lower():
                raise RuntimeError(f"Unexpected secret key in personal config.default.json: {k}")

    return {
        OSS_ZIP.name: (OSS_ZIP.stat().st_size, sha256_file(OSS_ZIP)),
        PERSONAL_ZIP.name: (PERSONAL_ZIP.stat().st_size, sha256_file(PERSONAL_ZIP)),
    }


def step_local_cli_smoke_test() -> None:
    print("[7/7] Running local CLI smoke test (--data-dir, --set-token-stdin, --status)...")
    with tempfile.TemporaryDirectory(prefix="cfedge_smoke_") as tmp:
        tmp_dir = Path(tmp)
        suffix = ".exe" if os.name == "nt" else ""
        exe_path = tmp_dir / f"cfedge-daemon-smoke{suffix}"
        data_dir = tmp_dir / "data"
        data_dir.mkdir()

        run_cmd(["go", "build", "-o", str(exe_path), "."], cwd=DAEMON_DIR)

        dummy_token = "smoke_synthetic_token_value_987654"
        run_cmd([str(exe_path), "--data-dir", str(data_dir), "--set-token-stdin"], input_data=dummy_token)

        st_proc = run_cmd([str(exe_path), "--data-dir", str(data_dir), "--status"])
        st_raw = st_proc.stdout.strip()
        if dummy_token in st_raw:
            raise RuntimeError("SECURITY FAIL: --status leaked plaintext token!")
        st = json.loads(st_raw)
        if not st.get("token_configured") or st.get("token_len") != len(dummy_token):
            raise RuntimeError(f"Unexpected token metadata in --status: {st.get('token_configured')} / {st.get('token_len')}")
        if st.get("version") != "1.2.0":
            raise RuntimeError(f"Unexpected version: {st.get('version')}")
        if st.get("probing") is not False:
            raise RuntimeError(f"Expected probing=False in idle smoke test, got {st.get('probing')!r}")

        # Ensure invalid config is rejected
        bad = subprocess.run(
            [str(exe_path), "--data-dir", str(data_dir), "--set-config", '{"daily_limit_mb":-5}'],
            capture_output=True,
            text=True,
        )
        if bad.returncode == 0:
            raise RuntimeError("Expected --set-config to reject negative daily_limit_mb")

        bad_rtt = subprocess.run(
            [str(exe_path), "--data-dir", str(data_dir), "--set-config", '{"max_rtt_ms":10}'],
            capture_output=True,
            text=True,
        )
        if bad_rtt.returncode == 0:
            raise RuntimeError("Expected --set-config to reject out-of-range max_rtt_ms")

        # Ensure --clear-seen resets cooldown pool cleanly
        (data_dir / "seen_ips.tsv").write_text("203.0.113.10\t1700000000\n", encoding="utf-8")
        clr = run_cmd([str(exe_path), "--data-dir", str(data_dir), "--clear-seen"])
        if not json.loads(clr.stdout.strip()).get("ok"):
            raise RuntimeError(f"Expected --clear-seen ok=true, got: {clr.stdout}")
        if (data_dir / "seen_ips.tsv").read_text(encoding="utf-8") != "":
            raise RuntimeError("Expected seen_ips.tsv to be empty after --clear-seen")

        print(f"  - Smoke test OK: version={st['version']}, token_configured={st['token_configured']}, token_len={st['token_len']}, leaked=False")


def main() -> int:
    try:
        step_go_test()
        step_cross_compile()
        step_check_scripts_and_lf()
        step_check_webui()
        step_package_and_verify()
        step_local_cli_smoke_test()
        print("BUILD COMPLETE: all gates passed.")
        return 0
    except Exception as exc:
        print(f"BUILD FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
