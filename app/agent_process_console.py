#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
agent_process_console.py — 本地 AI Agent 进程控制台（单文件 Web）

用法:
  python -u agent_process_console.py
  浏览器打开 http://127.0.0.1:8765，使用本机账户私有口令登录。
  macOS 默认用共同工作区根目录 venv；Linux/VPS 默认用 /usr/bin/python3，兼容 crontab/nohup 风格命令。

功能: 查看 Python/Node 进程、端口占用、关闭/重启、记住常用命令；Web 页可一键用 venv 重启本控制台。
"""

from __future__ import annotations

import html
import json
import logging
import os
import re
import shlex
import sys
import shutil
import signal
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple
from urllib import error as urlerror
from urllib import request as urlrequest

import psutil
from flask import Flask, g, has_request_context, jsonify, redirect, request

from console_auth import ConsoleAuth

# ---------------------------------------------------------------------------
def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


APP_DIR = Path(__file__).resolve().parent
# Keep the managed workspace separate from the console source directory.
BASE_DIR = next((p for p in APP_DIR.parents if (p / "venv/bin/python").exists() and (p / "AGENTS.md").is_file()), APP_DIR)
BASE_DIR = Path(os.environ.get("HOSTOPS_WORKSPACE", BASE_DIR)).resolve()
STATE_DIR = Path(os.environ.get("HOSTOPS_MAC_STATE", APP_DIR)).resolve()
VENV_DIR = BASE_DIR / "venv"
VENV_PYTHON = VENV_DIR / "bin" / "python"
_managed_venv = os.environ.get("HOSTOPS_MANAGED_VENV")
HOSTOPS_VENV = Path(_managed_venv).resolve() if _managed_venv else None
DATA_FILE = STATE_DIR / ".agent_process_console.json"
CONSOLE_SCRIPT = Path(__file__).resolve()
SELF_RESTART_LOG = STATE_DIR / ".agent_restart_debug.log"
SYS_NAME = os.uname().sysname
HOST = (os.environ.get("AGENT_PROCESS_CONSOLE_HOST") or "127.0.0.1").strip()
PORT = _env_int("HOSTOPS_PORT", 8765)
PUBLIC_HOST = os.environ.get("AGENT_PROCESS_CONSOLE_PUBLIC_HOST", "").strip()
console_auth = ConsoleAuth(Path(os.environ.get("HOSTOPS_AUTH_DIR", Path.home() / ".agent-process-console")),
                           port=PORT, allow_local_password=SYS_NAME == "Darwin" and HOST in {"127.0.0.1", "::1"})
LAUNCHD_LABEL = os.environ.get("HOSTOPS_LAUNCH_LABEL", "com.user.agent-process-console")
LAUNCHD_WATCHDOG_LABEL = LAUNCHD_LABEL + "-watchdog"
MAC_LOG_DIR = Path(os.environ.get("HOSTOPS_MAC_LOG_DIR", Path.home() / "Library/Logs"))
LAUNCHD_DIR = Path(os.environ.get("HOSTOPS_LAUNCH_SCRIPTS", APP_DIR / "agent_process_console_launchd"))
LAUNCHD_INSTALL_SCRIPT = LAUNCHD_DIR / "install-agent-process-console-launchd.sh"
LAUNCHD_UNINSTALL_SCRIPT = LAUNCHD_DIR / "uninstall-agent-process-console-launchd.sh"
DEFAULT_SCOPE_ROOTS = (BASE_DIR,)
LOG_MAX_BYTES = _env_int("AGENT_PROCESS_CONSOLE_LOG_MAX_BYTES", 50 * 1024 * 1024)
LOG_TRIM_KEEP_BYTES = _env_int("AGENT_PROCESS_CONSOLE_LOG_TRIM_KEEP_BYTES", 2 * 1024 * 1024)
LOG_CLEAN_INTERVAL_SECONDS = _env_int("AGENT_PROCESS_CONSOLE_LOG_CLEAN_INTERVAL_SECONDS", 60)
_TRANSIENT_PROGRAM_KEYS = {
    "running",
    "identity_conflict",
    "runtime_cmdline",
    "runtime_cmdline_raw",
    "python_env",
    "python_env_detail",
    "cpu_percent",
    "memory_mb",
    "main_cpu_percent",
    "main_memory_mb",
    "machine_cpu_percent",
    "cpu_core_count",
    "logical_cpu_count",
    "process_count",
    "child_count",
    "top_processes",
    "script_mtime",
    "program_path",
    "workdir",
    "folder_grand",
    "folder_parent",
    "web_urls",
    "web_url",
    "web_alive",
    "operations_url",
    "operations_alive",
    "login_ready",
    "login_status",
    "login_detail",
}
_LOSF_PORT_RE = re.compile(r"TCP (\S+):(\d+) \(LISTEN\)$")
_SHELL_REDIRECT_RE = re.compile(r"^(?:\d?>{1,2}|\d?>&\d|<&\d|<).*$")
_RUNTIME_FLAGS_WITH_VALUE = {"--require", "-r", "--import", "--loader", "--experimental-loader"}
_WEB_SERVER_RE = re.compile(
    r"uvicorn|gunicorn|hypercorn|flask|streamlit|gradio|django|fastapi|"
    r"http\.server|SimpleHTTPRequestHandler|webpack|vite|next|nuxt|"
    r"express|nest|http-server|live-server|\bserve\b|werkzeug|aiohttp|"
    r"[\w.-]+:app\b",
    re.I,
)
_COMMON_WEB_PORTS = frozenset(
    {
        # 只放跨项目常见端口；项目专用端口交给 HTTP 探活和程序拓扑 hint。
        80,
        443,
        3000,
        3001,
        4173,
        4200,
        5000,
        5001,
        5173,
        8000,
        8001,
        8080,
        8088,
        8443,
        8765,
        8888,
        9000,
    }
)
_LAUNCHER_CHILD_RE = re.compile(
    r"node_modules[/\\]\.bin[/\\](?:vite|webpack)|"
    r"node_modules[/\\]tsx[/\\]|tsx[/\\]dist[/\\](?:preflight|loader)|"
    r"(?:^|\s)vite(?:\s|$)|"
    r"tsx\s+.*server|"
    r"npm\s+run\s+dev(?::web|:server)?",
    re.I,
)
_web_probe_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_WEB_PROBE_TTL = 45.0

app = Flask(__name__)
_lock = threading.Lock()
_data_io_lock = threading.RLock()
_managed: dict[str, subprocess.Popen] = {}
_proc_metric_cache: dict[int, tuple[float, float]] = {}
_program_tree_metric_cache: dict[int, tuple[float, float, dict[int, tuple[float, float]]]] = {}
_log_cleanup_lock = threading.Lock()
_last_log_cleanup = 0.0


def _session_token():
    auth = request.headers.get("Authorization", "")
    if re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", auth):
        return auth[7:]
    return None


def _is_authenticated() -> bool:
    return console_auth.authenticated(_session_token())


@app.after_request
def _private_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'; base-uri 'none'; connect-src 'self'; form-action 'self'; object-src 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.before_request
def _guard_request_access():
    if HOST in {"127.0.0.1", "::1", "localhost"} and request.host not in {
        f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}",
    }:
        return jsonify({"error": "invalid Host"}), 403
    origin = request.headers.get("Origin")
    if origin is not None and origin != request.host_url.rstrip("/"):
        return jsonify({"error": "blocked cross-origin local control request"}), 403
    if request.path in ("/login", "/api/login", "/api/meta"):
        return None
    state = console_auth.session_state(_session_token())
    if state == "setup":
        if request.path in ("/api/first-password", "/api/logout"):
            return None
        if request.path.startswith("/api/"):
            return jsonify({"error": "请先设置正式密码", "password_change_required": True}), 403
        return FIRST_PASSWORD_PAGE, 200, {"Cache-Control": "no-store"}
    if state != "active":
        if request.path.startswith("/api/") or "Authorization" in request.headers:
            return jsonify({"error": "auth required"}), 401
        return LOGIN_PAGE
    return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _default_data() -> dict[str, Any]:
    return {"programs": []}


def _normalize_data_shape(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return _default_data()
    programs = data.get("programs")
    if not isinstance(programs, list):
        data["programs"] = []
    else:
        data["programs"] = [p for p in programs if isinstance(p, dict)]
    return data


def _load_data(*, allow_backup: bool = True) -> dict[str, Any]:
    with _data_io_lock:
        candidates = [DATA_FILE]
        if allow_backup:
            candidates.append(DATA_FILE.with_suffix(".json.bak"))
        for path in candidates:
            if not path.exists():
                continue
            try:
                data = _normalize_data_shape(json.loads(path.read_text(encoding="utf-8")))
                if path != DATA_FILE:
                    for prog in data["programs"]:
                        prog.pop("keep_running", None)
                        prog.pop("keep_running_error", None)
                return data
            except (json.JSONDecodeError, OSError):
                continue
    return _default_data()


def _persistable_data(data: dict[str, Any]) -> dict[str, Any]:
    out = dict(data)
    out["programs"] = [
        {k: v for k, v in p.items() if k not in _TRANSIENT_PROGRAM_KEYS}
        for p in out.get("programs", [])
        if isinstance(p, dict)
    ]
    return _normalize_data_shape(out)


def _save_data(data: dict[str, Any]) -> None:
    payload = json.dumps(_persistable_data(data), ensure_ascii=False, indent=2)
    tmp = DATA_FILE.with_name(f".{DATA_FILE.name}.{os.getpid()}.tmp")
    with _data_io_lock:
        try:
            if DATA_FILE.exists():
                bak = DATA_FILE.with_suffix(".json.bak")
                try:
                    shutil.copy2(DATA_FILE, bak)
                except OSError:
                    pass
            tmp.write_text(payload, encoding="utf-8")
            os.replace(tmp, DATA_FILE)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass


def _program_label(prog: dict[str, Any]) -> str:
    return (prog.get("remark") or "").strip() or (prog.get("name") or "").strip() or "?"


def _looks_like_placeholder_label(label: str) -> bool:
    raw = (label or "").strip().lower()
    return raw in {"test", "tmp", "temp", "kkk", "xxx", "aaa", "demo", "untitled"}


def _label_score(prog: dict[str, Any]) -> int:
    label = (prog.get("remark") or "").strip()
    score = 0
    if label:
        score += 20
    if re.search(r"[\u4e00-\u9fff]", label):
        score += 30
    if _looks_like_placeholder_label(label):
        score -= 20
    if prog.get("launcher_path"):
        score += 5
    if prog.get("last_run_at"):
        score += 2
    return score


def _program_identity(prog: dict[str, Any]) -> tuple[str, str]:
    command = (prog.get("command") or "").strip()
    try:
        command = " ".join(_normalize_command(command, prog.get("kind", "python")))
    except Exception:
        pass
    return ((prog.get("cwd") or str(BASE_DIR)).strip(), command)


def _merge_duplicate_program(base: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    chosen, extra = (other, base) if _label_score(other) > _label_score(base) else (base, other)
    merged = dict(chosen)
    if extra.get("keep_running") is True:
        merged["keep_running"] = True
    if not (merged.get("remark") or "").strip() and (extra.get("remark") or "").strip():
        merged["remark"] = extra["remark"]
    if not (merged.get("name") or "").strip() and (extra.get("name") or "").strip():
        merged["name"] = extra["name"]
    for key in ("last_run_at", "last_stop_at"):
        if (extra.get(key) or "") > (merged.get(key) or ""):
            merged[key] = extra.get(key)
    if extra.get("last_status") == "running" or extra.get("running"):
        merged["last_status"] = "running"
        if extra.get("last_pid"):
            merged["last_pid"] = extra.get("last_pid")
            merged["process_instance"] = extra.get("process_instance")
    for key in ("last_exit_code", "log_file", "last_error"):
        if merged.get(key) is None and extra.get(key) is not None:
            merged[key] = extra.get(key)
    notes = []
    for note in (merged.get("notes") or "", extra.get("notes") or ""):
        for part in str(note).split("；"):
            part = part.strip()
            if part and part not in notes:
                notes.append(part)
    if notes:
        merge_note = "已合并重复快捷启动记录"
        if merge_note not in notes:
            notes.append(merge_note)
        merged["notes"] = "；".join(notes)
    created = sorted([x for x in (base.get("created_at"), other.get("created_at")) if x])
    if created:
        merged["created_at"] = created[0]
    return merged


def _repair_program_records(data: dict[str, Any]) -> bool:
    """升级误导入的子进程启动项，并合并同一启动器的重复记录。"""
    changed = False
    normalized: list[dict[str, Any]] = []
    for raw in data.get("programs", []):
        prog = dict(raw)
        try:
            changed = _maybe_upgrade_program_launcher(prog) or changed
        except Exception:
            pass
        if prog != raw:
            changed = True
        normalized.append(prog)

    by_identity: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for prog in normalized:
        identity = _program_identity(prog)
        if identity in by_identity:
            by_identity[identity] = _merge_duplicate_program(by_identity[identity], prog)
            changed = True
        else:
            by_identity[identity] = prog
            order.append(identity)
    repaired = [by_identity[k] for k in order]
    if repaired != data.get("programs", []):
        data["programs"] = repaired
        changed = True
    return changed


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _use_project_venv() -> bool:
    return _env_bool("AGENT_PROCESS_CONSOLE_USE_VENV", SYS_NAME == "Darwin")


def _default_system_python() -> str:
    configured = (os.environ.get("AGENT_PROCESS_CONSOLE_PYTHON") or os.environ.get("PYTHON") or "").strip()
    if configured:
        return configured
    if SYS_NAME != "Darwin" and Path("/usr/bin/python3").is_file():
        return "/usr/bin/python3"
    return shutil.which("python3") or "python3"


def _resolve_python() -> str:
    configured = (os.environ.get("AGENT_PROCESS_CONSOLE_PYTHON") or os.environ.get("PYTHON") or "").strip()
    if configured:
        return configured
    if _use_project_venv() and VENV_PYTHON.exists():
        return str(VENV_PYTHON)
    return _default_system_python()


def _console_env(cwd: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if _use_project_venv() and VENV_DIR.exists():
        env["VIRTUAL_ENV"] = str(VENV_DIR)
        env["PATH"] = f"{VENV_DIR / 'bin'}:{env.get('PATH', '')}"
    else:
        env.pop("VIRTUAL_ENV", None)
        venv_bin = str(VENV_DIR / "bin")
        path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p and p != venv_bin]
        env["PATH"] = os.pathsep.join(path_parts)
    if cwd:
        _merge_dotenv(env, Path(cwd) / ".env")
    return env


def _launchd_target() -> str:
    return f"gui/{os.getuid()}/{LAUNCHD_LABEL}"


def _launchd_target_for(label: str) -> str:
    return f"gui/{os.getuid()}/{label}"


def _launchd_print(label: str) -> tuple[bool, str]:
    if os.uname().sysname != "Darwin" or not shutil.which("launchctl"):
        return False, ""
    try:
        proc = subprocess.run(
            ["launchctl", "print", _launchd_target_for(label)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=4,
        )
        return proc.returncode == 0, proc.stdout
    except Exception:
        return False, ""


def _launchd_loaded() -> bool:
    return _launchd_print(LAUNCHD_LABEL)[0]


def _launchd_status_for(label: str) -> dict[str, Any]:
    loaded, text = _launchd_print(label)
    status: dict[str, Any] = {"label": label, "loaded": loaded, "state": "not loaded", "pid": None, "runs": None}
    if not loaded:
        return status
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("state = "):
            status["state"] = line.split("=", 1)[1].strip()
        elif line.startswith("pid = "):
            try:
                status["pid"] = int(line.split("=", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("runs = "):
            try:
                status["runs"] = int(line.split("=", 1)[1].strip())
            except ValueError:
                pass
    return status


def _tail_text(path: Path, limit: int = 80, max_bytes: int = 256 * 1024) -> str:
    if not path.is_file():
        return ""
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            if size > max_bytes:
                f.seek(-max_bytes, os.SEEK_END)
                f.readline()
            data = f.read(max_bytes)
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace")
    return "\n".join(text.splitlines()[-limit:])


def _trim_log_file(path: Path, max_bytes: int = LOG_MAX_BYTES, keep_bytes: int = LOG_TRIM_KEEP_BYTES) -> bool:
    try:
        if max_bytes <= 0 or keep_bytes < 0 or not path.exists() or not path.is_file():
            return False
        size = path.stat().st_size
        if size <= max_bytes:
            return False
        keep = min(keep_bytes, size)
        with path.open("rb") as f:
            if keep:
                f.seek(-keep, os.SEEK_END)
                f.readline()
                tail = f.read(keep)
            else:
                tail = b""
        marker = (
            f"\n--- log trimmed {_now_iso()} original_size={size} kept_tail_bytes={len(tail)} ---\n"
        ).encode("utf-8")
        with path.open("r+b") as f:
            f.seek(0)
            f.write(marker)
            f.write(tail)
            f.truncate()
        return True
    except Exception:
        return False


def _cleanup_console_logs(force: bool = False) -> None:
    global _last_log_cleanup
    now = time.time()
    if not force and now - _last_log_cleanup < LOG_CLEAN_INTERVAL_SECONDS:
        return
    with _log_cleanup_lock:
        now = time.time()
        if not force and now - _last_log_cleanup < LOG_CLEAN_INTERVAL_SECONDS:
            return
        _last_log_cleanup = now
        log_dir = BASE_DIR / ".agent_console_logs"
        try:
            log_dir.mkdir(exist_ok=True)
            for log_path in log_dir.glob("*.log"):
                _trim_log_file(log_path)
        except Exception:
            pass


def _spawn_launchd_script(script: Path, action: str) -> dict[str, Any]:
    if os.uname().sysname != "Darwin":
        raise ValueError("当前平台不是 macOS，不能使用 launchd")
    if not script.is_file():
        raise ValueError(f"未找到脚本: {script}")
    log_dir = BASE_DIR / ".agent_console_logs"
    log_dir.mkdir(exist_ok=True)
    log_path = log_dir / f"launchd_{action}_{int(time.time())}.log"
    log_f = open(log_path, "a", encoding="utf-8")
    proc = subprocess.Popen(
        ["/bin/bash", str(script)],
        cwd=str(BASE_DIR),
        stdout=log_f,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    threading.Thread(target=lambda: (proc.wait(), log_f.close()), daemon=True).start()
    return {"ok": True, "pid": proc.pid, "log_file": str(log_path)}


def _command_references_console(command: str, cwd: str | None = None) -> bool:
    if not command:
        return False
    try:
        parts = shlex.split(command)
    except ValueError:
        parts = command.split()
    root = Path(cwd or BASE_DIR)
    for part in parts:
        if not part.endswith(".py"):
            continue
        path = Path(part)
        candidate = path if path.is_absolute() else root / path
        try:
            if candidate.resolve() == CONSOLE_SCRIPT:
                return True
        except OSError:
            if path.name == CONSOLE_SCRIPT.name and root == BASE_DIR:
                return True
    return False


def _program_is_console(prog: dict[str, Any]) -> bool:
    return _command_references_console(prog.get("command") or "", prog.get("cwd") or str(BASE_DIR))


def _console_program_error() -> str:
    return (
        "agent_process_console.py 是控制台自身，不能作为普通快捷启动项管理；"
        "请用右上角「重启控制台」，或使用 agent_process_console_launchd/install-agent-process-console-launchd.sh 托管。"
    )


def _merge_dotenv(env: dict[str, str], path: Path) -> None:
    if not path.is_file():
        return
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if not key or key in env:
                continue
            value = value.strip()
            if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
                value = value[1:-1]
            env[key] = value
    except OSError:
        pass


def _schedule_self_restart() -> dict[str, Any]:
    """Web 触发自重启：有 launchd 时交给 launchd，避免 8765 双实例抢占。"""
    my_pid = os.getpid()
    python = shlex.quote(_resolve_python())
    script = shlex.quote(str(CONSOLE_SCRIPT))
    cwd = shlex.quote(str(BASE_DIR))
    venv = shlex.quote(str(VENV_DIR))
    venv_bin = shlex.quote(str(VENV_DIR / "bin"))
    venv_enabled = "1" if _use_project_venv() and VENV_DIR.exists() else "0"
    log_path = shlex.quote(str(SELF_RESTART_LOG))
    launchd_loaded = _launchd_loaded()
    mode = "launchd" if launchd_loaded else "direct"
    launchd_target = shlex.quote(_launchd_target())
    launchd_label = shlex.quote(LAUNCHD_LABEL)
    restart_sh = STATE_DIR / ".agent_console_restart.sh"
    restart_sh.write_text(
        f"""#!/bin/bash
set +e
PID={my_pid}
PORT={PORT}
MODE={shlex.quote(mode)}
LOG={log_path}
TARGET={launchd_target}
LABEL={launchd_label}
PYTHON={python}
SCRIPT={script}
CWD={cwd}
VENV={venv}
VENV_BIN={venv_bin}
VENV_ENABLED={shlex.quote(venv_enabled)}

touch "$LOG" 2>/dev/null || true
log() {{
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >>"$LOG" 2>/dev/null || true
}}

port_holders() {{
  /usr/sbin/lsof -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || lsof -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true
}}

wait_pid_gone() {{
  local pid="$1"
  local loops="$2"
  for _ in $(seq 1 "$loops"); do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.2
  done
  return 1
}}

wait_port_free() {{
  local loops="${{1:-50}}"
  for _ in $(seq 1 "$loops"); do
    local busy=0
    for holder in $(port_holders); do
      if [ "$holder" != "$PID" ]; then
        busy=1
        log "port $PORT still held by pid=$holder"
      fi
    done
    [ "$busy" = "0" ] && return 0
    sleep 0.2
  done
  return 1
}}

log "restart requested pid=$PID mode=$MODE python=$PYTHON script=$SCRIPT"
sleep 0.8
kill -TERM "$PID" 2>/dev/null || true
if ! wait_pid_gone "$PID" 30; then
  log "pid $PID did not exit after TERM; sending KILL"
  kill -KILL "$PID" 2>/dev/null || true
  wait_pid_gone "$PID" 15 || true
fi

if [ "$MODE" = "launchd" ]; then
  wait_port_free 50 || log "port $PORT was not fully free before launchd kickstart"
  log "kickstart $TARGET"
  launchctl kickstart -k "$TARGET" >>"$LOG" 2>&1 || launchctl kickstart -k "$LABEL" >>"$LOG" 2>&1 || log "launchctl kickstart failed"
  for _ in $(seq 1 50); do
    if curl -sf -m 1 "http://127.0.0.1:$PORT/api/meta" >/dev/null 2>&1; then
      log "restart healthy via launchd"
      exit 0
    fi
    sleep 0.3
  done
  log "launchd restart did not become healthy; falling back to direct start"
fi

wait_port_free 50 || log "port $PORT still busy before direct start"
cd "$CWD" || {{
  log "cd failed: $CWD"
  exit 1
}}
if [ "$VENV_ENABLED" = "1" ]; then
  export VIRTUAL_ENV="$VENV"
  export PATH="$VENV_BIN:$PATH"
else
  unset VIRTUAL_ENV
fi
log "direct exec python=$PYTHON"
exec "$PYTHON" -u "$SCRIPT" >>"$LOG" 2>&1
""",
        encoding="utf-8",
    )
    restart_sh.chmod(0o755)
    subprocess.Popen(
        ["/bin/bash", str(restart_sh)],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )
    return {"mode": mode, "launchd": launchd_loaded, "log_file": str(SELF_RESTART_LOG)}


def _mark_self(rows: list[dict[str, Any]]) -> None:
    me = os.getpid()
    for row in rows:
        row["is_self"] = row.get("pid") == me


def _clean_script_arg(arg: str) -> str:
    if arg.startswith("file://"):
        return arg.removeprefix("file://")
    return arg


def _strip_shell_launch_wrappers(parts: list[str]) -> list[str]:
    """兼容 Linux crontab/nohup 写法，Popen 只执行真实命令部分。"""
    cleaned = list(parts)
    if cleaned and cleaned[0] == "@reboot":
        cleaned = cleaned[1:]
    while cleaned and cleaned[0] == "nohup":
        cleaned = cleaned[1:]
    out: list[str] = []
    skip_next = False
    for part in cleaned:
        if skip_next:
            skip_next = False
            continue
        if part == "&":
            continue
        if part in {">", "1>", "2>", ">>", "1>>", "2>>", "<"}:
            skip_next = True
            continue
        if _SHELL_REDIRECT_RE.match(part):
            continue
        out.append(part)
    return out


def _is_env_python_command(parts: list[str]) -> bool:
    return len(parts) >= 2 and Path(parts[0]).name == "env" and _is_python_executable(parts[1])


def _path_inside_cursor_venv(path: str | Path) -> bool:
    try:
        p = Path(path)
        return _is_relative_to(p.resolve(), VENV_DIR.resolve())
    except OSError:
        return _is_relative_to(Path(path), VENV_DIR)


def _script_after_runtime(parts: list[str], runtime_index: int) -> Path | None:
    i = runtime_index + 1
    while i < len(parts):
        arg = _clean_script_arg(parts[i])
        if arg == "-m" and i + 1 < len(parts):
            return Path(parts[i + 1])
        if arg in _RUNTIME_FLAGS_WITH_VALUE:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        if not _is_runtime_loader_arg(arg):
            return Path(arg)
        i += 1
    return None


def _is_runtime_loader_arg(arg: str) -> bool:
    low = _clean_script_arg(arg).lower()
    return (
        "node_modules/tsx/" in low
        or "node_modules\\tsx\\" in low
        or "node_modules/.bin/vite" in low
        or low.endswith(("preflight.cjs", "loader.mjs"))
    )


def _script_from_command(cmd: str) -> Path | None:
    try:
        parts = shlex.split(cmd)
    except ValueError:
        parts = cmd.split()
    parts = _strip_shell_launch_wrappers(parts)
    for i, raw in enumerate(parts):
        p = _clean_script_arg(raw)
        if p.endswith((".py", ".js", ".ts", ".mjs", ".cjs", ".sh")) and not _is_runtime_loader_arg(p):
            return Path(p)
        if (_is_python_executable(p) or _is_node_executable(p)) and i + 1 < len(parts):
            candidate = _script_after_runtime(parts, i)
            if candidate:
                return candidate
    return None


def _file_mtime(path: Path | None, cwd: str) -> str | None:
    if not path:
        return None
    fp = path if path.is_absolute() else Path(cwd) / path
    if fp.exists():
        return datetime.fromtimestamp(fp.stat().st_mtime).astimezone().isoformat(timespec="seconds")
    return None


def _program_display_name(cmdline: list[str], cwd: str = "") -> str:
    """从 cmdline 提取可读程序名（文件名或 module:app）。"""
    if not cmdline:
        return "?"
    cwd_path = Path(cwd) if cwd else None

    def _short_path(p: Path) -> str:
        if cwd_path and p.is_absolute():
            try:
                return str(p.relative_to(cwd_path))
            except ValueError:
                pass
        parts = p.parts
        if len(parts) >= 2 and parts[-2] in ("bin", "Scripts"):
            return p.name
        if len(parts) >= 3:
            return str(Path(*parts[-2:]))
        return p.name

    for i, raw_arg in enumerate(cmdline):
        arg = _clean_script_arg(raw_arg)
        if re.search(r"\.(py|js|ts|mjs|cjs|sh)$", arg, re.I) and not _is_runtime_loader_arg(arg):
            return _short_path(Path(arg))
        if arg in ("python", "python3", "python3.14", "node"):
            if i + 1 < len(cmdline):
                nxt = _clean_script_arg(cmdline[i + 1])
                if nxt == "-m" and i + 2 < len(cmdline):
                    mod = cmdline[i + 2]
                    if mod == "uvicorn" and i + 3 < len(cmdline):
                        return cmdline[i + 3]
                    return mod
                if not nxt.startswith("-") and not _is_runtime_loader_arg(nxt):
                    return _short_path(Path(nxt))

    for arg in cmdline:
        if re.match(r"^[\w.-]+:[\w.-]+$", arg):
            return arg
        if arg.endswith(":app"):
            return arg

    for raw_arg in reversed(cmdline):
        arg = _clean_script_arg(raw_arg)
        if arg.startswith("-"):
            continue
        if _is_runtime_loader_arg(arg):
            continue
        if len(arg) > 120:
            continue
        if "/" in arg or "\\" in arg:
            return _short_path(Path(arg))
        if re.match(r"^[\w.-]+$", arg) and arg not in ("python", "python3", "node"):
            return arg
    tail = cmdline[-1] if cmdline else "?"
    if len(tail) > 80:
        return Path(cmdline[0]).name if cmdline else "?"
    return Path(tail).name if cmdline else "?"


def _is_python_executable(part: str) -> bool:
    name = Path(part).name.lower()
    return name.startswith("python") or name == "python"


def _is_node_executable(part: str) -> bool:
    return Path(part).name.lower() in ("node", "nodejs")


def _normalize_command(cmd: str, kind: str) -> list[str]:
    parts = shlex.split(cmd.strip())
    if not parts:
        raise ValueError("命令不能为空")
    parts = _strip_shell_launch_wrappers(parts)
    if not parts:
        raise ValueError("命令不能为空")
    py = _resolve_python()
    if _is_env_python_command(parts):
        if _use_project_venv() and VENV_PYTHON.exists():
            return [py, *parts[2:]]
        return parts
    if kind == "python" or _is_python_executable(parts[0]) or parts[0] in ("python", "python3", "python3.14"):
        if _is_python_executable(parts[0]) or parts[0] in ("python", "python3", "python3.14"):
            if Path(parts[0]).is_absolute():
                if _use_project_venv() and VENV_PYTHON.exists() and not _path_inside_cursor_venv(parts[0]):
                    parts[0] = py
                    return parts
                return parts
            parts[0] = py
        else:
            parts = [py, *parts]
    elif kind == "node":
        if not (_is_node_executable(parts[0]) or parts[0] == "node"):
            node = shutil.which("node") or "node"
            parts = [node, *parts]
    return parts


def _same_executable(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.realpath(a) == os.path.realpath(b)


def _python_env_at(prefix: Path) -> str:
    # Resolve the prefix, not bin/python: venv executables often link to a shared binary.
    if not prefix.is_absolute():
        return ""
    prefix = prefix.resolve()
    if HOSTOPS_VENV == prefix:
        return "hostops_venv"
    if prefix == VENV_DIR.resolve():
        return "cursor_venv"
    if (prefix / "pyvenv.cfg").is_file():
        return "project_venv"
    return ""


def _process_python_env(proc, executable):
    if proc.pid == os.getpid():
        if sys.prefix == sys.base_prefix:
            return "system", sys.executable
        return _python_env_at(Path(sys.prefix)) or "project_venv", sys.executable

    try:
        env = proc.environ()
    except (psutil.Error, OSError, SystemError):
        env = {}
    # macOS framework builds can expose the underlying Python.app in argv[0].
    # The launcher path identifies the interpreter even with a stale VIRTUAL_ENV.
    launcher = Path(env.get("__PYVENV_LAUNCHER__") or executable)
    if launcher.is_absolute() and launcher.parent.name == "bin":
        return _python_env_at(launcher.parent.parent) or "system", str(launcher)
    virtual_env = env.get("VIRTUAL_ENV")
    if virtual_env:
        prefix = Path(virtual_env)
        source = _python_env_at(prefix)
        if source:
            return source, str(prefix / "bin/python")
    return "system", executable


def _python_env_detail(source: str) -> str:
    if source == "hostops_venv":
        return "使用 HostOps 安装目录中的专用虚拟环境"
    if source == "cursor_venv":
        return f"已在共享环境 {VENV_DIR} 中运行"
    if source == "project_venv":
        return "使用项目自己的 Python 虚拟环境"
    if source == "system":
        return "使用系统或独立安装的基础 Python 解释器"
    if source == "node":
        return "Node 进程"
    return "未能确认 Python 环境"


def _process_resource_usage(proc: psutil.Process) -> dict[str, Any]:
    memory_mb = None
    cpu_percent = None
    try:
        memory_mb = round(proc.memory_info().rss / 1024 / 1024, 1)
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, SystemError):
        pass
    try:
        times = proc.cpu_times()
        total = float(getattr(times, "user", 0.0) + getattr(times, "system", 0.0))
        now = time.time()
        prev = _proc_metric_cache.get(proc.pid)
        _proc_metric_cache[proc.pid] = (now, total)
        if prev and now > prev[0]:
            cpu_percent = round(max(0.0, (total - prev[1]) / (now - prev[0]) * 100.0), 1)
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, SystemError):
        pass
    return {"cpu_percent": cpu_percent, "memory_mb": memory_mb}


def _process_tree_resource_usage(root: psutil.Process) -> dict[str, Any]:
    """汇总启动器及全部递归子进程；CPU 100% 表示占满一个逻辑核心。"""
    now = time.monotonic()
    try:
        root_create_time = float(root.create_time())
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, SystemError):
        root_create_time = 0.0

    processes = [root]
    try:
        processes.extend(root.children(recursive=True))
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, SystemError):
        pass

    snapshots: dict[int, tuple[float, float]] = {}
    rows: list[dict[str, Any]] = []
    tree_memory_mb = 0.0
    seen: set[int] = set()
    for proc in processes:
        if proc.pid in seen:
            continue
        seen.add(proc.pid)
        try:
            with proc.oneshot():
                create_time = float(proc.create_time())
                times = proc.cpu_times()
                cpu_total = float(getattr(times, "user", 0.0) + getattr(times, "system", 0.0))
                memory_mb = float(proc.memory_info().rss / 1024 / 1024)
                cmdline = proc.cmdline()
                name = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError, SystemError):
            continue
        snapshots[proc.pid] = (create_time, cpu_total)
        tree_memory_mb += memory_mb
        label = _program_display_name(cmdline) if cmdline else name
        rows.append(
            {
                "pid": proc.pid,
                "program": label or name or str(proc.pid),
                "memory_mb": round(memory_mb, 1),
                "is_main": proc.pid == root.pid,
            }
        )

    tree_cpu_percent = None
    per_process_cpu: dict[int, float] = {}
    previous = _program_tree_metric_cache.get(root.pid)
    if previous and previous[0] == root_create_time and now > previous[1]:
        elapsed = now - previous[1]
        previous_snapshots = previous[2]
        for pid, (create_time, cpu_total) in snapshots.items():
            old = previous_snapshots.get(pid)
            if old and old[0] == create_time:
                cpu_delta = max(0.0, cpu_total - old[1])
            elif create_time >= time.time() - elapsed - 1.0:
                # 子进程在两个采样点之间启动，其累计 CPU 时间都属于本次窗口。
                cpu_delta = max(0.0, cpu_total)
            else:
                continue
            per_process_cpu[pid] = cpu_delta / elapsed * 100.0
        tree_cpu_percent = round(sum(per_process_cpu.values()), 1)

    _program_tree_metric_cache[root.pid] = (root_create_time, now, snapshots)
    if len(_program_tree_metric_cache) > 512:
        cutoff = now - 3600.0
        for pid, cached in list(_program_tree_metric_cache.items()):
            if cached[1] < cutoff:
                _program_tree_metric_cache.pop(pid, None)

    for row in rows:
        cpu = per_process_cpu.get(row["pid"])
        row["cpu_percent"] = round(cpu, 1) if cpu is not None else None
    rows.sort(
        key=lambda row: (
            row["cpu_percent"] is not None,
            row["cpu_percent"] or 0.0,
            row["memory_mb"],
        ),
        reverse=True,
    )
    logical_cpu_count = psutil.cpu_count(logical=True) or 1
    machine_cpu_percent = (
        round(tree_cpu_percent / logical_cpu_count, 1) if tree_cpu_percent is not None else None
    )
    return {
        "cpu_percent": tree_cpu_percent,
        "memory_mb": round(tree_memory_mb, 1),
        "machine_cpu_percent": machine_cpu_percent,
        "cpu_core_count": round(tree_cpu_percent / 100.0, 2) if tree_cpu_percent is not None else None,
        "logical_cpu_count": logical_cpu_count,
        "process_count": len(rows),
        "child_count": max(0, len(rows) - 1),
        "top_processes": rows[:3],
    }


def _attach_program_runtime_fields(prog: dict[str, Any], proc: psutil.Process) -> None:
    try:
        with proc.oneshot():
            cmdline = proc.cmdline()
            display_cmd, py_source = _format_cmdline_display(cmdline, proc)
            prog["runtime_cmdline"] = display_cmd
            prog["runtime_cmdline_raw"] = " ".join(cmdline)
            prog["python_env"] = py_source
            prog["python_env_detail"] = _python_env_detail(py_source)
        main_usage = _process_resource_usage(proc)
        prog["main_cpu_percent"] = main_usage["cpu_percent"]
        prog["main_memory_mb"] = main_usage["memory_mb"]
        prog.update(_process_tree_resource_usage(proc))
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError, SystemError):
        pass


def _clear_program_runtime_fields(prog: dict[str, Any]) -> None:
    for key in (
        "cpu_percent",
        "memory_mb",
        "main_cpu_percent",
        "main_memory_mb",
        "machine_cpu_percent",
        "cpu_core_count",
        "logical_cpu_count",
        "process_count",
        "child_count",
        "top_processes",
        "python_env",
        "python_env_detail",
        "runtime_cmdline",
        "runtime_cmdline_raw",
    ):
        prog.pop(key, None)


def _format_cmdline_display(cmdline: list[str], proc: psutil.Process) -> tuple[str, str]:
    """生成展示用命令行和运行环境标签。"""
    if not cmdline:
        return "", ""
    display = list(cmdline)
    source = ""
    exe_name = Path(display[0]).name.lower()
    if "python" in exe_name:
        source, display[0] = _process_python_env(proc, display[0])
    elif exe_name in ("node", "nodejs"):
        source = "node"
    return " ".join(display), source


def _entry_path(proc, cmdline, cwd):
    # 模块模式和内联命令没有可确认的脚本路径，回显实际可执行文件。
    entry = None
    if (cmdline and (_is_python_executable(cmdline[0]) or _is_node_executable(cmdline[0])
                     or Path(cmdline[0]).name in {"bash", "sh", "zsh"})
            and not any(arg in ("-m", "-c", "-e", "--eval") for arg in cmdline[1:3])):
        entry = _script_from_command(shlex.join(cmdline))
    if entry and (entry.is_absolute() or cwd):
        path = (Path(cwd) / entry).resolve()
        if path.is_file():
            return str(path)
    return proc.exe() or ""


class _ProcessEntry(NamedTuple):
    display_name: str | None = None
    script: Path | None = None
    is_collector: bool = False


def _process_entry(argv: list[str], cwd: str) -> _ProcessEntry:
    """从原始参数识别入口，只给脚本后的独立 collect 子命令加标签。"""
    python = _is_python_executable(argv[0])
    if not python and not _is_node_executable(argv[0]):
        return _ProcessEntry()
    i = 1
    while i < len(argv) and argv[i].startswith("-"):
        flag = argv[i]
        i += 1
        if flag == "--":
            break
        if python:
            if flag == "-m" and i < len(argv):
                # 模块没有可确认的文件路径，只提供展示名，不参与工作区判断。
                module = argv[i]
                if module == "uvicorn" and i + 1 < len(argv) and ":" in argv[i + 1]:
                    return _ProcessEntry(argv[i + 1])
                return _ProcessEntry(".".join(module.split(".")[-2:]))
            if flag in {"-W", "-X", "--check-hash-based-pycs"}:
                i += 1
            elif not (re.fullmatch(r"-[bBdEiIOPqsStuvx]+", flag) or flag.startswith(("-W", "-X"))):
                return _ProcessEntry()  # -c、标准输入或无法确定参数个数
        elif flag in _RUNTIME_FLAGS_WITH_VALUE:
            i += 1
        elif flag not in {"--inspect", "--inspect-brk", "--enable-source-maps",
                          "--no-warnings", "--experimental-vm-modules"} and not (
                flag.startswith("--") and "=" in flag and flag.split("=", 1)[0] not in {"--eval", "--print"}):
            return _ProcessEntry()
    if i >= len(argv) or not argv[i] or argv[i] == "-":
        return _ProcessEntry()
    entry = Path(argv[i])
    if not entry.is_absolute() and not cwd:
        return _ProcessEntry()
    try:
        path = (Path(cwd) / entry).resolve()
        if path.is_file():
            return _ProcessEntry(path.name, path, i + 1 < len(argv) and argv[i + 1] == "collect")
    except (OSError, RuntimeError, ValueError):
        pass
    return _ProcessEntry()


def _proc_info(proc: psutil.Process, cmdline: list[str], *, include_all: bool) -> dict[str, Any] | None:
    try:
        with proc.oneshot():
            cwd = proc.cwd() or ""
            entry = _process_entry(cmdline, cwd)
            if (not include_all and proc.pid != os.getpid()
                    and not _in_scope_path(cwd) and not _in_scope_path(entry.script)):
                return None
            display_cmd, py_source = _format_cmdline_display(cmdline, proc)
            try:
                parent_pid = proc.ppid()
            except (psutil.Error, OSError):
                parent_pid = None
            return {
                "pid": proc.pid,
                "ppid": parent_pid,
                "name": proc.name(),
                "program": _program_display_name(cmdline, cwd),
                "display_name": entry.display_name,
                "is_collector": entry.is_collector,
                "program_path": str(entry.script) if entry.script else _entry_path(proc, cmdline, cwd),
                "cmdline": display_cmd,
                "cmdline_raw": " ".join(cmdline),
                "python_env": py_source,
                "cwd": cwd,
                **_folder_levels(cwd, ""),
                **_process_resource_usage(proc),
                "started": proc.create_time(),
                "create_time": datetime.fromtimestamp(proc.create_time()).astimezone().isoformat(timespec="seconds"),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError, SystemError):
        return None


def _scan_process_kind(proc_name: str, cmd_parts: list[str]) -> str | None:
    """仅按可执行文件/进程名判断 python 或 node，避免 cmdline 正文含 'python' 误匹配。"""
    if not cmd_parts:
        return None
    name = (proc_name or "").lower()
    exe = Path(cmd_parts[0]).name.lower()
    if _is_python_executable(cmd_parts[0]) or name.startswith("python"):
        return "python"
    if _is_node_executable(cmd_parts[0]) or exe in ("node", "nodejs") or name in ("node", "nodejs"):
        return "node"
    return None


def _is_codex_repl_helper(proc: psutil.Process, argv: list[str]) -> bool:
    """Only hide temporary REPL entry points with a confirmed Codex runtime and parent."""
    script = _script_after_runtime(argv, 0)
    if not script or script.name not in {"kernel.js", "trusted-worker.js"}:
        return False
    if not script.is_absolute() or not script.parent.name.startswith(".tmp"):
        return False
    try:
        runtime = Path(proc.exe())
        if not _is_node_executable(str(runtime)):
            return False
        resources = next((p for p in runtime.parents if p.name == "Resources"
                          and p.parent.name == "Contents"
                          and p.parent.parent.name in {"Codex.app", "ChatGPT.app"}), None)
        if resources is None:
            return False
        parent = proc.parent()
        if parent is None:
            return False
        parent_exe = Path(parent.exe())
        # A worker may be spawned by its sibling kernel instead of node_repl directly.
        if script.name == "trusted-worker.js" and parent_exe == runtime:
            if _script_after_runtime(parent.cmdline(), 0) != script.with_name("kernel.js"):
                return False
            parent = parent.parent()
            if parent is None:
                return False
            parent_exe = Path(parent.exe())
        return parent_exe.name == "node_repl" and parent_exe.is_relative_to(resources)
    except (psutil.Error, OSError, SystemError):
        # Missing ancestry is insufficient evidence to hide a project.
        return False


def _scan_processes(*, include_all: bool = True) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            cmd_parts = proc.cmdline()
            kind = _scan_process_kind(proc.info.get("name") or "", cmd_parts)
            if not kind:
                continue
            if not include_all and kind == "node" and _is_codex_repl_helper(proc, cmd_parts):
                continue
            info = _proc_info(proc, cmd_parts, include_all=include_all)
            if info:
                info["kind"] = kind
                out.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, SystemError):
            continue
    out.sort(key=lambda x: x["pid"])
    return out


def _is_local_listen(address: str) -> bool:
    return address in ("127.0.0.1", "localhost", "::1", "*", "0.0.0.0", "")


def _browser_host(address: str) -> str:
    if address in ("", "*", "0.0.0.0", "::"):
        return "127.0.0.1"
    if address in ("::1", "localhost"):
        return "127.0.0.1"
    return address


def _web_url_for_port(address: str, port: int) -> str | None:
    if not _is_local_listen(address):
        return None
    host = _browser_host(address)
    scheme = "https" if port in (443, 8443, 9443) else "http"
    if port in (80, 443):
        return f"{scheme}://{host}"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def _lsof_bin() -> str | None:
    for candidate in ("/usr/sbin/lsof", "/sbin/lsof"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("lsof")


def _web_url_from_cmdline(cmdline: str) -> str | None:
    """从 uvicorn/flask 等命令行参数推断 Web 地址（端口扫描失败时的回退）。"""
    if not cmdline:
        return None
    if not _WEB_SERVER_RE.search(cmdline):
        return None
    try:
        parts = shlex.split(cmdline)
    except ValueError:
        parts = cmdline.split()
    host = "127.0.0.1"
    port: int | None = None
    i = 0
    while i < len(parts):
        p = parts[i]
        if p in ("--host", "-H") and i + 1 < len(parts):
            host = parts[i + 1]
            i += 2
            continue
        if p in ("--port", "-p") and i + 1 < len(parts):
            try:
                port = int(parts[i + 1])
            except ValueError:
                pass
            i += 2
            continue
        if p.startswith("--host="):
            host = p.split("=", 1)[1]
        elif p.startswith("--port="):
            try:
                port = int(p.split("=", 1)[1])
            except ValueError:
                pass
        i += 1
    if port is None:
        return None
    if host in ("0.0.0.0", "*", ""):
        host = "127.0.0.1"
    return _web_url_for_port(host, port)


def _port_from_command(cmdline: str) -> int | None:
    url = _web_url_from_cmdline(cmdline)
    if not url:
        return None
    return _port_from_url(url)


def _port_from_url(url: str | None) -> int | None:
    if not url:
        return None
    m = re.search(r":(\d+)(?:/|$)", url)
    return int(m.group(1)) if m else None


def _seconds_since_iso(value: str | None) -> float | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return max(0.0, (datetime.now(timezone.utc).astimezone() - dt).total_seconds())


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


_STARTUP_GRACE_SECONDS = 90.0


def _program_required_ports(prog):
    return []


def _same_program_command(proc: psutil.Process, prog: dict[str, Any]) -> bool:
    """Compare executed argv, never text appearing inside another command's arguments."""
    actual = proc.cmdline()
    cwd = Path(proc.cwd()).resolve()
    expected_cwd = Path(prog.get("cwd") or BASE_DIR).resolve()
    if not actual or cwd != expected_cwd:
        return False
    expected = _normalize_command(prog["command"], prog.get("kind", "python"))
    if len(actual) != len(expected):
        return False
    expected_exe, actual_exe = expected[0], actual[0]
    same_runtime = (_is_python_executable(expected_exe) and _is_python_executable(actual_exe)) or (
        _is_node_executable(expected_exe) and _is_node_executable(actual_exe)
    )
    if not same_runtime and not _same_executable(shutil.which(expected_exe) or expected_exe, actual_exe):
        return False
    for wanted, found in zip(expected[1:], actual[1:]):
        if wanted == found:
            continue
        # Absolute and cwd-relative spelling of the same entry are equivalent.
        if Path(wanted).suffix not in {".py", ".sh", ".js", ".ts", ".mjs", ".cjs"}:
            return False
        if (cwd / wanted).resolve() != (cwd / found).resolve():
            return False
    return True


def _process_matches_program(proc: psutil.Process, prog: dict[str, Any]) -> bool:
    try:
        if proc.pid <= 1 or proc.pid == os.getpid() or proc.uids().real != os.getuid():
            return False
        if _same_program_command(proc, prog):
            return True
        return False
    except (ValueError, KeyError, IndexError, psutil.Error, OSError):
        return False


def _instance_for(proc: psutil.Process) -> dict[str, Any]:
    return {"pid": proc.pid, "started": proc.create_time()}


def _owned_process(prog: dict[str, Any], pid: int | None) -> psutil.Process | None:
    if not pid:
        return None
    try:
        proc = psutil.Process(pid)
        saved = prog.get("process_instance") or {}
        if saved.get("pid") == pid and saved.get("started") != proc.create_time():
            return None
        spawned = saved.get("pid") == pid and saved.get("launch") == [prog.get("command"), prog.get("cwd"), prog.get("kind")]
        if proc.pid <= 1 or proc.pid == os.getpid() or proc.uids().real != os.getuid():
            return None
        if not spawned and not _process_matches_program(proc, prog):
            return None
        return proc if proc.is_running() else None
    except (psutil.Error, OSError):
        return None


def _runtime_processes():
    for proc in psutil.process_iter(["pid", "name"]):
        name = (proc.info.get("name") or "").lower()
        if any(runtime in name for runtime in ("python", "node", "bash", "zsh", "sh")):
            yield proc


def _display_candidates(prog):
    # Only the read-only card list uses this index. Matches still go through
    # _owned_process, including PID birth time and launcher validation.
    if "runtime_by_cwd" not in g:
        by_cwd = {}
        all_pids = []
        for proc in _runtime_processes():
            all_pids.append(proc.pid)
            try:
                cwd = Path(proc.cwd()).resolve()
            except (psutil.Error, OSError):
                continue
            by_cwd.setdefault(cwd, []).append(proc.pid)
        g.runtime_by_cwd = by_cwd
        g.runtime_pids = all_pids
    base = prog.get("cwd") or str(BASE_DIR)
    return g.runtime_by_cwd.get(Path(base).resolve(), ())


def _find_running_program_process(prog: dict[str, Any]) -> int | None:
    matches = []
    if has_request_context() and request.endpoint in ("api_programs", "api_hostops_services"):
        candidates = _display_candidates(prog)
    else:
        candidates = (p.pid for p in _runtime_processes())
    for pid in candidates:
        if _owned_process(prog, pid):
            matches.append(pid)
            if len(matches) > 1:
                prog["identity_conflict"] = "有多个进程符合此登记，无法唯一确认；请在进程列表核对后重新关联"
                return None
    return matches[0] if matches else None


def _find_port_holder(prog: dict[str, Any], ports: list[dict[str, Any]] | None = None, *, allow_conflict: bool = False) -> int | None:
    target_ports = _program_required_ports(prog)
    explicit_port = _port_from_command(prog.get("command") or "")
    if explicit_port:
        target_ports.append(explicit_port)
    target_ports = sorted(set(target_ports))
    if not target_ports:
        return None
    if ports is None:
        ports = _scan_ports()
    for row in ports:
        if row.get("port") in target_ports and row.get("pid"):
            try:
                proc = psutil.Process(int(row["pid"]))
                if _owned_process(prog, proc.pid) is not None:
                    return proc.pid
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, SystemError):
                continue
    if allow_conflict:
        for row in ports:
            if row.get("port") in target_ports and row.get("pid"):
                return int(row["pid"])
    return None


def _reconcile_program_running(prog: dict[str, Any], ports: list[dict[str, Any]] | None = None) -> bool:
    pid = prog.get("last_pid")
    saved = prog.get("process_instance") or {}
    prog.pop("identity_conflict", None)
    proc = _owned_process(prog, pid) if saved.get("pid") == pid else None
    if proc is None:
        # Unknown/legacy instances are adopted using the registered launcher or a unique match.
        proc = _owned_process(prog, _find_running_program_process(prog))
        if proc is None and not prog.get("identity_conflict"):
            proc = _owned_process(prog, _find_port_holder(prog, ports))
    if proc is None:
        prog["last_pid"] = None
        prog["running"] = False
        return False
    prog["last_pid"] = proc.pid
    if saved.get("pid") != proc.pid or saved.get("started") != proc.create_time():
        prog["process_instance"] = _instance_for(proc)
    prog["running"] = True
    prog["last_status"] = "running"
    _attach_program_runtime_fields(prog, proc)
    prog["last_error"] = None
    return True


def _ensure_startable(prog: dict[str, Any], ports: list[dict[str, Any]] | None = None) -> None:
    if prog.get("identity_conflict"):
        raise ValueError(prog["identity_conflict"])
    holder = _find_port_holder(prog, ports, allow_conflict=True)
    if holder:
        target_ports = _program_required_ports(prog)
        explicit_port = _port_from_command(prog.get("command") or "")
        target_set = set(target_ports)
        if explicit_port:
            target_set.add(explicit_port)
        holder_row = None
        for row in ports or _scan_ports():
            if row.get("pid") == holder and row.get("port") in target_set:
                holder_row = row
                break
        port = holder_row.get("port") if holder_row else explicit_port or (target_ports[0] if target_ports else "?")
        program = holder_row.get("program") if holder_row else "?"
        raise ValueError(
            f"启动前端口仍被占用：端口 {port} / PID {holder} / {program}。请点「重启」或稍等端口释放后再启动。"
        )


def _tail_log_error(log_path: str | None) -> str | None:
    if not log_path or not Path(log_path).is_file():
        return None
    try:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    markers = (
        "RuntimeError:",
        "ERROR:",
        "Error:",
        "Traceback",
        "Application startup failed",
        "Address already in use",
        "启动被拒绝",
        "启动未完成",
        "端口检查失败",
        "端口占用",
    )
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if any(m in ln for m in markers):
            if ln.startswith("--- "):
                continue
            return ln[:240]
    return None


def _tail_current_start_issue(log_path: str | None) -> str | None:
    if not log_path or not Path(log_path).is_file():
        return None
    try:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for idx in range(len(lines) - 1, -1, -1):
        if lines[idx].startswith("--- start "):
            lines = lines[idx + 1 :]
            break
    markers = (
        "RuntimeError:",
        "ERROR:",
        "Error:",
        "Traceback",
        "Application startup failed",
        "Address already in use",
        "启动被拒绝",
        "启动未完成",
        "端口检查失败",
        "端口占用",
    )
    for ln in reversed(lines):
        if any(m in ln for m in markers):
            return ln[:240]
    return None


def _collect_descendant_pids(pid: int) -> set[int]:
    out = {pid}
    try:
        proc = psutil.Process(pid)
        for child in proc.children(recursive=True):
            out.add(child.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return out


def _launcher_web_hint(prog):
    return None
    return None


def _launcher_web_urls(prog: dict[str, Any], ports: list[dict[str, Any]]) -> list[str]:
    """启动器进程本身不监听 Web 端口时，从子进程（如 vite）收集地址。"""
    if not prog.get("launcher_path") or not prog.get("running") or not prog.get("last_pid"):
        return []
    family = _collect_descendant_pids(int(prog["last_pid"]))
    rows = [
        r
        for r in ports
        if r.get("pid") in family and r.get("web_url") and r.get("is_web")
    ]
    if not rows:
        hint = _launcher_web_hint(prog)
        if hint and _probe_web(hint):
            return [hint]
        return []
    vite_rows = [r for r in rows if "vite" in (r.get("program") or r.get("cmdline") or "").lower()]
    pick = vite_rows or sorted(rows, key=lambda x: x.get("port") or 0, reverse=True)
    urls: list[str] = []
    for row in pick:
        url = row.get("web_url")
        if url and url not in urls:
            urls.append(url)
    return urls


def _merge_web_urls(pid: int, ports: list[dict[str, Any]], cmdline: str) -> list[str]:
    urls: list[str] = []
    for row in ports:
        if row.get("pid") == pid and row.get("web_url") and row.get("is_web"):
            url = row["web_url"]
            if url not in urls:
                urls.append(url)
    inferred = _web_url_from_cmdline(cmdline)
    if inferred and inferred not in urls:
        urls.insert(0, inferred)
    return urls


def _is_likely_web(cmdline: str, port: int, name: str) -> bool:
    if _WEB_SERVER_RE.search(cmdline):
        return True
    if port in _COMMON_WEB_PORTS:
        return True
    n = (name or "").lower()
    return n in ("nginx", "caddy", "httpd", "lighttpd")


def _row_is_project_runtime(row: dict[str, Any]) -> bool:
    if not _row_in_default_scope(row):
        return False
    text = " ".join(
        str(row.get(k) or "")
        for k in ("name", "program", "cmdline", "python_env")
    ).lower()
    return any(token in text for token in ("python", "node", "bun", "deno", "uvicorn", "flask", "werkzeug", "vite"))


def _should_probe_http(row: dict[str, Any], likely: bool) -> bool:
    if not row.get("web_url"):
        return False
    if likely:
        return True
    # 对用户项目目录下的运行时端口做只读 HTTP 探测；系统/第三方端口仍不主动猜。
    return _row_is_project_runtime(row)


def _probe_http(url: str) -> dict[str, Any]:
    now = time.time()
    cached = _web_probe_cache.get(url)
    if cached and now - cached[0] < _WEB_PROBE_TTL:
        return dict(cached[1])
    result: dict[str, Any] = {
        "alive": False,
        "status": None,
        "method": None,
        "content_type": "",
        "server": "",
        "error": "",
    }
    for method in ("HEAD", "GET"):
        try:
            req = urlrequest.Request(
                url,
                method=method,
                headers={"User-Agent": "agent-process-console/1.0"},
            )
            with urlrequest.urlopen(req, timeout=0.45) as resp:
                result.update(
                    {
                        "alive": resp.status < 500,
                        "status": resp.status,
                        "method": method,
                        "content_type": resp.headers.get("Content-Type", ""),
                        "server": resp.headers.get("Server", ""),
                        "error": "",
                    }
                )
                break
        except urlerror.HTTPError as e:
            if method == "HEAD" and e.code in (405, 501):
                continue
            result.update(
                {
                    "alive": e.code < 500,
                    "status": e.code,
                    "method": method,
                    "content_type": e.headers.get("Content-Type", "") if e.headers else "",
                    "server": e.headers.get("Server", "") if e.headers else "",
                    "error": "",
                }
            )
            break
        except Exception as exc:
            result["error"] = type(exc).__name__
            continue
    _web_probe_cache[url] = (now, dict(result))
    return result


def _probe_web(url: str) -> bool:
    return bool(_probe_http(url).get("alive"))


def _attach_web_fields(row: dict[str, Any]) -> None:
    addr = row.get("address", "")
    port = int(row.get("port") or 0)
    cmdline = row.get("cmdline") or ""
    name = row.get("name") or row.get("program") or ""
    web_url = _web_url_for_port(addr, port)
    row["web_url"] = web_url
    likely = bool(web_url) and _is_likely_web(cmdline, port, name)
    row["is_web"] = likely
    row["web_alive"] = None
    row["web_detected_by"] = "heuristic" if likely else None
    if web_url and _should_probe_http(row, likely):
        probe = _probe_http(web_url)
        alive = bool(probe.get("alive"))
        row["web_alive"] = alive
        row["web_status"] = probe.get("status")
        row["web_content_type"] = probe.get("content_type") or ""
        row["web_server"] = probe.get("server") or ""
        if alive and not likely:
            row["is_web"] = True
            row["web_detected_by"] = "http_probe"


_port_snapshot_lock = threading.Lock()
_port_snapshot = []
_port_snapshot_until = 0.0


def _display_ports():
    """仅展示接口共享短期快照；进程启停的身份检查仍实时扫描。"""
    global _port_snapshot, _port_snapshot_until
    with _port_snapshot_lock:
        if time.monotonic() >= _port_snapshot_until:
            _port_snapshot = _scan_ports()
            _port_snapshot_until = time.monotonic() + 2
        return [dict(row) for row in _port_snapshot]


def _scan_web_services() -> list[dict[str, Any]]:
    rows = [r for r in _display_ports() if r.get("web_url") and r.get("is_web")]
    rows.sort(key=lambda x: (not x.get("web_alive"), x["port"]))
    return rows


def _pid_web_urls(ports: list[dict[str, Any]]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for row in ports:
        url = row.get("web_url")
        pid = row.get("pid")
        if url and pid:
            out.setdefault(int(pid), [])
            if url not in out[int(pid)]:
                out[int(pid)].append(url)
    return out


def _scan_ports_psutil() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError, SystemError):
        return []
    for conn in connections:
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        port = conn.laddr.port
        addr = conn.laddr.ip
        key = (addr, port, conn.pid)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"address": addr, "port": port, "pid": conn.pid})
    return rows


def _scan_ports_lsof() -> list[dict[str, Any]]:
    """macOS 上 psutil 常因权限读不到端口，改用 lsof。"""
    lsof = _lsof_bin()
    if not lsof:
        return []
    try:
        proc = subprocess.run(
            [lsof, "-nP", "-iTCP", "-sTCP:LISTEN"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []
    if proc.returncode != 0:
        return []
    rows: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for line in proc.stdout.splitlines()[1:]:
        m = _LOSF_PORT_RE.search(line)
        if not m:
            continue
        addr, port_s = m.group(1), m.group(2)
        port = int(port_s)
        addr = "*" if addr == "*" else addr
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        name = parts[0]
        pid_s = parts[1].split(None, 1)[0]
        try:
            pid = int(pid_s)
        except ValueError:
            continue
        key = (addr, port, pid)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"address": addr, "port": port, "pid": pid, "name": name})
    return rows


def _enrich_port_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        pid = row.get("pid")
        if pid:
            try:
                p = psutil.Process(pid)
                cmdline = p.cmdline()
                proc_cwd = p.cwd() if p.cwd() else ""
                row["program_path"] = _entry_path(p, cmdline, proc_cwd)
                row["started"] = p.create_time()
                row["cwd"] = proc_cwd
                row["name"] = row.get("name") or p.name()
                display_cmd, py_source = _format_cmdline_display(cmdline, p)
                row["cmdline"] = display_cmd
                row["program"] = _program_display_name(cmdline, proc_cwd)
                row["python_env"] = py_source
                _attach_folder_fields(row, proc_cwd, "")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                row.setdefault("name", "?")
                row.setdefault("cmdline", "")
                row.setdefault("program", row.get("name", "?"))
                row.setdefault("python_env", "")
                row.setdefault("cwd", "")
                row.setdefault("folder_grand", "/")
                row.setdefault("folder_parent", "/")
        else:
            row.setdefault("name", "?")
            row.setdefault("cmdline", "")
            row.setdefault("program", "?")
            row.setdefault("python_env", "")
            row.setdefault("cwd", "")
            row.setdefault("folder_grand", "/")
            row.setdefault("folder_parent", "/")
        out.append(row)
        _attach_web_fields(row)
    out.sort(key=lambda x: (x["port"], x.get("address", "")))
    return out


def _scan_ports() -> list[dict[str, Any]]:
    if os.uname().sysname == "Darwin":
        # macOS 的 psutil.net_connections() 可能在系统 socket 信息上卡住或抛 OSError；
        # 本控制台优先保证页面可用，Darwin 直接使用 lsof。
        return _enrich_port_rows(_scan_ports_lsof())
    rows = _scan_ports_psutil()
    if not rows:
        rows = _scan_ports_lsof()
    return _enrich_port_rows(rows)


def _is_running(pid: int | None) -> bool:
    if not pid:
        return False
    return psutil.pid_exists(pid)


def _survivors(processes: list[psutil.Process], timeout: float) -> list[psutil.Process]:
    # The Popen watcher owns waitpid and the exit code. Poll identity-bound handles without reaping.
    deadline = time.monotonic() + timeout
    while processes:
        alive = []
        for proc in processes:
            try:
                if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
                    alive.append(proc)
            except psutil.NoSuchProcess:
                pass
        processes = alive
        if not processes or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    return processes


def _stop_pid_for_program(prog: dict[str, Any], pid: int, *, force: bool = False, pause: float = 2.0, started=None) -> None:
    root = _owned_process(prog, pid)
    if root is None or (started is not None and root.create_time() != started):
        raise ValueError("进程身份已变化或不属于此程序，已取消操作")
    # psutil Process handles retain the creation time and recheck it before signalling.
    # Signal identified descendants individually; a shared terminal process group can contain unrelated jobs.
    try:
        children = [child for child in root.children(recursive=True) if child.uids().real == os.getuid()]
        sig = signal.SIGTERM
        root.send_signal(sig)
    except psutil.NoSuchProcess:
        children = []
    for child in children:
        try:
            child.send_signal(signal.SIGKILL if force else signal.SIGTERM)
        except psutil.NoSuchProcess:
            pass
    remaining = _survivors([root, *children], timeout=20)
    for proc in remaining:
        try:
            proc.kill()
        except psutil.NoSuchProcess:
            pass
    remaining = _survivors(remaining, timeout=8)
    if remaining:
        raise ValueError("受管进程仍未退出，已取消后续启动")
    if pause:
        time.sleep(pause)


def _stop_leftover_port_holders(prog: dict[str, Any], before: list[dict[str, Any]], *, force: bool = False) -> None:
    """Only known launcher port owners observed at the beginning may be cleaned up."""
    required = set(_program_required_ports(prog))
    seen = set()
    for row in before:
        pid, started = row.get("pid"), row.get("started")
        if row.get("port") not in required or not pid or started is None or pid in seen:
            continue
        seen.add(pid)
        owner = _owned_process(prog, pid)
        if owner is not None and owner.create_time() == started:
            _stop_pid_for_program(prog, pid, force=force, pause=0, started=started)


def _wait_program_ports_free(prog: dict[str, Any], timeout: float = 30.0) -> dict[str, Any] | None:
    target_ports = set(_program_required_ports(prog))
    explicit_port = _port_from_command(prog.get("command") or "")
    if explicit_port:
        target_ports.add(explicit_port)
    if not target_ports:
        return None
    deadline = time.time() + timeout
    last_holder: dict[str, Any] | None = None
    while time.time() < deadline:
        rows = _scan_ports()
        last_holder = None
        for row in rows:
            if row.get("port") in target_ports and row.get("pid"):
                last_holder = row
                break
        if not last_holder:
            return None
        time.sleep(0.5)
    return last_holder


def _selected_process(pid: int) -> psutil.Process:
    body = request.get_json(silent=True) or {}
    try:
        proc = psutil.Process(pid)
        if pid <= 1 or pid == os.getpid() or proc.uids().real != os.getuid():
            raise ValueError("此进程不属于当前用户的可管理程序")
        if body.get("started") != proc.create_time() or not proc.is_running():
            raise ValueError("页面上的进程身份已变化，请刷新后重试")
    except (psutil.Error, OSError) as exc:
        raise ValueError("无法确认进程身份，请刷新后重试") from exc
    return proc


def _selected_program(pid: int, data: dict[str, Any]) -> tuple[dict[str, Any], psutil.Process]:
    selected = _selected_process(pid)
    matches = []
    for prog in data["programs"]:
        if _program_is_console(prog):
            continue
        if prog.get("last_pid") != pid:
            continue
        if not prog.get("process_instance") and not _reconcile_program_running(prog, []):
            continue
        if prog.get("last_pid") != pid:
            continue
        current = _owned_process(prog, pid)
        if current is not None and _instance_for(current) == _instance_for(selected):
            matches.append(prog)
    if len(matches) != 1:
        raise ValueError("无法唯一确认所属程序，请先加入快捷启动或使用已登记的程序卡")
    return matches[0], selected


def _restart_running_pid(pid: int) -> dict[str, Any]:
    data = _load_data()
    prog, selected = _selected_program(pid, data)
    if not prog.get("process_instance"):
        prog["process_instance"] = _instance_for(selected)
    _restart_registered_program(prog, data, expected=_instance_for(selected))
    return {"ok": True, "old_pid": pid, "new_pid": prog["last_pid"], "program": _program_label(prog)}


def _resolve_program_path(prog: dict) -> str:
    """解析快捷启动程序在本机的路径（脚本文件绝对路径，或工作目录 + 模块）。"""
    cwd = prog.get("cwd") or str(BASE_DIR)
    command = prog.get("command", "")
    script = _script_from_command(command)
    if script:
        fp = script if script.is_absolute() else Path(cwd) / script
        return str(fp.resolve()) if fp.exists() else str(fp)
    m = re.search(r"([\w./-]+):app\b", command)
    if m:
        mod = m.group(1)
        if mod.endswith(".py"):
            fp = Path(cwd) / mod
            return str(fp.resolve()) if fp.exists() else str(fp)
        guess = Path(cwd) / f"{mod.replace('.', '/')}.py"
        if guess.exists():
            return str(guess.resolve())
        return f"{cwd}/{mod}"
    return cwd


def _folder_levels(cwd: str, program_path: str = "") -> dict[str, str]:
    """父文件夹与其上一层；缺失层为 /。"""
    try:
        cwd_path = Path(cwd or BASE_DIR).resolve()
    except OSError:
        cwd_path = Path(cwd or BASE_DIR)
    parent = cwd_path.name if cwd_path.name else "/"
    grand = "/"
    if cwd_path.parent != cwd_path:
        g = cwd_path.parent.name
        grand = g if g else "/"
    return {"folder_grand": grand, "folder_parent": parent}


def _attach_folder_fields(target: dict[str, Any], cwd: str, program_path: str = "") -> None:
    target.update(_folder_levels(cwd, program_path))


def _in_scope_path(path: str | Path | None) -> bool:
    if not path:
        return False
    try:
        p = Path(path).resolve()
    except OSError:
        p = Path(path)
    for root in DEFAULT_SCOPE_ROOTS:
        try:
            p.relative_to(root.resolve())
            return True
        except (OSError, ValueError):
            continue
    return False


def _row_in_default_scope(row: dict[str, Any]) -> bool:
    if row.get("is_self"):
        return True
    return _in_scope_path(row.get("cwd") or row.get("workdir"))


def _include_all_scope() -> bool:
    return request.args.get("all") == "1"


def _find_launcher_for_program(cwd: str, command: str) -> dict[str, str] | None:
    """子进程命令折回项目启动器；各项目 plan 自带识别门禁。"""
    if not command or not _LAUNCHER_CHILD_RE.search(command):
        return None
    try:
        cwd_path = Path(cwd or BASE_DIR).resolve()
    except OSError:
        cwd_path = Path(cwd or BASE_DIR)


    for base in (cwd_path, *list(cwd_path.parents)[:3]):
        for launcher in sorted(base.glob("*_start.py")):
            if "test" in launcher.parts or launcher.name.startswith("."):
                continue
            try:
                cwd_path.relative_to(launcher.parent)
            except ValueError:
                continue
            return _launcher_plan(launcher)

    pkg = cwd_path / "package.json"
    if pkg.is_file():
        try:
            scripts = (json.loads(pkg.read_text(encoding="utf-8")).get("scripts") or {})
            dev = str(scripts.get("dev") or "")
            if "concurrently" in dev:
                return {
                    "command": "npm run dev",
                    "cwd": str(cwd_path),
                    "kind": "node",
                    "name": "npm run dev",
                    "launcher_path": str(pkg),
                }
        except Exception:
            pass
    return None


def _launcher_plan(launcher: Path) -> dict[str, str]:
    return {
        "command": f"python {launcher.name}",
        "cwd": str(launcher.parent),
        "kind": "python",
        "name": launcher.name,
        "launcher_path": str(launcher),
    }


def _maybe_upgrade_program_launcher(prog: dict[str, Any]) -> bool:
    """把误导入的单体子进程（如仅 vite）升级为项目启动器命令。"""
    plan = _find_launcher_for_program(prog.get("cwd") or str(BASE_DIR), prog.get("command") or "")
    if not plan:
        return False
    if prog.get("launcher_path") == plan["launcher_path"] and prog.get("command") == plan["command"]:
        return False
    if (
        prog.get("launcher_path") == plan["launcher_path"]
        and _normalize_command(prog.get("command") or "", prog.get("kind", "python"))
        == _normalize_command(plan["command"], plan["kind"])
    ):
        prog["command"] = plan["command"]
        return True
    note = "已自动改用项目启动器（原命令仅为子进程，无法单独运行全栈）"
    old_notes = (prog.get("notes") or "").strip()
    if note not in old_notes:
        prog["notes"] = f"{old_notes} {note}".strip() if old_notes else note
    prog.update(plan)
    return True


def _effective_start_config(prog: dict[str, Any]) -> dict[str, str]:
    plan = _find_launcher_for_program(prog.get("cwd") or str(BASE_DIR), prog.get("command") or "")
    if plan:
        return plan
    return {
        "command": prog["command"],
        "cwd": prog.get("cwd") or str(BASE_DIR),
        "kind": prog.get("kind", "python"),
        "name": prog.get("name") or "",
        "launcher_path": prog.get("launcher_path") or "",
    }


def _attach_program_web(prog: dict[str, Any], ports: list[dict[str, Any]] | None = None) -> None:
    """为快捷启动条目附加 Web 地址（运行中优先扫端口，否则从命令行推断）。"""
    if ports is None:
        ports = _scan_ports()
    cmd = prog.get("command") or ""
    urls: list[str] = []
    if prog.get("running") and prog.get("last_pid"):
        if prog.get("launcher_path"):
            urls = _launcher_web_urls(prog, ports)
        if not urls:
            urls = _merge_web_urls(int(prog["last_pid"]), ports, cmd)
    if not urls:
        inferred = _web_url_from_cmdline(cmd)
        if inferred:
            urls = [inferred]
        else:
            hint = _launcher_web_hint(prog)
            if hint:
                urls = [hint]
    prog["web_urls"] = urls
    prog["web_url"] = urls[0] if urls else None
    prog["web_alive"] = None
    if prog.get("web_url") and prog.get("running"):
        prog["web_alive"] = _probe_web(prog["web_url"])
    prog.pop("operations_url", None)
    prog.pop("operations_alive", None)
def _attach_program_status_detail(prog: dict[str, Any], ports: list[dict[str, Any]]) -> None:
    prog.pop("status_detail", None)
    if not prog.get("running"):
        if prog.get("last_status") == "failed" and prog.get("last_error"):
            prog["status_detail"] = prog["last_error"]
        return

    if prog.get("web_alive") is not False:
        if prog.get("last_status") == "starting":
            prog["last_status"] = "running"
        return

    web_port = _port_from_url(prog.get("web_url"))
    active_ports = {int(row.get("port") or 0) for row in ports if row.get("pid")}
    issue = _tail_current_start_issue(prog.get("log_file"))
    elapsed = _seconds_since_iso(prog.get("last_run_at"))
    in_grace = elapsed is not None and elapsed < _STARTUP_GRACE_SECONDS

    if in_grace:
        prog["last_status"] = "starting"
        if web_port and web_port not in active_ports:
            prog["status_detail"] = f"启动中：等待主 Web 端口 {web_port} 监听，旧进程释放端口或子进程拉起时会短暂出现。"
        else:
            prog["status_detail"] = f"启动中：主进程已运行，正在等待 {prog.get('web_url')} HTTP 可用。"
    else:
        if web_port and web_port not in active_ports:
            prog["status_detail"] = f"主进程仍在，但主 Web 端口 {web_port} 未监听。"
        else:
            prog["status_detail"] = f"主进程仍在，但 {prog.get('web_url')} HTTP 未响应。"

    if issue:
        prog["status_detail"] += f" 最近日志：{issue}"


def _refresh_program_status(prog: dict[str, Any], ports: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if ports is None:
        ports = _scan_ports()
    running = _reconcile_program_running(prog, ports)
    if not running:
        if prog.get("identity_conflict"):
            prog["last_status"] = "failed"
            prog["last_error"] = prog["identity_conflict"]
        elif prog.get("last_status") == "running":
            prog["last_status"] = "stopped"
        elif not prog.get("last_status"):
            prog["last_status"] = "idle"
        _clear_program_runtime_fields(prog)
    prog["running"] = running
    if prog.get("last_status") == "failed" and not running and not prog.get("identity_conflict"):
        prog["last_error"] = _tail_log_error(prog.get("log_file")) or prog.get("last_error")
    elif running:
        prog["last_error"] = None
    prog["script_mtime"] = _file_mtime(_script_from_command(prog.get("command", "")), prog.get("cwd", str(BASE_DIR)))
    prog["program_path"] = _resolve_program_path(prog)
    prog["workdir"] = prog.get("cwd") or str(BASE_DIR)
    _attach_folder_fields(prog, prog["workdir"], prog["program_path"])
    _maybe_upgrade_program_launcher(prog)
    _attach_program_web(prog, ports)
    _attach_program_status_detail(prog, ports)
    return prog


def _find_program(data: dict, prog_id: str) -> dict | None:
    for p in data["programs"]:
        if p["id"] == prog_id:
            return p
    return None


def _finish_managed_program_watch(prog: dict[str, Any], proc: subprocess.Popen, code: int) -> None:
    """Only record an exit for the process generation that owns this handle."""
    stopped_by_signal = code in {-signal.SIGTERM, -signal.SIGINT, -signal.SIGKILL}
    with _lock:
        data = _load_data()
        current = _find_program(data, prog["id"])
        owns_generation = (
            current is not None
            and current.get("last_pid") == proc.pid
            and _managed.get(prog["id"]) is proc
        )
        if owns_generation and current:
            current["last_exit_code"] = code
            current["last_stop_at"] = _now_iso()
            current["last_status"] = "stopped" if code == 0 or stopped_by_signal else "failed"
            current["last_pid"] = None
            current["running"] = False
            if code != 0 and not stopped_by_signal:
                current["last_error"] = _tail_log_error(current.get("log_file"))
            elif stopped_by_signal:
                current["last_error"] = None
            _save_data(data)
        if _managed.get(prog["id"]) is proc:
            _managed.pop(prog["id"], None)


def _start_program(prog: dict, ports: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if _program_is_console(prog):
        raise ValueError(_console_program_error())
    if ports is None:
        ports = _scan_ports()
    _ensure_startable(prog, ports)
    plan = _effective_start_config(prog)
    if plan.get("launcher_path"):
        prog["launcher_path"] = plan["launcher_path"]
        prog["command"] = plan["command"]
        prog["cwd"] = plan["cwd"]
        prog["kind"] = plan["kind"]
        prog["name"] = plan.get("name") or prog.get("name") or ""
    cwd = plan["cwd"]
    cmd = _normalize_command(plan["command"], plan.get("kind", prog.get("kind", "python")))
    env = _console_env(cwd)
    _cleanup_console_logs()
    log_dir = BASE_DIR / ".agent_console_logs"
    log_dir.mkdir(exist_ok=True)
    log_path = log_dir / f"{prog['id']}.log"
    _trim_log_file(log_path)
    log_f = open(log_path, "a", encoding="utf-8")
    log_f.write(f"\n--- start {_now_iso()} ---\n")
    log_f.flush()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        owned = psutil.Process(proc.pid)
        prog["process_instance"] = {**_instance_for(owned), "launch": [prog.get("command"), prog.get("cwd"), prog.get("kind")]}
        _attach_program_runtime_fields(prog, owned)
    except Exception:
        prog["runtime_cmdline"] = " ".join(cmd)
        prog["python_env"] = "cursor_venv" if cmd and str(cmd[0]) == str(VENV_PYTHON) else ""
        prog["python_env_detail"] = _python_env_detail(prog.get("python_env") or "")
    _managed[prog["id"]] = proc

    def _watch():
        code = proc.wait()
        log_f.write(f"\n--- exit {code} {_now_iso()} ---\n")
        log_f.close()
        _finish_managed_program_watch(prog, proc, code)

    threading.Thread(target=_watch, daemon=True).start()
    prog["last_pid"] = proc.pid
    prog["last_run_at"] = _now_iso()
    prog["last_status"] = "starting"
    prog["last_error"] = None
    prog["status_detail"] = "进程已创建，正在等待主 Web 服务就绪。"
    prog["log_file"] = str(log_path)
    return prog


def _stop_program(prog: dict, force: bool = False, *, expected=None) -> None:
    if _program_is_console(prog):
        raise ValueError(_console_program_error())
    ports = _scan_ports()
    previous_pid = prog.get("last_pid")
    running = _reconcile_program_running(prog, ports)
    instance = prog.get("process_instance") or {}
    if expected and (not running or prog.get("last_pid") != expected["pid"] or instance.get("started") != expected["started"]):
        raise ValueError("选择的进程身份已变化，已取消操作")
    if not running:
        if prog.get("identity_conflict"):
            raise ValueError(prog["identity_conflict"])
        if previous_pid and _is_running(previous_pid):
            prog["last_pid"] = previous_pid
            raise ValueError("历史 PID 已由其他进程使用或身份无法核验，已取消操作")
        return
    _stop_pid_for_program(prog, prog["last_pid"], force=force, pause=0)
    if prog.get("launcher_path"):
        _stop_leftover_port_holders(prog, ports, force=force)
    prog["last_stop_at"] = _now_iso()
    prog["last_status"] = "stopped"
    prog["last_pid"] = None
    prog["running"] = False


def _restart_registered_program(prog, data, *, expected=None):
    try:
        _stop_program(prog, expected=expected)
        timeout = 15
        holder = _wait_program_ports_free(prog, timeout=timeout)
        if holder:
            raise ValueError(f"重启等待端口释放超时：端口 {holder.get('port')} 仍被 PID {holder.get('pid')} 占用")
        _start_program(prog)
    except Exception as exc:
        prog["last_error"] = prog["status_detail"] = str(exc)
        raise
    finally:
        _save_data(data)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return (
        HTML_PAGE.replace("__PORT__", str(PORT))
        .replace("__PUBLIC_HOST_JSON__", json.dumps(PUBLIC_HOST, ensure_ascii=False))
        .replace("__USE_PROJECT_VENV_JSON__", json.dumps(_use_project_venv()))
        .replace("__VENV_DIR_JSON__", json.dumps(str(VENV_DIR), ensure_ascii=False))
        .replace("__VENV_PY__", _resolve_python())
        .replace("__SELF_PID__", str(os.getpid()))
    )


@app.get("/login")
def login_page():
    if console_auth.session_state(_session_token()) in ("active", "setup"):
        return redirect("/")
    return LOGIN_PAGE


@app.post("/api/login")
def api_login():
    body = request.get_json(silent=True)
    password = body.get("password") if isinstance(body, dict) else None
    if not isinstance(password, str) or len(password) > 128:
        return jsonify({"error": "密码错误"}), 401
    try:
        token = console_auth.login(password, _session_token())
    except (OSError, ValueError):
        return jsonify({"error": "本机口令文件不可用，请按进程控制台维护说明检查权限或重置口令"}), 503
    if token is None:
        return jsonify({"error": "密码错误"}), 401
    setup = console_auth.session_state(token) == "setup"
    return jsonify({"ok": True, "password_change_required": setup, "token": token,
                    "expires_in": console_auth.session_lifetime(setup=setup)})


@app.post("/api/first-password")
def api_first_password():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or body.get("password") != body.get("confirm"):
        return jsonify({"error": "两次密码输入必须一致"}), 400
    try:
        console_auth.finish_first_login(_session_token(), body.get("password"))
    except PermissionError:
        return jsonify({"error": "需要首次设置会话，请重新登录"}), 403
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True})


@app.post("/api/logout")
def api_logout():
    try:
        console_auth.logout(_session_token())
    except (OSError, ValueError):
        return jsonify({"error": "无法撤销登录，请检查会话目录权限后重试"}), 503
    return jsonify({"ok": True})


# Disk observer is started only by the live console entry point, never on import.
from disk_monitor import DiskMonitor
_disk_monitor = DiskMonitor(STATE_DIR)


@app.get("/api/local-disks")
def api_local_disks():
    if SYS_NAME != "Darwin" or HOST not in {"127.0.0.1", "localhost", "::1"}:
        return jsonify({"error": "磁盘观察仅支持本机回环入口"}), 403
    return jsonify(_disk_monitor.snapshot())


@app.get("/api/meta")
def api_meta():
    if not _is_authenticated():
        return jsonify({"ok": True, "port": PORT, **({"release": os.environ["HOSTOPS_RELEASE"]} if os.environ.get("HOSTOPS_RELEASE") else {})})
    return jsonify(
        {
            "pid": os.getpid(),
            "port": PORT,
            "python": _resolve_python(),
            "venv": str(VENV_DIR),
            "script": str(CONSOLE_SCRIPT),
            "scope_roots": [str(p) for p in DEFAULT_SCOPE_ROOTS],
            "public_host": PUBLIC_HOST,
            "platform": SYS_NAME,
            "use_project_venv": _use_project_venv(),
        }
    )


@app.get("/api/autostart")
def api_autostart_status():
    logs = {
        "stdout": str(MAC_LOG_DIR / "agent-process-console.stdout.log"),
        "stderr": str(MAC_LOG_DIR / "agent-process-console.stderr.log"),
        "ensure": str(MAC_LOG_DIR / "agent-process-console-ensure.log"),
        "restart": str(SELF_RESTART_LOG),
    }
    return jsonify(
        {
            "platform": os.uname().sysname,
            "supported": os.uname().sysname == "Darwin",
            "main": _launchd_status_for(LAUNCHD_LABEL),
            "watchdog": _launchd_status_for(LAUNCHD_WATCHDOG_LABEL),
            "installed_files": {
                "main_plist": str(Path.home() / "Library/LaunchAgents" / (LAUNCHD_LABEL + ".plist")),
                "watchdog_plist": str(Path.home() / "Library/LaunchAgents" / (LAUNCHD_WATCHDOG_LABEL + ".plist")),
                "install_script": str(LAUNCHD_INSTALL_SCRIPT),
                "uninstall_script": str(LAUNCHD_UNINSTALL_SCRIPT),
            },
            "logs": logs,
        }
    )


@app.get("/api/autostart/logs")
def api_autostart_logs():
    return jsonify(
        {
            "stdout": _tail_text(MAC_LOG_DIR / "agent-process-console.stdout.log"),
            "stderr": _tail_text(MAC_LOG_DIR / "agent-process-console.stderr.log"),
            "ensure": _tail_text(MAC_LOG_DIR / "agent-process-console-ensure.log"),
            "restart": _tail_text(SELF_RESTART_LOG),
        }
    )


@app.post("/api/autostart/install")
def api_autostart_install():
    try:
        return jsonify(_spawn_launchd_script(LAUNCHD_INSTALL_SCRIPT, "install"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.post("/api/autostart/uninstall")
def api_autostart_uninstall():
    try:
        return jsonify(_spawn_launchd_script(LAUNCHD_UNINSTALL_SCRIPT, "uninstall"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.get("/api/processes")
def api_processes():
    ports = _display_ports()
    include_all = _include_all_scope()
    procs = _scan_processes(include_all=include_all)
    for p in procs:
        cmd = p.get("cmdline") or p.get("cmdline_raw") or ""
        urls = _merge_web_urls(p["pid"], ports, cmd)
        p["web_urls"] = urls
        p["web_url"] = urls[0] if urls else None
    _mark_self(procs)
    return jsonify(procs)


@app.get("/api/ports")
def api_ports():
    rows = _display_ports()
    _mark_self(rows)
    if not _include_all_scope():
        rows = [r for r in rows if _row_in_default_scope(r)]
    return jsonify(rows)


@app.get("/api/web-services")
def api_web_services():
    rows = _scan_web_services()
    _mark_self(rows)
    if not _include_all_scope():
        rows = [r for r in rows if _row_in_default_scope(r)]
    return jsonify(rows)


_program_snapshot_lock = threading.Lock()
_program_snapshot_signature = None
_program_snapshot_until = 0.0
_program_snapshot_body = b""


@app.get("/api/programs")
def api_programs():
    # Share only display results. All commands still validate process identity live.
    global _program_snapshot_signature, _program_snapshot_until, _program_snapshot_body
    with _program_snapshot_lock:
        try:
            info = DATA_FILE.stat()
            signature = (info.st_ino, info.st_mtime_ns, info.st_size)
        except FileNotFoundError:
            signature = None
        if signature != _program_snapshot_signature or time.monotonic() >= _program_snapshot_until:
            _program_snapshot_body = jsonify(_program_rows()).get_data()
            _program_snapshot_signature = signature
            _program_snapshot_until = time.monotonic() + 0.5
        return app.response_class(_program_snapshot_body, mimetype="application/json")


def _program_rows():
    _cleanup_console_logs()
    data = _load_data()
    rows = [dict(p) for p in data["programs"]]
    ports = _display_ports() if rows else []
    for p in rows:
        _refresh_program_status(p, ports)
        if SYS_NAME == "Darwin" and HOST in {"127.0.0.1", "localhost", "::1"} and not _program_is_console(p):
            p["keep_running"] = p.get("keep_running") is True
    return rows


@app.get("/api/hostops/services")
def api_hostops_services():
    if not os.environ.get("HOSTOPS_RELEASE"):
        return jsonify({"error": "未安装统一版本"}), 404
    from hostops_shared import service_view
    return jsonify(service_view(api_programs().get_json(), "mac"))


@app.post("/api/programs")
def api_programs_add():
    body = request.get_json(force=True) or {}
    name = (body.get("name") or "").strip()
    command = (body.get("command") or "").strip()
    if not name or not command:
        return jsonify({"error": "name 和 command 必填"}), 400
    cwd = body.get("cwd") or str(BASE_DIR)
    if _command_references_console(command, cwd):
        return jsonify({"error": _console_program_error()}), 400
    prog = {
        "id": str(uuid.uuid4())[:8],
        "name": name,
        "remark": (body.get("remark") or "").strip(),
        "command": command,
        "cwd": cwd,
        "kind": body.get("kind") or ("node" if command.startswith("node") else "python"),
        "last_run_at": None,
        "last_stop_at": None,
        "last_exit_code": None,
        "last_status": "idle",
        "last_pid": None,
        "notes": body.get("notes") or "",
        "created_at": _now_iso(),
    }
    with _lock:
        data = _load_data()
        data["programs"].append(prog)
        _repair_program_records(data)
        _save_data(data)
    _refresh_program_status(prog)
    return jsonify(prog)


@app.put("/api/programs/<prog_id>")
def api_programs_update(prog_id: str):
    body = request.get_json(force=True) or {}
    with _lock:
        data = _load_data()
        prog = _find_program(data, prog_id)
        if not prog:
            return jsonify({"error": "not found"}), 404
        next_prog = dict(prog)
        for k in ("name", "remark", "command", "cwd", "kind", "notes"):
            if k in body and body[k] is not None:
                next_prog[k] = body[k]
        if _program_is_console(next_prog):
            return jsonify({"error": _console_program_error()}), 400
        if any(prog.get(k) != next_prog.get(k) for k in ("command", "cwd", "kind")):
            _detach_policy(prog, data)
        for k in ("name", "remark", "command", "cwd", "kind", "notes"):
            if k in body and body[k] is not None:
                prog[k] = body[k]
        _repair_program_records(data)
        _save_data(data)
    _refresh_program_status(prog)
    return jsonify(prog)


@app.delete("/api/programs/<prog_id>")
def api_programs_delete(prog_id: str):
    stop = request.args.get("stop") == "1"
    with _lock:
        data = _load_data()
        prog = _find_program(data, prog_id)
        if not prog:
            return jsonify({"error": "not found"}), 404
        if stop:
            try:
                _stop_program(prog, force=True)
            except (ValueError, psutil.Error, OSError) as exc:
                return jsonify({"error": str(exc)}), 409
        data["programs"] = [p for p in data["programs"] if p["id"] != prog_id]
        _save_data(data)
    return jsonify({"ok": True})


@app.post("/api/programs/<prog_id>/keep-running")
def api_program_keep_running(prog_id):
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or type(body.get("enabled")) is not bool:
        return jsonify({"error": "需要指定开关状态"}), 400
    if SYS_NAME != "Darwin" or HOST not in {"localhost", "127.0.0.1", "::1"}:
        return jsonify({"error": "仅支持本机 Mac 控制台"}), 400
    enabled = body["enabled"]
    with _lock:
        data = _load_data(allow_backup=False)
        prog = _find_program(data, prog_id)
        if prog is None:
            return jsonify({"error": "找不到快捷启动项目"}), 404
        if _program_is_console(prog):
            return jsonify({"error": _console_program_error()}), 400
        try:
            if not enabled:
                _detach_policy(prog, data)
            elif prog.get("keep_running") is not True:
                _ensure_policy_process(prog)
                prog["keep_running"] = True
                prog.pop("keep_running_error", None)
                _save_data(data)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 409
    return jsonify({"ok": True, "enabled": enabled})


@app.post("/api/programs/<prog_id>/start")
def api_program_start(prog_id: str):
    with _lock:
        data = _load_data()
        prog = _find_program(data, prog_id)
        if not prog:
            return jsonify({"error": "not found"}), 404
        _refresh_program_status(prog)
        if prog.get("running"):
            return jsonify({"error": "已在运行"}), 400
        try:
            _start_program(prog)
            _save_data(data)
        except Exception as e:
            return jsonify({"error": str(e)}), 400
    _refresh_program_status(prog)
    return jsonify(prog)


@app.post("/api/programs/<prog_id>/stop")
def api_program_stop(prog_id: str):
    force = request.args.get("force") == "1"
    with _lock:
        data = _load_data()
        prog = _find_program(data, prog_id)
        if not prog:
            return jsonify({"error": "not found"}), 404
        try:
            _detach_policy(prog, data)
            _stop_program(prog, force=force)
        except Exception as e:
            return jsonify({"error": str(e)}), 400
        _save_data(data)
    _refresh_program_status(prog)
    return jsonify(prog)


@app.post("/api/programs/<prog_id>/restart")
def api_program_restart(prog_id: str):
    with _lock:
        data = _load_data()
        prog = _find_program(data, prog_id)
        if not prog:
            return jsonify({"error": "not found"}), 404
        try:
            _restart_registered_program(prog, data)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
    _refresh_program_status(prog)
    return jsonify(prog)


@app.post("/api/restart/<int:pid>")
def api_restart_pid(pid: int):
    try:
        with _lock:
            result = _restart_running_pid(pid)
        return jsonify(result)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.post("/api/kill/<int:pid>")
def api_kill(pid: int):
    try:
        with _lock:
            data = _load_data()
            prog, selected = _selected_program(pid, data)
            _detach_policy(prog, data)
            selected.send_signal(signal.SIGKILL if request.args.get("force") == "1" else signal.SIGTERM)
        return jsonify({"ok": True})
    except (ValueError, psutil.Error, OSError) as exc:
        return jsonify({"error": str(exc)}), 409


@app.post("/api/restart-self")
def api_restart_self():
    info = _schedule_self_restart()
    return jsonify(
        {
            "ok": True,
            "message": "正在重启控制台，约 2 秒后可用",
            "python": _resolve_python(),
            "venv": str(VENV_DIR),
            **info,
        }
    )


@app.post("/api/import-running")
def api_import_running():
    """把当前运行的进程保存到程序列表（按 cmdline 去重）"""
    body = request.get_json(force=True) or {}
    pid = body.get("pid")
    if not pid:
        return jsonify({"error": "pid required"}), 400
    try:
        p = _selected_process(int(pid))
        argv = p.cmdline()
        cmdline = shlex.join(argv)
        cwd = p.cwd()
    except (TypeError, ValueError, psutil.Error, OSError) as e:
        return jsonify({"error": str(e)}), 400
    if _command_references_console(cmdline, cwd):
        return jsonify({"error": _console_program_error()}), 400
    kind = "node" if "node" in p.name().lower() else "python"
    name = body.get("name") or _program_display_name(p.cmdline(), cwd)
    remark = (body.get("remark") or "").strip()
    plan = _find_launcher_for_program(cwd, cmdline)
    resolved_pid = int(pid)
    if plan:
        cmdline = plan["command"]
        cwd = plan["cwd"]
        kind = plan["kind"]
        if not body.get("name"):
            name = plan.get("name") or name
    registration = {"command": cmdline, "cwd": cwd, "kind": kind, "launcher_path": (plan or {}).get("launcher_path")}
    with _lock:
        try:
            if not p.is_running() or _selected_process(int(pid)).create_time() != p.create_time():
                raise ValueError("导入期间进程身份已变化")
            if resolved_pid != p.pid and not _process_matches_program(p, registration):
                raise ValueError("选择的进程不属于识别出的启动器，已取消导入")
            owner = _owned_process(registration, resolved_pid)
            if owner is None:
                raise ValueError("无法确认运行进程属于登记启动器")
            instance = _instance_for(owner)
        except (ValueError, psutil.Error, OSError) as exc:
            return jsonify({"error": str(exc)}), 409
        data = _load_data()
        for existing in data["programs"]:
            if existing.get("command") == cmdline and existing.get("cwd") == cwd:
                existing["last_pid"] = resolved_pid
                existing["process_instance"] = instance
                existing["last_status"] = "running"
                existing["running"] = True
                if remark:
                    existing["remark"] = remark
                _refresh_program_status(existing)
                _repair_program_records(data)
                _save_data(data)
                return jsonify(existing)
        prog = {
            "id": str(uuid.uuid4())[:8],
            "name": name,
            "remark": remark,
            "command": cmdline,
            "cwd": cwd,
            "kind": kind,
            "last_run_at": _now_iso(),
            "last_stop_at": None,
            "last_exit_code": None,
            "last_status": "running",
            "last_pid": resolved_pid,
            "process_instance": instance,
            "notes": "从运行中导入" + ("（已识别为子进程，改用启动器）" if plan else ""),
            "created_at": _now_iso(),
        }
        if plan and plan.get("launcher_path"):
            prog["launcher_path"] = plan["launcher_path"]
        _refresh_program_status(prog)
        data["programs"].append(prog)
        _repair_program_records(data)
        _save_data(data)
    return jsonify(prog)


# ---------------------------------------------------------------------------
AUTH_STYLE = """<style>
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{display:flex;align-items:center;justify-content:center;background:#0f1117;color:#e6e8ef;font:14px/1.5 -apple-system,BlinkMacSystemFont,sans-serif}
.login{width:min(420px,calc(100vw - 32px));background:#171b25;border:1px solid #303749;border-radius:12px;padding:24px;box-shadow:0 24px 80px rgba(0,0,0,.45)}
h1{font-size:18px;margin:0 0 8px}.muted{color:#8b90a0;font-size:12px;margin-bottom:18px}
label{display:block;color:#8b90a0;font-size:12px;margin-bottom:6px}
input{width:100%;background:#10141d;border:1px solid #303749;color:#e6e8ef;border-radius:8px;padding:10px 12px;font-size:14px}
button{width:100%;margin-top:14px;background:#1e3a5f;border:1px solid #2d5a8a;color:#cfe4ff;border-radius:8px;padding:10px 12px;cursor:pointer}
.err{min-height:20px;margin-top:10px;color:#ffb4b4;font-size:12px}
</style>"""

# 浏览器按精确来源（含端口）保存不可导出密钥和密文。令牌只在内存中解密，
# 只向同源接口主动发送，不写入 URL、Cookie、localStorage 或页面内容。
SESSION_JS = r"""
window.hostopsSession ||= (() => {
  let token = '';
  const db = new Promise((resolve,reject)=>{
    const open = indexedDB.open('hostops-auth-v1',1);
    open.onupgradeneeded = ()=>open.result.createObjectStore('sessions');
    open.onsuccess = ()=>resolve(open.result);
    open.onerror = ()=>reject(open.error);
  });
  async function storage(mode,action){
    const store = await db;
    return new Promise((resolve,reject)=>{
      const tx = store.transaction('sessions',mode);
      const op = action(tx.objectStore('sessions'));
      tx.oncomplete = ()=>resolve(op.result);
      tx.onabort = ()=>reject(tx.error);
    });
  }
  async function save(value,ttl){
    const key = await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(value));
    await storage('readwrite',s=>s.put({key,iv,data,until:Date.now()+ttl*1000},'active'));
    token = value;
  }
  async function clear(){
    token = '';
    await storage('readwrite',s=>s.delete('active'));
  }
  async function restore(){
    const record = await storage('readonly',s=>s.get('active'));
    if(!record) return false;
    if(record.until <= Date.now()){await clear(); return false;}
    const bytes = await crypto.subtle.decrypt({name:'AES-GCM',iv:record.iv},record.key,record.data);
    token = new TextDecoder().decode(bytes);
    return true;
  }
  function send(path,opts={}){
    const url = new URL(path,location.href);
    if(url.origin !== location.origin || !(url.pathname==='/' || url.pathname.startsWith('/api/')))
      throw new Error('登录凭据仅限当前管理台');
    const headers = new Headers(opts.headers);
    if(token) headers.set('Authorization','Bearer '+token);
    return fetch(url,{...opts,headers,credentials:'omit',mode:'same-origin',redirect:'error',cache:'no-store'});
  }
  return {save,clear,restore,send};
})();
"""

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>登录 Agent 进程控制台</title>
""" + AUTH_STYLE + """
</head>
<body>
<form class="login" id="loginForm" style="visibility:hidden">
  <h1>Agent 进程控制台</h1>
  <div class="muted">使用当前用户的本机口令登录。Mac 可在终端复制口令后粘贴到下方。<br><code>pbcopy &lt; ~/.agent-process-console/login-password</code></div>
  <label>密码</label>
  <input id="password" type="password" autofocus autocomplete="current-password"/>
  <button type="submit">进入</button>
  <div class="err" id="err"></div>
</form>
<script>
""" + SESSION_JS + """
(async ()=>{
  const form = document.getElementById('loginForm');
  const err = document.getElementById('err');
  async function enter(){
    const page = await hostopsSession.send('/');
    if(page.status===401){await hostopsSession.clear(); return false;}
    if(!page.ok) throw new Error('管理台暂时不可用，请刷新重试');
    const html = await page.text();
    history.replaceState(null,'','/');
    document.open();
    document.write(html);
    document.close();
    return true;
  }
  try {
    if(await hostopsSession.restore() && await enter()) return;
  } catch(ex) { err.textContent = '无法恢复登录，请检查浏览器站点存储或刷新重试'; }
  form.style.visibility='visible';
  document.getElementById('password').focus();
  form.addEventListener('submit', async e => {
  e.preventDefault();
  const err = document.getElementById('err');
  err.textContent = '';
  try {
    const r = await hostopsSession.send('/api/login', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({password:document.getElementById('password').value})
    });
    const j = await r.json().catch(()=>({}));
    if(!r.ok) throw new Error(j.error || '登录失败');
    await hostopsSession.save(j.token,j.expires_in);
    if(!await enter()) err.textContent = '登录已失效，请重试';
  } catch(ex) {
    err.textContent = ex.message || '登录失败';
  }
  });
})();
</script>
</body>
</html>"""


FIRST_PASSWORD_PAGE = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>设置 HostOps 密码</title>
""" + AUTH_STYLE + """</head><body><form class="login" id="setup">
<h1>设置管理台密码</h1><p class="muted">输入 12 至 42 位字母、数字或可打印符号，不含空格。保存后用新密码登录。</p>
<label for="newPassword">新密码</label><input id="newPassword" type="password" autocomplete="new-password" required maxlength="42">
<label for="confirm">确认新密码</label><input id="confirm" type="password" autocomplete="new-password" required maxlength="42">
<button>保存并重新登录</button><div class="err" id="err" role="status"></div></form>
<script>
""" + SESSION_JS + """
document.getElementById('setup').onsubmit = async event => {
  event.preventDefault();
  const err = document.getElementById('err');
  const password = document.getElementById('newPassword').value;
  const confirm = document.getElementById('confirm').value;
  if (password !== confirm) { err.textContent = '两次密码输入必须一致'; return; }
  try {
    const r = await hostopsSession.send('/api/first-password', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({password, confirm})});
    if (r.status === 401 || r.status === 403) { location.replace('/login'); return; }
    if (!r.ok) throw new Error((await r.json()).error);
    await hostopsSession.clear();
    location.replace('/login');
  } catch (error) { err.textContent = error.message; }
};
</script></body></html>"""

if os.environ.get("HOSTOPS_AUTH_DIR"):
    LOGIN_PAGE = LOGIN_PAGE.replace("~/.agent-process-console/login-password",
                                   html.escape(shlex.quote(str(console_auth.password_path))))

HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Agent 进程控制台</title>
<style>
:root{--bg:#0f1117;--card:#1a1d27;--border:#2a2f3d;--text:#e6e8ef;--muted:#8b90a0;--green:#3dd68c;--red:#f07178;--blue:#6cb6ff;--yellow:#f2c94c;--header-h:56px;--tabs-h:44px}
*{box-sizing:border-box}
html,body{height:100%;margin:0;overflow:hidden}
body{font:14px/1.5 -apple-system,BlinkMacSystemFont,sans-serif;background:var(--bg);color:var(--text);display:flex;flex-direction:column}
header{padding:12px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:12px;flex-wrap:wrap;flex-shrink:0;min-height:var(--header-h)}
h1{font-size:18px;margin:0} .muted{color:var(--muted);font-size:12px}
label.scope-toggle{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:12px;user-select:none}
label.scope-toggle input{accent-color:var(--blue)}
button,.btn{background:#2d3348;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;cursor:pointer;font-size:12px}
button:hover{background:#3a4158} button.danger{border-color:#7a3038;color:#ffb4b4}
button.primary{background:#1e3a5f;border-color:#2d5a8a;color:#9fd0ff}
button.ghost{background:transparent;border-color:transparent;color:var(--muted)}
button:disabled{opacity:.55;cursor:not-allowed}
button.ghost:hover{color:var(--text);background:#2a2f3d}
nav.tabs{display:flex;gap:4px;padding:0 20px;border-bottom:1px solid var(--border);flex-shrink:0;height:var(--tabs-h);align-items:stretch;background:#12151c}
.tab-btn{background:transparent;border:none;border-bottom:2px solid transparent;border-radius:0;padding:0 16px;color:var(--muted);font-size:13px;cursor:pointer}
.tab-btn:hover{color:var(--text);background:#1a1d27}
.tab-btn.active{color:var(--blue);border-bottom-color:var(--blue)}
.tab-btn .badge{display:inline-block;min-width:18px;padding:0 5px;margin-left:6px;border-radius:9px;background:#2d3348;font-size:11px;text-align:center}
.tab-btn.active .badge{background:#1e3a5f}
main{flex:1;min-height:0;overflow:hidden}
.tab-panel{display:none;height:100%;overflow-y:auto;padding:16px 20px}
.tab-panel.active{display:block}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px;flex-wrap:wrap}
.panel-head h2{margin:0;font-size:15px;font-weight:600}
.table-wrap{background:var(--card);border:1px solid var(--border);border-radius:10px;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:500;position:sticky;top:0;background:var(--card);z-index:1}
th.sortable{cursor:pointer;user-select:none}
th.sortable:hover{color:var(--text)}
.sort-ind{color:var(--blue);font-size:10px}
tr:last-child td{border-bottom:none}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;white-space:nowrap}
.tag.run{background:#1a3d2e;color:var(--green)} .tag.start{background:#1f3658;color:#9fcbff} .tag.stop{background:#3d1a1a;color:var(--red)}
.tag.idle{background:#2a2f3d;color:var(--muted)} .tag.fail{background:#3d301a;color:var(--yellow)}
.tag.sys{background:#2a3040;color:var(--muted);font-size:10px}
.tag.warn{background:#3d301a;color:var(--yellow);font-size:10px}
.tag.folder{background:#2a3040;color:#b8c0d0;font-size:10px}
.entry-path{display:block;width:clamp(110px,14vw,235px);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--muted)}
.tabs{overflow-x:auto;white-space:nowrap}.tab-btn{flex-shrink:0}
#panel-web table,#panel-processes table{table-layout:fixed;min-width:1080px}
#panel-web th:last-child,#panel-processes th:last-child{width:280px}
#panel-web th:nth-child(2){width:clamp(130px,16vw,260px)}
#panel-processes table{--name-col:clamp(212px,28vw,288px);--path-col:clamp(130px,16vw,260px);min-width:calc(1100px + var(--name-col) + var(--path-col))}
#panel-processes th:first-child{width:70px}
#panel-processes th:nth-child(2){width:var(--name-col)}
#panel-processes th:nth-child(3){width:var(--path-col)}
#panel-processes th:nth-child(5){width:184px}
#panel-processes th:nth-child(6){width:166px}
#panel-processes th:nth-child(7){width:74px}
#panel-processes th:nth-child(8){width:94px}
#panel-processes th:nth-child(9){width:110px}
.process-name{display:flex;align-items:center;gap:6px;height:20px;white-space:nowrap}
.process-script{min-width:0;overflow:hidden;text-overflow:ellipsis}
.process-role{flex:none;background:#153d3d;color:#80e2cd;font:600 11px/16px -apple-system,BlinkMacSystemFont,sans-serif}
.process-branch{flex:none;color:var(--muted)}
.process-toggle{display:inline-flex;align-items:center;gap:3px;flex:none;height:22px;padding:0 6px;background:#233652;color:#add4ff;border:1px solid #34517a;border-radius:5px;font-size:11px;line-height:1}
.process-toggle:hover{background:#304969}
.process-toggle strong{min-width:3ch;text-align:right;font-variant-numeric:tabular-nums}
.process-toggle::before{content:'▸';width:10px}
.process-toggle[aria-expanded=true]::before{content:'▾'}
#panel-web td,#panel-processes td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#panel-web td.toolbar,#panel-processes td.toolbar{display:table-cell}
.cmd{max-width:360px;word-break:break-all;font-family:ui-monospace,Menlo,monospace;font-size:11px}
.prog-name{font-weight:600;color:var(--blue);font-family:ui-monospace,Menlo,monospace;font-size:12px;max-width:200px;word-break:break-all}
a.link{color:var(--blue);text-decoration:none;word-break:break-all}
a.link:hover{text-decoration:underline}
.toolbar{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.empty{padding:32px 16px;text-align:center;color:var(--muted);font-size:13px}
.prog-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
.prog-card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px}
.prog-card.running{border-color:#2d5a4a}
.prog-card-head{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}
.prog-card-title{font-weight:600;font-size:14px;word-break:break-all}
.prog-card-sub{font-size:11px;color:var(--muted);margin-top:-4px;word-break:break-all}
.prog-card-meta{font-size:11px;color:var(--muted);line-height:1.6}
.fail-text{color:#ffb4b4}.detail-text{color:#ffd28a}
.prog-card-path{font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--blue);word-break:break-all;line-height:1.4}
.prog-card-web{margin-top:-4px;font-size:12px}
.prog-card-runtime{font-size:11px;color:var(--muted);display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.prog-card-runtime.tree{color:var(--text)}
.prog-card-load{font-size:10px;color:#aab2c2;line-height:1.5;word-break:break-word}
.runtime-label{font-weight:600;color:#d7dce8}
.prog-card-run-cmd{font-family:ui-monospace,Menlo,monospace;font-size:10px;color:#aab2c2;word-break:break-all;line-height:1.35;max-height:2.7em;overflow:hidden;cursor:pointer}
.metric{font-variant-numeric:tabular-nums}
.disk-metric{display:inline-block;min-width:5ch;text-align:right;font-variant-numeric:tabular-nums}
.prog-card-cmd{font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--muted);word-break:break-all;line-height:1.4;max-height:2.8em;overflow:hidden;cursor:pointer}
.prog-card-cmd.expanded{max-height:none}
.vg-status{display:flex;align-items:center;gap:4px;font-size:12px;min-width:0;height:32px;white-space:nowrap;overflow:hidden}
.vg-status button[role=switch]{flex:none;width:99px;padding:4px 6px}
.vg-status button[aria-checked=true]{border-color:#33785e;color:var(--green)}
.prog-card-actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:auto}
.prog-card-actions .main-btn{flex:1;min-width:72px}
.modal-mask{position:fixed;inset:0;background:rgba(0,0,0,.55);display:none;align-items:center;justify-content:center;z-index:100;padding:20px}
.modal-mask.open{display:flex}
.modal{background:#171b25;border:1px solid #303749;border-radius:12px;padding:20px;width:100%;max-width:560px;box-shadow:0 24px 80px rgba(0,0,0,.45)}
.modal h3{margin:0 0 14px;font-size:15px}
.modal label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px}
.modal input,.modal select,.modal textarea{width:100%;background:#10141d;border:1px solid #303749;color:var(--text);border-radius:6px;padding:8px 10px;font-size:13px;font-family:inherit}
.modal textarea{min-height:74px;resize:vertical;line-height:1.45}
.modal-foot{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
.dialog-body{color:#c9ced8;font-size:13px;line-height:1.65;white-space:pre-wrap}
.dialog-field{margin-top:12px}
.dialog-pre{background:#10141d;border:1px solid #303749;border-radius:8px;padding:10px;max-height:320px;overflow:auto;color:#c9ced8;font:11px/1.45 ui-monospace,Menlo,monospace;white-space:pre-wrap}
.toast{position:fixed;bottom:20px;right:20px;background:#1e3a5f;border:1px solid #2d5a8a;color:#cfe4ff;padding:10px 14px;border-radius:8px;font-size:13px;opacity:0;transform:translateY(8px);transition:.25s;pointer-events:none;z-index:200}
.toast.show{opacity:1;transform:translateY(0)}
</style>
</head>
<body>
<header>
  <h1>Agent 进程控制台</h1>
  <span class="muted" id="hostLabel">端口 __PORT__ · PID __SELF_PID__</span>
  <span class="muted" id="refreshHint">自动刷新 5s</span>
  <label class="scope-toggle" title="默认只显示当前工作区的 Python/Node 程序">
    <input type="checkbox" id="scopeAllToggle"/> 显示全部
  </label>
  <button onclick="showAutostart()">开机启动</button>
  <button onclick="showAutostartLogs()">开机日志</button>
  <button onclick="refreshAll()">刷新</button>
  <button class="primary" onclick="restartSelf()" title="__VENV_PY__">重启控制台</button>
  <button class="ghost" onclick="logout()">退出</button>
</header>
<nav class="tabs" role="tablist">
  <button class="tab-btn active" data-tab="programs" role="tab">快捷启动 <span class="badge" id="badgePrograms">—</span></button>
  <button class="tab-btn" data-tab="web" role="tab">Web 服务 <span class="badge" id="badgeWeb">—</span></button>
  <button class="tab-btn" data-tab="processes" role="tab">进程 <span class="badge" id="badgeProc">—</span></button>
  <button class="tab-btn" data-tab="storage" role="tab">本机磁盘</button>
  <button class="tab-btn" data-tab="ports" role="tab">端口 <span class="badge" id="badgePort">—</span></button>
</nav>
<main>
  <section class="tab-panel active" id="panel-programs" data-tab="programs">
    <div class="panel-head">
      <h2>快捷启动</h2>
      <div class="toolbar">
        <span class="muted">保存已结束程序的命令，方便一键重启</span>
        <button class="primary" onclick="showAdd()">+ 新建</button>
      </div>
    </div>
    <div class="prog-grid" id="progGrid"></div>
  </section>
  <section class="tab-panel" id="panel-web" data-tab="web">
    <div class="panel-head"><h2>本机 Web 服务</h2><span class="muted">可点击打开</span></div>
    <div class="table-wrap"><table><thead><tr>
      <th>程序</th><th>程序路径</th><th class="sortable" data-sort="folder" onclick="toggleTableSort('web','folder')">上层/父<span class="sort-ind" id="webSortFolder"></span></th><th>地址</th><th>端口</th><th>状态</th><th>PID</th><th>操作</th>
    </tr></thead><tbody id="webBody"></tbody></table></div>
  </section>
  <section class="tab-panel" id="panel-processes" data-tab="processes">
    <div class="panel-head"><h2>当前运行</h2><span class="muted">点击子进程数量展开或收起 · CPU 和内存按单个进程显示</span></div>
    <div class="table-wrap"><table><thead><tr>
      <th>PID</th><th>程序</th><th>程序路径</th><th class="sortable" data-sort="folder" onclick="toggleTableSort('processes','folder')">上层/父<span class="sort-ind" id="procSortFolder"></span></th><th>类型</th><th>访问</th><th>CPU</th><th>内存</th><th>启动</th><th>操作</th>
    </tr></thead><tbody id="procBody"></tbody></table></div>
  </section>
  <section class="tab-panel" id="panel-ports" data-tab="ports">
    <div class="panel-head"><h2>端口占用</h2></div>
    <div class="table-wrap"><table><thead><tr>
      <th>端口</th><th>程序</th><th class="sortable" data-sort="folder" onclick="toggleTableSort('ports','folder')">上层/父<span class="sort-ind" id="portSortFolder"></span></th><th>访问</th><th>地址</th><th>PID</th><th>操作</th>
    </tr></thead><tbody id="portBody"></tbody></table></div>
  </section>
  <section class="tab-panel" id="panel-storage" data-tab="storage">
    <div class="panel-head"><h2>当前磁盘状态</h2><span class="muted">连接变化即时记录 · 每分钟复核 · 每5分钟只读探测</span></div>
    <div id="diskSummary" class="prog-grid"></div>
    <p class="muted" id="diskCoverage"></p>
    <h3>外置盘项目占用</h3><p class="muted" id="projectStorageStatus">正在读取统计…</p>
    <div class="table-wrap"><table><thead><tr><th style="white-space:nowrap">项目</th><th style="text-align:right;white-space:nowrap">当前占用</th><th style="text-align:right;white-space:nowrap">较前一天增长</th><th>统计路径</th></tr></thead><tbody id="projectStorageRows"></tbody></table></div>
    <p class="muted" id="projectStorageCoverage"></p>
    <h3>历史事件</h3><p class="muted">历史异常不代表当前故障。“已恢复”表示异常后已有成功复核，未确认根因；无法确认恢复的保留为“待复核”。</p><div class="table-wrap"><table><thead><tr><th>时间</th><th>事件</th><th>恢复状态</th><th>说明</th></tr></thead><tbody id="diskEvents"></tbody></table></div>
  </section>
</main>
<div class="modal-mask" id="programModal" onclick="if(event.target===this)hideProgramModal()">
  <div class="modal">
    <h3 id="programModalTitle">新建快捷启动</h3>
    <label>备注名（中文，列表显示用）</label>
    <input id="fRemark" placeholder="如 文档预览"/>
    <label>程序名（技术名，可留空自动推断）</label>
    <input id="fName" placeholder="如 preview:app"/>
    <label>启动命令</label>
    <input id="fCmd" placeholder="python preview.py"/>
    <label>工作目录（留空则用 工作区根目录）</label>
    <input id="fCwd" placeholder="项目工作目录"/>
    <label>类型</label>
    <select id="fKind"><option value="python">python</option><option value="node">node</option><option value="shell">shell</option></select>
    <label>备注说明（可选）</label>
    <textarea id="fNotes" placeholder="例如启动器、依赖服务、注意事项"></textarea>
    <div class="modal-foot">
      <button onclick="hideProgramModal()">取消</button>
      <button class="primary" id="programModalSubmit" onclick="submitProgramForm()">保存</button>
    </div>
  </div>
</div>
<div class="modal-mask" id="dialogModal" onclick="if(event.target===this)resolveDialog(false)">
  <div class="modal" id="dialogBox">
    <h3 id="dialogTitle">提示</h3>
    <div class="dialog-body" id="dialogBody"></div>
    <div class="dialog-field" id="dialogField" style="display:none"></div>
    <div class="modal-foot" id="dialogFoot">
      <button id="dialogCancel" onclick="resolveDialog(false)">取消</button>
      <button class="primary" id="dialogOk" onclick="resolveDialog(true)">确定</button>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
""" + SESSION_JS + """
let activeTab = localStorage.getItem('apc_tab') || 'programs';
let scopeAll = localStorage.getItem('apc_scope_all') === '1';
const USE_PROJECT_VENV = __USE_PROJECT_VENV_JSON__;
const CURSOR_VENV = __VENV_DIR_JSON__;
let programCache = [];
let editingProgramId = null;
let dialogResolver = null;
const defaultTableSort = {key:'folder', dir:'asc'};
let tableSorts = JSON.parse(localStorage.getItem('apc_table_sorts') || 'null') || {
  web: {...defaultTableSort},
  processes: {...defaultTableSort},
  ports: {...defaultTableSort},
};
const htmlCache = {};
const statusTag = s => {
  const m = {running:'run',starting:'start',stopped:'stop',idle:'idle',failed:'fail'};
  const t = {running:'运行中',starting:'启动中',stopped:'已停止',idle:'未运行',failed:'异常退出'};
  return `<span class="tag ${m[s]||'idle'}">${t[s]||s}</span>`;
};
async function api(path, opts={}) {
  const r = await hostopsSession.send(path, {headers:{'Content-Type':'application/json'}, ...opts});
  const j = await r.json().catch(()=>({}));
  if (r.status === 401) {
    location.replace('/login');
    throw new Error(j.error || 'auth required');
  }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
function scopedPath(path){
  const scoped = path.startsWith('/api/processes') || path.startsWith('/api/ports') || path.startsWith('/api/web-services');
  if(!scoped) return path;
  return path + (path.includes('?') ? '&' : '?') + (scopeAll ? 'all=1' : 'all=0');
}
function esc(s){return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');}
function pathCell(row){
  const path = row.program_path || '';
  const short = path.split('/').slice(-2).join('/');
  return `<span class="entry-path" title="${esc(path)}">${esc(short || '—')}</span>`;
}
function folderLabel(row){
  const grand = row.folder_grand || '/';
  const parent = row.folder_parent || row.folder_name || '/';
  return `<span class="tag folder">${esc(grand)}</span>/<span class="tag folder">${esc(parent)}</span>`;
}
function envTag(e){
  if(e==='hostops_venv') return '<span class="tag venv" title="HostOps 安装目录中的专用虚拟环境">HostOps 专用 venv</span>';
  if(e==='cursor_venv') return `<span class="tag venv" title="${esc(CURSOR_VENV)}">工作区 venv</span>`;
  if(e==='project_venv') return '<span class="tag warn" title="项目自己的 Python 虚拟环境">项目 venv</span>';
  if(e==='system') return '<span class="tag fail" title="系统或独立安装的基础 Python 解释器">系统 Python</span>';
  if(e==='node') return '<span class="tag sys">node</span>';
  return e ? `<span class="tag warn">${esc(e)}</span>` : '<span class="tag warn">未知环境</span>';
}
function formatCpu(v){
  return Number.isFinite(Number(v)) ? `<span class="metric">${Number(v).toFixed(1)}%</span>` : '<span class="muted">采样中</span>';
}
function formatMem(v){
  if(!Number.isFinite(Number(v))) return '<span class="muted">-</span>';
  const mb = Number(v);
  return mb >= 1024
    ? `<span class="metric">${(mb/1024).toFixed(2)} GB</span>`
    : `<span class="metric">${mb.toFixed(1)} MB</span>`;
}
function formatTreeCpu(p){
  if(!Number.isFinite(Number(p.cpu_percent))) return '<span class="muted">采样中</span>';
  const total = Number(p.cpu_percent);
  const cores = Number.isFinite(Number(p.cpu_core_count)) ? Number(p.cpu_core_count) : total/100;
  const machine = Number.isFinite(Number(p.machine_cpu_percent)) ? Number(p.machine_cpu_percent) : null;
  const whole = machine === null ? '' : ` / 整机 ${machine.toFixed(1)}%`;
  return `<span class="metric">${total.toFixed(1)}%（${cores.toFixed(2)} 核${whole}）</span>`;
}
function needsVenvRestart(p){
  const status = effectiveStatus(p);
  const kind = (p.kind || '').toLowerCase();
  if(!USE_PROJECT_VENV || kind !== 'python') return false;
  if(status !== 'running' && status !== 'starting') return false;
  return p.python_env !== 'cursor_venv';
}
function runtimeLine(p){
  const status = effectiveStatus(p);
  if(status !== 'running' && status !== 'starting') return '';
  const env = (p.kind || '').toLowerCase() === 'node' ? 'node' : p.python_env;
  const title = p.python_env_detail ? ` title="${esc(p.python_env_detail)}"` : '';
  const processCount = Number.isFinite(Number(p.process_count)) ? Number(p.process_count) : 1;
  const childCount = Number.isFinite(Number(p.child_count)) ? Number(p.child_count) : Math.max(0, processCount-1);
  const mainLine = processCount > 1
    ? `<div class="prog-card-load">主进程 PID ${p.last_pid || '-'}：CPU ${formatCpu(p.main_cpu_percent)} · RSS ${formatMem(p.main_memory_mb)}</div>`
    : '';
  const top = Array.isArray(p.top_processes) ? p.top_processes.filter(x=>!x.is_main).slice(0,3) : [];
  const topLine = top.length
    ? `<div class="prog-card-load" title="按本次 CPU 采样排序；RSS 为各进程当前常驻内存">主要子进程：${top.map(x=>`PID ${x.pid} ${esc(x.program)} CPU ${formatCpu(x.cpu_percent)} · RSS ${formatMem(x.memory_mb)}`).join('；')}</div>`
    : '';
  return `<div class="prog-card-runtime"${title}>环境 ${envTag(env)}</div>
    <div class="prog-card-runtime tree" title="整套程序为启动器及其全部递归子进程之和；CPU 100% 表示占满一个逻辑核心，整机占比按 ${p.logical_cpu_count || '?'} 个逻辑核心换算；内存为进程树 RSS 合计">
      <span class="runtime-label">整套程序</span> CPU ${formatTreeCpu(p)} · RSS ${formatMem(p.memory_mb)} · ${processCount} 个进程（${childCount} 个子进程）
    </div>${mainLine}${topLine}`;
}
function publicUrl(url){
  if(!url) return '';
  try {
    const u = new URL(url, location.href);
    const localHosts = new Set(['127.0.0.1', 'localhost', '0.0.0.0', '[::1]', '::1']);
    let configuredHost = (PUBLIC_HOST || '').trim();
    if(configuredHost.startsWith('http://')) configuredHost = configuredHost.slice(7);
    if(configuredHost.startsWith('https://')) configuredHost = configuredHost.slice(8);
    configuredHost = configuredHost.split('/')[0].split(':')[0];
    const pageHost = configuredHost || location.hostname;
    const pageIsLocal = localHosts.has(pageHost);
    if(localHosts.has(u.hostname) && !pageIsLocal) u.hostname = pageHost;
    return u.toString();
  } catch(_e) {
    return url;
  }
}
function webLink(url, alive){
  if(!url) return '<span class="muted">-</span>';
  const href = publicUrl(url);
  const tip = alive===false ? ' title="HTTP 未响应，仍可点击尝试"' : '';
  return `<a class="link" href="${esc(href)}" target="_blank" rel="noopener"${tip}>${esc(href)}</a>`;
}
function webStatus(alive){
  if(alive===true) return '<span class="tag run">可访问</span>';
  if(alive===false) return '<span class="tag fail">未响应</span>';
  return '<span class="tag idle">-</span>';
}
function operationsLink(url, alive){
  if(!url) return '<span class="muted">-</span>';
  const localHosts = new Set(['127.0.0.1', 'localhost', '0.0.0.0', '[::1]', '::1']);
  if(!localHosts.has(location.hostname)) {
    return `<span class="muted" title="请在目标主机打开本地地址">${esc(url)} · 仅本机访问</span>`;
  }
  return `<a class="link" href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a> ${webStatus(alive)}`;
}
function operationsButton(url){
  if(!url) return '';
  const localHosts = new Set(['127.0.0.1', 'localhost', '0.0.0.0', '[::1]', '::1']);
  if(!localHosts.has(location.hostname)) return '';
  return `<a class="btn link" href="${esc(url)}" target="_blank" rel="noopener">打开运维台</a>`;
}
function loginStatus(ready){
  if(ready===true) return '<span class="tag run">登录就绪</span>';
  if(ready===false) return '<span class="tag fail">登录未就绪</span>';
  return '';
}
function rowToolbar(row){
  const pid = row.pid;
  const isSelf = row.is_self;
  const program = row.program || row.name || '';
  let html = '';
  if(row.web_url) html += `<a class="btn link" href="${esc(publicUrl(row.web_url))}" target="_blank" rel="noopener">打开</a>`;
  if(isSelf) return html + `<button type="button" class="primary" onclick="restartSelf()">重启</button>`;
  if(!pid || !row.started) return html || '<span class="muted">-</span>';
  const dp = esc(program);
  html += `<button type="button" data-action="save" data-pid="${pid}" data-started="${row.started}" data-program="${dp}">加入快捷启动</button>`;
  html += `<button type="button" data-action="restart" data-pid="${pid}" data-started="${row.started}" data-program="${dp}">重启</button>`;
  html += `<button type="button" class="danger" data-action="kill" data-pid="${pid}" data-started="${row.started}">结束</button>`;
  return html;
}
function updateTableBody(body, html){
  const next = document.createElement('tbody');
  next.innerHTML = html;
  const byKey = new Map([...body.rows].map(row=>[row.dataset.key,row]));
  const rows = [...next.rows];
  for(const [i,incoming] of rows.entries()){
    const existing = byKey.get(incoming.dataset.key);
    if(!existing || !incoming.dataset.key || existing.cells.length!==incoming.cells.length){
      body.insertBefore(incoming, body.rows[i] || null);
      continue;
    }
    for(const [j,cell] of [...incoming.cells].entries()){
      if(existing.cells[j].outerHTML!==cell.outerHTML) existing.cells[j].replaceWith(cell);
    }
    if(existing!==body.rows[i]) body.insertBefore(existing, body.rows[i] || null);
  }
  while(body.rows.length>rows.length) body.deleteRow(-1);
}
function setHtml(el, html){
  if(!el) return;
  const key = el.id || el.className;
  if(htmlCache[key] === html) return;
  const panel = el.closest('.tab-panel');
  const scrollTop = panel ? panel.scrollTop : 0;
  const expanded = [...el.querySelectorAll('.prog-card [class$="expanded"]')].map(node=>[
    node.closest('article').dataset.id,node.classList[0]
  ]);
  htmlCache[key] = html;
  if(el.id==='webBody'||el.id==='procBody') updateTableBody(el, html);
  else el.innerHTML = html;
  for(const [id,cls] of expanded){
    el.querySelector(`article[data-id="${CSS.escape(id)}"] .${CSS.escape(cls)}`)?.classList.add('expanded');
  }
  if(panel) panel.scrollTop = scrollTop;
}
function toast(msg){
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast._tm);
  toast._tm = setTimeout(()=>t.classList.remove('show'), 2200);
}
function showDialog({title='提示', body='', kind='alert', inputValue='', inputPlaceholder='', confirmText='确定', cancelText='取消', danger=false, pre=''}) {
  return new Promise(resolve => {
    dialogResolver = value => resolve(value);
    document.getElementById('dialogTitle').textContent = title;
    const bodyEl = document.getElementById('dialogBody');
    bodyEl.textContent = body;
    const field = document.getElementById('dialogField');
    field.innerHTML = '';
    field.style.display = 'none';
    if(kind === 'prompt'){
      field.style.display = 'block';
      field.innerHTML = `<input id="dialogInput" value="${esc(inputValue)}" placeholder="${esc(inputPlaceholder)}"/>`;
    } else if(pre){
      field.style.display = 'block';
      field.innerHTML = `<pre class="dialog-pre">${esc(pre)}</pre>`;
    }
    const cancel = document.getElementById('dialogCancel');
    const ok = document.getElementById('dialogOk');
    cancel.textContent = cancelText;
    ok.textContent = confirmText;
    ok.classList.toggle('danger', !!danger);
    cancel.style.display = kind === 'alert' ? 'none' : '';
    document.getElementById('dialogModal').classList.add('open');
    setTimeout(()=>document.getElementById('dialogInput')?.focus(), 30);
  });
}
function resolveDialog(ok){
  const modal = document.getElementById('dialogModal');
  const input = document.getElementById('dialogInput');
  const resolver = dialogResolver;
  dialogResolver = null;
  modal.classList.remove('open');
  if(!resolver) return;
  if(input) resolver(ok ? input.value : null);
  else resolver(!!ok);
}
const modalAlert = (body, title='提示') => showDialog({title, body, kind:'alert', confirmText:'知道了'});
const modalConfirm = (body, opts={}) => showDialog({title:opts.title||'确认操作', body, kind:'confirm', confirmText:opts.confirmText||'确定', cancelText:opts.cancelText||'取消', danger:opts.danger});
const modalPrompt = (body, opts={}) => showDialog({title:opts.title||'输入', body, kind:'prompt', inputValue:opts.value||'', inputPlaceholder:opts.placeholder||'', confirmText:opts.confirmText||'保存'});
function applyTabUI(name){
  activeTab = name;
  localStorage.setItem('apc_tab', name);
  document.querySelectorAll('.tab-btn').forEach(b=>{
    b.classList.toggle('active', b.dataset.tab === name);
  });
  document.querySelectorAll('.tab-panel').forEach(p=>{
    p.classList.toggle('active', p.dataset.tab === name);
  });
}
function switchTab(name){
  applyTabUI(name);
  refreshActiveTab(true);
}
document.querySelectorAll('.tab-btn').forEach(btn=>{
  btn.addEventListener('click', ()=>switchTab(btn.dataset.tab));
});
const scopeToggle = document.getElementById('scopeAllToggle');
scopeToggle.checked = scopeAll;
scopeToggle.addEventListener('change', async ()=>{
  scopeAll = scopeToggle.checked;
  localStorage.setItem('apc_scope_all', scopeAll ? '1' : '0');
  htmlCache.webBody = htmlCache.procBody = htmlCache.portBody = '';
  await refreshAll();
});
function folderSortKey(row){
  const grand = row.folder_grand || '/';
  const parent = row.folder_parent || row.folder_name || '/';
  return `${grand}/${parent}`.toLowerCase();
}
function sortTableRows(rows, tab){
  const sort = tableSorts[tab] || defaultTableSort;
  const mul = sort.dir === 'asc' ? 1 : -1;
  return [...rows].sort((a,b)=>{
    if(sort.key === 'folder'){
      const cmp = folderSortKey(a).localeCompare(folderSortKey(b), 'zh-CN');
      if(cmp) return cmp * mul;
      if(tab === 'processes') return ((a.pid||0) - (b.pid||0)) * mul;
      if(tab === 'ports' || tab === 'web') return ((a.port||0) - (b.port||0)) * mul;
    }
    return 0;
  });
}
function updateTableSortHeaders(){
  const map = {web:'webSortFolder', processes:'procSortFolder', ports:'portSortFolder'};
  for(const [tab, id] of Object.entries(map)){
    const ind = document.getElementById(id);
    if(!ind) continue;
    const sort = tableSorts[tab] || defaultTableSort;
    ind.textContent = sort.key === 'folder' ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : '';
  }
}
function toggleTableSort(tab, key){
  const sort = tableSorts[tab] || {...defaultTableSort};
  if(sort.key === key) sort.dir = sort.dir === 'asc' ? 'desc' : 'asc';
  else { sort.key = key; sort.dir = 'asc'; }
  tableSorts[tab] = sort;
  localStorage.setItem('apc_table_sorts', JSON.stringify(tableSorts));
  const cacheKey = tab === 'web' ? 'webBody' : tab === 'ports' ? 'portBody' : 'procBody';
  htmlCache[cacheKey] = '';
  refreshActiveTab(true);
}
function sortPrograms(rows){
  const rank = {starting:0, running:1, failed:2, stopped:3, idle:4};
  return [...rows].sort((a,b)=>{
    const ra = rank[effectiveStatus(a)] ?? 9, rb = rank[effectiveStatus(b)] ?? 9;
    if(ra !== rb) return ra - rb;
    return (b.last_run_at||'').localeCompare(a.last_run_at||'');
  });
}
function shortTime(iso){
  if(!iso) return '-';
  const d = new Date(iso);
  if(isNaN(d)) return iso;
  return d.toLocaleString('zh-CN', {month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});
}
function progDisplayName(p){
  return (p.remark || '').trim() || p.name || '?';
}
function effectiveStatus(p){
  if(p.last_status === 'starting') return 'starting';
  return p.running ? 'running' : (p.last_status || 'idle');
}
function guessProgName(cmd){
  const m = cmd.match(/([\\w./-]+:app\\b)/);
  if(m) return m[1];
  const parts = cmd.trim().split(/\\s+/);
  for(const p of parts){
    if(/\\.(py|js|ts|mjs|sh)$/i.test(p)) return p.split('/').pop();
  }
  return parts[parts.length-1] || 'program';
}
function progPrimaryAction(p){
  const status = effectiveStatus(p);
  if(status === 'running' || status === 'starting') {
    const label = needsVenvRestart(p) ? '用 venv 重启' : '重启';
    return `<button class="primary main-btn" onclick="act('restart','${p.id}')">${label}</button>`;
  }
  return `<button class="primary main-btn" onclick="act('start','${p.id}')">启动</button>`;
}
async function refreshPrograms(){
  const rows = sortPrograms(await api('/api/programs'));
  programCache = rows;
  document.getElementById('badgePrograms').textContent = rows.length;
  const running = rows.filter(p=>effectiveStatus(p)==='running').length;
  const html = rows.length ? rows.map(p=>{
    const status = effectiveStatus(p);
    const exitInfo = p.last_exit_code!=null && status!=='running' ? ` · exit ${p.last_exit_code}` : '';
    const pidInfo = p.last_pid ? `PID ${p.last_pid}` : (status === 'running' ? '运行中' : '未在运行');
    const pathInfo = p.program_path ? esc(p.program_path) : esc(p.workdir || p.cwd || '-');
    const cwdInfo = (p.workdir || p.cwd) && p.program_path && (p.workdir || p.cwd) !== p.program_path
      ? `<br>工作目录 ${esc(p.workdir || p.cwd)}` : '';
    const title = esc(progDisplayName(p));
    const subName = p.remark ? `<div class="prog-card-sub">${esc(p.name)}</div>` : '';
    const folderTag = folderLabel(p) + ' ';
    const webLine = p.web_url
      ? `<div class="prog-card-web"><span class="muted">${p.operations_url?'用户门户':'Web'}</span> ${webLink(p.web_url, p.web_alive)} ${webStatus(p.web_alive)} ${loginStatus(p.login_ready)}</div>` : '';
    const operationsLine = p.operations_url
      ? `<div class="prog-card-web"><span class="muted">前端实例运维台</span> ${operationsLink(p.operations_url, p.operations_alive)}</div>` : '';
    const openHref = p.web_url ? publicUrl(p.web_url) : '';
    const launcherInfo = p.launcher_path ? `<br>启动器 ${esc(p.launcher_path)}` : '';
    const errInfo = p.last_error && status==='failed' ? `<br><span class="fail-text" title="${esc(p.last_error)}">${esc(p.last_error)}</span>` : '';
    const detailInfo = p.status_detail ? `<br><span class="detail-text" title="${esc(p.status_detail)}">${esc(p.status_detail)}</span>` : '';
    const runningCommand = p.running && p.runtime_cmdline && p.runtime_cmdline !== p.command
      ? `<div class="prog-card-run-cmd" title="当前运行命令，点击展开/收起" onclick="this.classList.toggle('expanded')">运行命令 ${esc(p.runtime_cmdline)}</div>` : '';
    return `<article data-id="${esc(p.id)}" class="prog-card ${status==='running'?'running':''}">
      <div class="prog-card-head">
        <div>
          <div class="prog-card-title">${folderTag}${title}</div>
          ${subName}
        </div>
        ${statusTag(status)}
      </div>
      <div class="prog-card-path" title="本机路径">${pathInfo}</div>
      ${p.keep_running !== undefined ? `<div class="vg-status"><button role="switch" aria-checked="${p.keep_running}" title="开启会启动或接管此项目；关闭只解除托管" onclick="toggleKeepRunning(this)">持续运行 · ${p.keep_running?'开':'关'}</button>${p.keep_running_error?` <span class="fail-text" title="${esc(p.keep_running_error)}">等待重试</span>`:''}</div>` : ''}
      ${webLine}
      ${operationsLine}
      ${runtimeLine(p)}
      ${runningCommand}
      <div class="prog-card-cmd" title="保存的启动命令，点击展开/收起" onclick="this.classList.toggle('expanded')">${esc(p.command)}</div>
      <div class="prog-card-meta">${pidInfo}${exitInfo}${cwdInfo}${launcherInfo}${errInfo}${detailInfo}<br>上次启动 ${shortTime(p.last_run_at)} · 停止 ${shortTime(p.last_stop_at)}</div>
      <div class="prog-card-actions">
        ${p.web_url?`<a class="btn link" href="${esc(openHref)}" target="_blank" rel="noopener">${p.operations_url?'打开门户':'打开 Web'}</a>`:''}
        ${operationsButton(p.operations_url)}
        ${progPrimaryAction(p)}
        ${(status==='running' || status==='starting')?`<button onclick="act('stop','${p.id}')">停止</button>`:''}
        <button type="button" data-action="edit" data-id="${p.id}">编辑</button>
        <button class="ghost" onclick="delProg('${p.id}')" title="只删除快捷启动记录，不结束进程">删除记录</button>
      </div>
    </article>`;
  }).join('') : `<div class="empty" style="grid-column:1/-1">暂无保存的程序<br><br>在任意列表点「加入快捷启动」，或点右上角「+ 新建」</div>`;
  const grid = document.getElementById('progGrid');
  if(globalThis.hostopsRender) globalThis.hostopsRender(grid, html, setHtml);
  else setHtml(grid, html);
}
async function refreshWebServices(){
  const rows = sortTableRows(await api(scopedPath('/api/web-services')), 'web');
  document.getElementById('badgeWeb').textContent = rows.length;
  updateTableSortHeaders();
  const html = rows.map(w=>`
    <tr data-key="${esc(String(w.pid))}:${esc(w.address)}:${Number(w.port)}">
      <td class="prog-name">${esc(w.program||w.name||'-')}</td>
      <td>${pathCell(w)}</td>
      <td>${folderLabel(w)}</td>
      <td>${webLink(w.web_url, w.web_alive)}</td>
      <td><b>${w.port}</b></td>
      <td>${webStatus(w.web_alive)}</td>
      <td>${w.pid||'-'}</td>
      <td class="toolbar">${rowToolbar(w)}</td>
    </tr>`).join('') || '<tr><td colspan="8" class="empty">暂无 Web 服务</td></tr>';
  setHtml(document.getElementById('webBody'), html);
}
const expandedProcesses = new Set();
const processKey = p => `${Number(p.pid)}:${Number(p.started)}`;
let processSnapshot = [];
function renderProcesses(){
  const rows = sortTableRows(processSnapshot, 'processes');
  const byPid = new Map(rows.map(p=>[p.pid, p]));
  const children = new Map();
  const roots = [];
  for(const p of rows){
    const parent = byPid.get(p.ppid);
    if(!parent || parent===p || parent.started>p.started || p.is_self){
      roots.push(p);
      continue;
    }
    if(!children.has(parent.pid)) children.set(parent.pid, []);
    children.get(parent.pid).push(p);
  }
  const live = new Set(rows.map(processKey));
  for(const key of expandedProcesses) if(!live.has(key)) expandedProcesses.delete(key);
  const visible = [];
  function visit(p,depth){
    const key = processKey(p);
    const group = children.get(p.pid) || [];
    const open = expandedProcesses.has(key);
    visible.push({p,key,depth,count:group.length,open});
    if(open) for(const child of group) visit(child,depth+1);
  }
  for(const root of roots) visit(root,0);
  const badge = document.getElementById('badgeProc');
  badge.textContent = visible.length;
  badge.title = `当前显示 ${visible.length} 行，共 ${rows.length} 个进程`;
  updateTableSortHeaders();
  const html = visible.map(({p,key,depth,count,open})=>`
    <tr data-key="${key}">
      <td>${p.pid}</td>
      <td class="prog-name" title="${esc(p.cmdline_raw||p.cmdline)}">
        <span class="process-name" style="padding-left:${Math.min(depth,3)*9}px">
          ${depth ? `<span class="process-branch" title="父进程 PID ${Number(p.ppid)}">↳</span>` : ''}
          <span class="process-script">${esc(p.display_name||p.program)}</span>
          ${p.is_collector ? '<span class="tag process-role" title="collect">采集器</span>' : ''}
          ${count ? `<button type="button" class="process-toggle" data-process-key="${key}" aria-expanded="${open}" title="${open?'收起':'展开'} PID ${p.pid} 的直接子进程"><strong>${count}</strong> 子进程</button>` : ''}
        </span>
      </td>
      <td>${pathCell(p)}</td>
      <td>${folderLabel(p)}</td>
      <td>${esc(p.kind)} ${envTag(p.python_env)}</td>
      <td>${webLink(p.web_url)}</td>
      <td>${formatCpu(p.cpu_percent)}</td>
      <td>${formatMem(p.memory_mb)}</td>
      <td>${shortTime(p.create_time)}</td>
      <td class="toolbar">${rowToolbar(p)}</td>
    </tr>`).join('') || '<tr><td colspan="10" class="empty">无运行中的 Python/Node 进程</td></tr>';
  setHtml(document.getElementById('procBody'), html);
}
// layout-ok: 用户主动展开或收起，仅重绘当前快照，不发送进程控制请求。
document.getElementById('procBody').addEventListener('click', event=>{
  const button = event.target.closest('button[data-process-key]');
  if(!button) return;
  const key = button.dataset.processKey;
  if(!expandedProcesses.delete(key)) expandedProcesses.add(key);
  renderProcesses();
  document.querySelector(`button[data-process-key="${key}"]`)?.focus({preventScroll:true});
});
async function refreshProcesses(){
  processSnapshot = await api(scopedPath('/api/processes'));
  renderProcesses();
}
async function refreshPorts(){
  const rows = sortTableRows(await api(scopedPath('/api/ports')), 'ports');
  document.getElementById('badgePort').textContent = rows.length;
  updateTableSortHeaders();
  const html = rows.map(p=>`
    <tr>
      <td><b>${p.port}</b></td>
      <td class="prog-name">${esc(p.program||p.name||'-')}</td>
      <td>${folderLabel(p)}</td>
      <td>${webLink(p.web_url, p.web_alive)}</td>
      <td>${esc(p.address)}</td>
      <td>${p.pid||'-'}</td>
      <td class="toolbar">${rowToolbar(p)}</td>
    </tr>`).join('') || '<tr><td colspan="7" class="empty">无监听端口</td></tr>';
  setHtml(document.getElementById('portBody'), html);
}
async function refreshStorage(){
  try {
    const d = await api('/api/local-disks');
    const names = {online:'已挂载',unmounted:'卷未挂载',missing:'未发现目标卷',unknown:'状态未知',starting:'正在检查',unsupported:'当前系统不支持'};
    const reads = {ok:'可读取',error:'读取异常',timeout:'读取超时',empty:'探测文件为空',offline:'卷离线',permission_required:'等候系统授权（连接监控正常）',not_checked:'等待探测'};
    const listeners = {running:'事件监听正常',starting:'监听启动中',unavailable:'监听不可用，仅定期检查',unsupported:'不支持'};
    const gib = v => typeof v === 'number' ? (v/1073741824).toFixed(1)+' GiB' : '—';
    const stamp = v => v ? new Date(v).toLocaleString() : '—';
    const color = d.status==='online' && ['ok','permission_required'].includes(d.read_status) ? 'run' : 'fail';
    setHtml(document.getElementById('diskSummary'), `<div class="prog-card"><div class="prog-card-head"><b>${esc(d.name)}</b><span class="tag ${color}">${d.status==='online' && d.read_status==='ok' ? '当前读取正常' : esc(names[d.status]||d.status)}</span></div><div class="prog-card-path">${esc(d.mount||'目标卷当前未挂载')}</div><div class="prog-card-meta">可用 / 总容量 <span class="disk-metric">${gib(d.free_bytes)} / ${gib(d.total_bytes)}</span><br>读取：${esc(reads[d.read_status]||'未知')} · 最近探测 ${esc(stamp(d.read_checked_at))}<br>最近复核：${esc(stamp(d.checked_at))}<br>${esc(listeners[d.event_listener]||'监听状态未知')}</div></div><div class="prog-card"><b>观察与限制</b><div class="prog-card-meta">本次运行观察到离线：<span class="disk-metric">${d.disconnect_count||0}</span> 次<br>最近可用：${esc(stamp(d.last_good))}<br>${esc(d.temperature_detail)}<br>${esc(d.error||d.read_detail||'不自动重挂载或修复磁盘')}</div></div>`);
    document.getElementById('diskCoverage').textContent = d.coverage+'；掉盘或持续读取异常通知一次，实际读取恢复后再通知一次。正常弹出与意外断连需要结合事件判断。容量为最近一次读取时的数据。';
    const usage = d.project_storage || {};
    const usageNames = {ok:'统计完成',partial:'部分目录统计失败，失败项不计为零',scanning:'后台统计中，暂显示上次结果',stale:'上次统计，等待复核',unavailable:'统计暂不可用，以下为上次结果',not_scanned:'等待建立基线'};
    document.getElementById('projectStorageStatus').textContent = (usageNames[usage.status]||'等待统计')+' · 最近统计 '+stamp(usage.checked_at)+(usage.comparison_date ? ' · 对比 '+usage.comparison_date+' 最后成功记录' : ' · 尚无前一天记录，首次建立基线')+(usage.error ? ' · '+usage.error : '');
    const size = n => typeof n === 'number' ? (n/1073741824).toFixed(2)+' GiB' : '—';
    const growth = n => typeof n !== 'number' ? '—（无可比数据）' : (n>0?'+':n<0?'−':'')+(Math.abs(n)/1048576).toFixed(1)+' MiB';
    setHtml(document.getElementById('projectStorageRows'), (usage.projects||[]).map(p=>`<tr><td>${esc(p.name)}${p.status==='error'?'<br><small>统计失败：'+esc(p.error)+'</small>':''}</td><td style="text-align:right"><span class="disk-metric" style="white-space:nowrap">${size(p.bytes)}</span></td><td style="text-align:right"><span class="disk-metric" style="white-space:nowrap">${esc(growth(p.daily_growth_bytes))}</span></td><td style="overflow-wrap:anywhere;min-width:180px">${(p.paths||[]).map(esc).join('<br>')}</td></tr>`).join('')||'<tr><td colspan="4" class="empty">尚无统计结果</td></tr>');
    document.getElementById('projectStorageCoverage').textContent = (usage.coverage||'')+' 每30分钟后台更新，页面刷新不会触发扫描。';
    const labels = {monitor_started:'监控启动',appeared:'发现卷',disappeared:'卷消失',unmount_requested:'卸载请求',offline:'离线',recovered:'恢复挂载',sleep:'系统睡眠',wake:'系统唤醒',read_failed:'读取异常',read_recovered:'读取恢复',query_failed:'查询异常',watcher_unavailable:'监听异常'};
    setHtml(document.getElementById('diskEvents'), (d.events||[]).map(e=>`<tr><td style="white-space:nowrap">${esc(stamp(e.at))}</td><td><span class="tag ${e.resolution==='recovered'?'idle':e.severity==='warning'?'fail':'idle'}">${esc(labels[e.kind]||e.kind)}</span></td><td>${e.resolution==='recovered' ? '<span class="tag run">已恢复</span><br><small>成功复核：'+esc(stamp(e.recovered_at))+'</small>' : e.resolution==='unconfirmed' ? '<span class="tag idle">待复核</span>' : '—'}</td><td>${esc(e.message)}${e.sleep_context?' · 最近电源事件：'+esc(e.sleep_context.kind)+' '+esc(stamp(e.sleep_context.at)):''}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">尚无连接事件</td></tr>');
  } catch(e) { document.getElementById('diskCoverage').textContent = '磁盘状态暂不可用：'+e.message; }
}
const tabRefreshers = {
  storage: refreshStorage,
  programs: refreshPrograms,
  web: refreshWebServices,
  processes: refreshProcesses,
  ports: refreshPorts,
};
const pendingTabs = new Map();
const repeatTabs = new Set();
async function refreshActiveTab(force=false){
  if(document.hidden) return;
  const tab = activeTab;
  if(pendingTabs.has(tab)){
    if(force) repeatTabs.add(tab);
    return;
  }
  const task = tabRefreshers[tab]();
  pendingTabs.set(tab, task);
  try {await task;} catch(e){if(activeTab===tab) toast(e.message);}
  finally {
    pendingTabs.delete(tab);
    if(repeatTabs.delete(tab) && activeTab===tab) refreshActiveTab();
  }
}
function refreshAll(){return refreshActiveTab(true);}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refreshActiveTab(true);});
async function toggleKeepRunning(button){
  button.disabled = true;
  try {
    const enabled = button.getAttribute('aria-checked') !== 'true';
    const id = button.closest('article').dataset.id;
    await api(`/api/programs/${encodeURIComponent(id)}/keep-running`, {method:'POST',body:JSON.stringify({enabled})});
    toast(enabled ? '已启用持续运行' : '已关闭持续运行');
  } catch(e){ toast(e.message); }
  finally {button.disabled=false; await refreshActiveTab(true);}
}
async function act(action, id){
  try {
    if(action === 'restart') toast('正在停止并等待端口释放…');
    if(action === 'start') toast('正在启动，等待主 Web 服务就绪…');
    await api(`/api/programs/${id}/${action}`, {method:'POST'});
    htmlCache.progGrid = '';
    await refreshAll();
    if(action === 'restart') toast('重启已提交，查看卡片状态');
    if(action === 'start') toast('启动已提交，查看卡片状态');
  } catch(e){ await modalAlert(e.message, '操作失败'); }
}
async function delProg(id){
  const ok = await modalConfirm('只删除快捷启动记录，不会结束正在运行的程序。', {title:'删除快捷启动', confirmText:'删除记录', danger:true});
  if(!ok) return;
  try {
    await api(`/api/programs/${id}`, {method:'DELETE'});
    htmlCache.progGrid = '';
    await refreshPrograms();
    toast('已删除');
  } catch(e){ await modalAlert(e.message, '删除失败'); }
}
async function killPid(pid, started){
  const ok = await modalConfirm(`结束 PID ${pid}？`, {title:'结束进程', confirmText:'结束', danger:true});
  if(!ok) return;
  try {
    await api(`/api/kill/${pid}?force=1`, {method:'POST', body:JSON.stringify({started})});
    htmlCache.webBody = htmlCache.procBody = htmlCache.portBody = '';
    await refreshActiveTab(true);
    if(activeTab !== 'processes') await refreshProcesses();
    if(activeTab !== 'ports') await refreshPorts();
    if(activeTab !== 'web') await refreshWebServices();
    toast('进程已结束');
  } catch(e){ await modalAlert(e.message, '结束失败'); }
}
const VENV_PY = '__VENV_PY__';
const PUBLIC_HOST = __PUBLIC_HOST_JSON__;
function updateHostLabel(){
  const el = document.getElementById('hostLabel');
  if(!el) return;
  const host = (PUBLIC_HOST || '').trim();
  el.textContent = host ? `公网 ${host}:__PORT__ · PID __SELF_PID__` : `本机端口 __PORT__ · PID __SELF_PID__`;
}
async function logout(){
  try {
    await api('/api/logout', {method:'POST'});
    await hostopsSession.clear();
    location.replace('/login');
  } catch(error) { toast('退出未完成，请重试：'+error.message); }
}
function autostartText(s){
  if(!s.supported) return '当前平台不支持 launchd 开机启动。';
  const main = s.main || {};
  const wd = s.watchdog || {};
  return [
    `主服务：${main.loaded ? main.state : '未安装'}${main.pid ? ` · PID ${main.pid}` : ''}`,
    `探活：${wd.loaded ? wd.state : '未安装'}${wd.runs!=null ? ` · runs ${wd.runs}` : ''}`,
    '',
    `主 plist：${s.installed_files?.main_plist || '-'}`,
    `探活 plist：${s.installed_files?.watchdog_plist || '-'}`,
    `stdout：${s.logs?.stdout || '-'}`,
    `stderr：${s.logs?.stderr || '-'}`,
    `探活日志：${s.logs?.ensure || '-'}`,
  ].join('\\n');
}
async function showAutostart(){
  try {
    const s = await api('/api/autostart');
    const installed = !!(s.main && s.main.loaded);
    const ok = await showDialog({
      title:'开机启动',
      body:autostartText(s),
      kind:'confirm',
      confirmText:installed ? '卸载开机启动' : '安装开机启动',
      cancelText:'关闭',
      danger:installed,
    });
    if(!ok) return;
    const msg = installed
      ? '卸载 LaunchAgent？这可能会结束当前由 launchd 托管的控制台；页面会自动尝试重连。'
      : '安装 LaunchAgent？安装脚本会重启控制台并由 launchd 托管。';
    const yes = await modalConfirm(msg, {title:installed?'卸载开机启动':'安装开机启动', confirmText:installed?'卸载':'安装', danger:installed});
    if(!yes) return;
    await api(installed ? '/api/autostart/uninstall' : '/api/autostart/install', {method:'POST'});
    document.body.innerHTML = '<div style="padding:48px 24px;text-align:center;color:#8b90a0;font:14px sans-serif">正在处理开机启动…<br><br><span style="font-size:12px">控制台可能会短暂重启，请稍候刷新</span></div>';
    setTimeout(()=>location.replace('/?t='+Date.now()), 5000);
  } catch(e){ await modalAlert(e.message, '开机启动操作失败'); }
}
async function showAutostartLogs(){
  try {
    const logs = await api('/api/autostart/logs');
    const text = Object.entries(logs).map(([k,v])=>`[${k}]\\n${v || '(empty)'}`).join('\\n\\n');
    await showDialog({title:'开机启动日志', body:'最近日志', kind:'alert', pre:text, confirmText:'关闭'});
  } catch(e){ await modalAlert(e.message, '读取日志失败'); }
}
async function restartSelf(){
  const ok = await modalConfirm(`重启本控制台并加载最新代码？\n解释器：${VENV_PY}\n已安装 launchd 时会交给 launchd 拉起，避免重复占用 8765。\n约 2-3 秒后自动刷新`, {title:'重启控制台', confirmText:'重启'});
  if(!ok) return;
  try {
    await api('/api/restart-self', {method:'POST'});
    document.body.innerHTML =
      '<div style="padding:48px 24px;text-align:center;color:#8b90a0;font:14px sans-serif">正在重启控制台…<br><br><span style="font-size:12px">旧进程结束后将自动打开新页面</span></div>';
    let n = 0;
    const timer = setInterval(async ()=>{
      n += 1;
      try {
        const r = await hostopsSession.send('/?t='+Date.now(), {cache:'no-store'});
        if(r.ok){
          const html = await r.text();
          if(html.includes('tab-btn')){
            clearInterval(timer);
            location.replace('/?t='+Date.now());
          }
        }
      } catch(_e){}
      if(n >= 40){ clearInterval(timer); location.replace('/?t='+Date.now()); }
    }, 800);
  } catch(e){ await modalAlert(e.message, '重启失败'); }
}
function showAdd(){
  editingProgramId = null;
  document.getElementById('programModalTitle').textContent = '新建快捷启动';
  document.getElementById('programModalSubmit').textContent = '保存';
  ['fRemark','fName','fCmd','fCwd','fNotes'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('fKind').value = 'python';
  document.getElementById('programModal').classList.add('open');
  document.getElementById('fRemark').focus();
}
function showEditProgram(id){
  const p = programCache.find(x=>x.id === id);
  if(!p) return modalAlert('未找到这条快捷启动记录，请刷新后再试。', '无法编辑');
  editingProgramId = id;
  document.getElementById('programModalTitle').textContent = '编辑快捷启动';
  document.getElementById('programModalSubmit').textContent = '保存修改';
  document.getElementById('fRemark').value = p.remark || '';
  document.getElementById('fName').value = p.name || '';
  document.getElementById('fCmd').value = p.command || '';
  document.getElementById('fCwd').value = p.cwd || '';
  document.getElementById('fKind').value = p.kind || 'python';
  document.getElementById('fNotes').value = p.notes || '';
  document.getElementById('programModal').classList.add('open');
  document.getElementById('fRemark').focus();
}
function hideProgramModal(){ document.getElementById('programModal').classList.remove('open'); }
async function submitProgramForm(){
  const remark = document.getElementById('fRemark').value.trim();
  const cmd = document.getElementById('fCmd').value.trim();
  let name = document.getElementById('fName').value.trim();
  if(!cmd){ await modalAlert('请填写启动命令'); return; }
  if(!remark && !name){ await modalAlert('请至少填写备注名或程序名'); return; }
  if(!name) name = guessProgName(cmd);
  const body = {
    remark,
    name,
    command: cmd,
    cwd: document.getElementById('fCwd').value.trim(),
    kind: document.getElementById('fKind').value,
    notes: document.getElementById('fNotes').value.trim(),
  };
  try {
    const path = editingProgramId ? `/api/programs/${editingProgramId}` : '/api/programs';
    const method = editingProgramId ? 'PUT' : 'POST';
    await api(path, {method, body: JSON.stringify(body)});
    hideProgramModal();
    htmlCache.progGrid = '';
    await refreshPrograms();
    switchTab('programs');
    toast(editingProgramId ? '快捷启动已更新' : '已保存到快捷启动');
  } catch(e){ await modalAlert(e.message, '保存失败'); }
}
async function editRemark(id, current, tech){
  const v = await modalPrompt(`程序：${tech||''}`, {title:'修改备注名', value:current || '', placeholder:'备注名（中文）'});
  if(v===null) return;
  await api(`/api/programs/${id}`, {method:'PUT', body: JSON.stringify({remark: v.trim()})});
  htmlCache.progGrid = '';
  await refreshPrograms();
  toast(v.trim() ? '备注已更新' : '备注已清除');
}
async function saveToQuick(pid, program, started){
  const remark = await modalPrompt('给这条快捷启动起一个容易识别的备注名。', {title:'加入快捷启动', placeholder:'备注名（中文，可留空）'});
  if(remark===null) return;
  try {
    toast('正在加入快捷启动…');
    const body = {pid: Number(pid), started, remark: remark.trim()};
    if(program) body.name = program;
    const res = await api('/api/import-running', {method:'POST', body: JSON.stringify(body)});
    htmlCache.progGrid = '';
    await refreshPrograms();
    const label = progDisplayName(res);
    toast(res.notes === '从运行中导入' ? `已加入：${label}` : `已关联：${label}`);
  } catch(e){ await modalAlert(e.message, '加入失败'); }
}
async function restartPid(pid, program, started){
  const label = program || `PID ${pid}`;
  const ok = await modalConfirm(`重启 ${label}？\n先结束进程，确认退出后等待 2 秒再用 venv 启动`, {title:'重启运行中程序', confirmText:'重启'});
  if(!ok) return;
  toast('正在结束进程，确认退出后等待 2 秒…');
  try {
    const res = await api(`/api/restart/${pid}`, {method:'POST', body:JSON.stringify({started})});
    htmlCache.webBody = htmlCache.procBody = htmlCache.portBody = '';
    await refreshAll();
    toast(`重启完成 → PID ${res.new_pid}`);
  } catch(e){ await modalAlert(e.message, '重启失败'); }
}
document.addEventListener('click', async e => {
  const btn = e.target.closest('button[data-action]');
  if(!btn) return;
  const action = btn.dataset.action;
  const pid = parseInt(btn.dataset.pid, 10);
  const program = btn.dataset.program || '';
  const started = Number(btn.dataset.started);
  if(action === 'save') await saveToQuick(pid, program, started);
  else if(action === 'restart') await restartPid(pid, program, started);
  else if(action === 'kill') await killPid(pid, started);
  else if(action === 'edit') await showEditProgram(btn.dataset.id);
});
updateHostLabel();
applyTabUI(activeTab);
refreshAll();
(globalThis.hostopsPoll || setInterval)(()=>refreshActiveTab(), 5000);
</script>
</body>
</html>"""


# 通用项目由已登录自启的控制台巡检，继续使用项目自己的启动入口。
# retry 保存下次可尝试的单调时钟时间和退避秒数，所有读写均在 _lock 下。
_keep_retry: dict[str, tuple[float, int]] = {}


def _detach_policy(prog, data):
    _keep_retry.pop(prog["id"], None)
    if prog.pop("keep_running", False):
        prog.pop("keep_running_error", None)
        _save_data(data)


def _ensure_policy_process(prog):
    if _reconcile_program_running(prog):
        return
    if prog.get("identity_conflict"):
        raise ValueError(prog["identity_conflict"])
    _start_program(prog)


def _supervise_once():
    with _lock:
        # 备份只供交互恢复，不能据过期的开关自动运行程序。
        data = _load_data(allow_backup=False)
        for prog in data["programs"]:
            if prog.get("keep_running") is not True:
                continue
            if _program_is_console(prog):
                continue
            key = prog["id"]
            now = time.monotonic()
            due, delay = _keep_retry.get(key, (0, 0))
            if now < due:
                continue
            saved = prog.get("process_instance") or {}
            pid = prog.get("last_pid")
            if pid and saved.get("pid") == pid and _owned_process(prog, pid):
                if now - due > 60:
                    _keep_retry.pop(key, None)
                continue
            delay = min(300, max(5, 2 * delay))
            _keep_retry[key] = (now + delay, delay)
            try:
                _ensure_policy_process(prog)
                prog.pop("keep_running_error", None)
            except Exception as exc:
                if prog.get("keep_running_error") == str(exc):
                    continue
                prog["keep_running_error"] = str(exc)
            _save_data(data)


def _supervise_programs():
    while True:
        try:
            _supervise_once()
        except Exception:
            logging.exception("持续运行巡检失败")
        time.sleep(5)


def _repair_storage_once() -> None:
    with _lock:
        data = _load_data()
        if _repair_program_records(data):
            _save_data(data)


def _load_local_profile():
    # The installer supplies a pinned, operator-owned file outside the release.
    # Run before opening the listening socket or starting any supervision.
    import hashlib
    profile = os.environ.get("HOSTOPS_LOCAL_PROFILE")
    if profile:
        path = Path(profile)
        info = path.stat()
        if not path.is_absolute() or path.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("本机扩展的路径、所有者或权限无效")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != os.environ.get("HOSTOPS_PROFILE_SHA256"):
            raise ValueError("本机扩展校验失败")
        exec(compile(data, str(path), "exec"), globals())


_load_local_profile()


if __name__ == "__main__":
    import flask.cli

    if sys.argv[1:] in (["--rotate-login"], ["--set-login"]):
        password = None
        if sys.argv[1] == "--set-login":
            from getpass import getpass

            if not console_auth.allow_local_password:
                sys.exit("自选口令仅支持 Mac 本机回环地址 127.0.0.1 或 ::1")
            if not sys.stdin.isatty():
                sys.exit("请从交互终端设置登录口令")
            password = getpass("新登录口令：")
            if password != getpass("再次输入新口令："):
                sys.exit("两次输入不同，保留现有口令")
        try:
            console_auth.provision(rotate=True, password=password)
        except (OSError, ValueError) as exc:
            sys.exit(str(exc))
        print("已更换本机登录口令，现有会话失效。口令位置：", console_auth.password_path)
        sys.exit(0)
    if sys.argv[1:]:
        sys.exit("用法：agent_process_console.py [--rotate-login | --set-login]")
    console_auth.provision(first_login=bool(os.environ.get("HOSTOPS_RELEASE")))
    _cleanup_console_logs(force=True)
    _repair_storage_once()
    if SYS_NAME == "Darwin" and HOST in {"127.0.0.1", "localhost", "::1"}:
        _disk_monitor.start()
    flask.cli.show_server_banner = lambda *_a, **_k: None
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    from werkzeug.serving import make_server
    server = make_server(HOST, PORT, app, threaded=True)
    if SYS_NAME == "Darwin" and HOST in {"127.0.0.1", "localhost", "::1"}:
        threading.Thread(target=_supervise_programs, name="quick-start-supervisor", daemon=True).start()
    server.serve_forever()
