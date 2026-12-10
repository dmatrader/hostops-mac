#!/usr/bin/env python3
"""vpsops：可复用的单 VPS 运维管理台。

本程序只管理当前服务器 registry 已登记服务。业务服务控制、日志、doctor
和网络运维动作全部通过服务器绑定的 root 窄包装器进入；本程序不接受
unit、PID、路径或命令。服务器 ID、管理服务 ID、入口路径、端口和包装器
均由本机配置提供。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import argparse
import base64
import collections
import copy
import getpass
import hashlib
import hmac
import html
import http.cookies
import http.server
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from zoneinfo import ZoneInfo


VERSION = "1.10.0"
TRAFFIC_TIMEZONE = ZoneInfo("Asia/Shanghai")
TRAFFIC_SCHEMA = "vpsops.traffic-history.v1"
SERVICE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,125}[a-z0-9])?$")
CANDIDATE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$")
ALLOWED_ACTIONS = {"start", "stop", "restart", "enable", "disable", "retire", "resume"}
ACTION_INTENTS = {"retire": ("stop", "--retire"), "resume": ("start", "--resume")}
ALLOWED_LOG_LINES = {100, 200, 500}
RISK_CLASSES = {"readonly", "product_write", "trading_write"}
BASE_SECURITY_HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Content-Security-Policy": (
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'"
    ),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def bounded_text(value: Any, limit: int = 600) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[:limit] + "…"


def safe_frontend_url(value: Any) -> str | None:
    """只接受可安全放入服务卡片链接的绝对 HTTPS 前端入口。"""
    if not isinstance(value, str) or not value or len(value) > 500:
        return None
    if any(ord(character) < 33 or ord(character) == 127 for character in value):
        return None
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    return value


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def make_password_hash(password: str) -> str:
    if len(password) < 12:
        raise ValueError("密码至少需要 12 个字符")
    salt = secrets.token_bytes(16)
    n, r, p = 32768, 8, 1
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=64 * 1024 * 1024
    )
    return f"scrypt${n}${r}${p}${b64(salt)}${b64(derived)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n, r, p, salt, expected = encoded.split("$", 5)
        if algorithm != "scrypt":
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(b64decode(expected)),
            maxmem=64 * 1024 * 1024,
        )
        return hmac.compare_digest(actual, b64decode(expected))
    except (ValueError, TypeError):
        return False


def redact_text(text: str) -> str:
    patterns = (
        (re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic)\s+)[^\s]+"), r"\1[REDACTED]"),
        (re.compile(r"(?i)\b(cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
        (
            re.compile(
                r"(?i)\b((?:api[_-]?key|access[_-]?token|refresh[_-]?token|bot[_-]?token|"
                r"session[_-]?secret|client[_-]?secret|password|passwd|secret|token)\s*"
                r"(?:=|:)\s*)[\"']?[^,\s;\"']+"
            ),
            r"\1[REDACTED]",
        ),
        (re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b"), "[REDACTED_TELEGRAM_TOKEN]"),
    )
    result = text
    for pattern, replacement in patterns:
        result = pattern.sub(replacement, result)
    return result


def safe_service_id(value: Any) -> str:
    if not isinstance(value, str) or not SERVICE_ID_RE.fullmatch(value) or value.isdecimal():
        raise ValueError("无效服务 ID")
    return value


def safe_candidate_id(value: Any) -> str:
    if not isinstance(value, str) or not CANDIDATE_ID_RE.fullmatch(value) or value.isdecimal():
        raise ValueError("无效候选程序 ID")
    return value


def safe_base_path(value: Any) -> str:
    path = str(value or "")
    if (
        not path.startswith("/")
        or not path.endswith("/")
        or len(path) > 80
        or "//" in path
        or "?" in path
        or "#" in path
    ):
        raise ValueError("管理台 base path 必须是无查询参数的绝对路径并以 / 结尾")
    if path == "/" or any(part in {".", ".."} for part in path.split("/")):
        raise ValueError("管理台 base path 不允许根路径或路径穿越片段")
    return path


def safe_public_ip(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 45 or value != value.strip():
        raise ValueError("无效公网 IP")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("只允许精确的公网 IPv4 或 IPv6 地址") from exc
    if not address.is_global:
        raise ValueError("只允许精确的公网 IP，不能使用回环、内网、保留地址或网段")
    return str(address)


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"配置格式无效：{path}")
    return data


@dataclass(frozen=True)
class VpsOpsConfig:
    bind: str
    port: int
    base_path: str
    public_origin: str
    cookie_name: str
    session_hours: float
    wrapper_path: str
    web_dir: Path
    data_dir: Path
    private_path: Path
    login_failures: int
    login_window_seconds: int
    login_lock_seconds: int
    telegram_poll_seconds: int
    alert_interval_seconds: int
    alert_cooldown_seconds: int
    history_enabled: bool = True
    history_sample_seconds: int = 300
    history_retention_hours: int = 24
    geoip_enabled: bool = False
    geoip_database_path: Path = Path(
        "/var/lib/vpsops/data/geoip/dbip-city-lite.mmdb"
    )
    geoip_database_label: str = "DB-IP City Lite"
    geoip_city_names_path: Path = Path(
        "/var/lib/vpsops/data/geoip/geonames-city-zh.tsv"
    )
    program_id: str = "vpsops"
    management_service_id: str = "vpsops"
    server_id: str = "server"
    display_name: str = "VPS Ops"
    private_group: str = "vpsops"
    password_helper_path: str = ""

    @classmethod
    def from_files(cls, public_path: Path, private_path: Path) -> "VpsOpsConfig":
        raw = load_toml(public_path)
        server = raw.get("server", {})
        identity = raw.get("identity", {})
        control = raw.get("control", {})
        security = raw.get("security", {})
        telegram = raw.get("telegram", {})
        history = raw.get("history", {})
        geoip = raw.get("geoip", {})
        if (
            not isinstance(server, Mapping)
            or not isinstance(identity, Mapping)
            or not isinstance(control, Mapping)
        ):
            raise ValueError("server/identity/control 配置格式无效")
        bind = str(server.get("bind", "127.0.0.1"))
        port = int(server.get("port", 9010))
        base_path = str(server.get("base_path", "/hostops/"))
        origin = str(server.get("public_origin", ""))
        if not identity:
            # Early configs identified the same host in their URL prefix, origin and wrapper.
            prefix = re.fullmatch(r"/_([a-z0-9-]+)/", base_path)
            node = prefix.group(1) if prefix else ""
            service = f"{node}-manager"
            if (not node or urllib.parse.urlsplit(origin).hostname is None
                    or urllib.parse.urlsplit(origin).hostname.split(".")[0] != node
                    or control.get("wrapper_path") != f"/usr/local/libexec/{service}-control"):
                raise ValueError("服务器配置必须显式提供 [identity]")
            identity = {"server_id":node, "management_service_id":service, "private_group":service}
            security = {"cookie_name": service.replace("-", "_") + "_sid", **security}
        program_id = safe_service_id(str(identity.get("program_id", "vpsops")))
        management_service_id = safe_service_id(
            str(identity.get("management_service_id", program_id))
        )
        server_id = safe_service_id(str(identity.get("server_id", "server")))
        display_name = bounded_text(identity.get("display_name", "VPS Ops"), 80) or "VPS Ops"
        private_group = bounded_text(
            identity.get("private_group", program_id), 64
        ) or program_id
        if bind not in {"127.0.0.1", "::1"}:
            raise ValueError("管理台只能监听回环地址")
        if not (1024 <= port <= 65535):
            raise ValueError("内部端口无效")
        base_path = safe_base_path(base_path)
        parsed_origin = urllib.parse.urlsplit(origin)
        local_origin = (server.get("local_only") is True and bind == "127.0.0.1"
                        and origin == f"http://127.0.0.1:{port}")
        if not local_origin and (parsed_origin.scheme != "https" or not parsed_origin.netloc or parsed_origin.path not in {"", "/"}):
            raise ValueError("public_origin 必须是无路径的 HTTPS origin")
        password_helper_path = str(control.get("password_helper_path", ""))
        if password_helper_path and (
            not password_helper_path.startswith("/")
            or any(char in password_helper_path for char in "\r\n\x00")
        ):
            raise ValueError("password_helper_path 必须是安全的绝对路径")
        history_sample_seconds = int(history.get("sample_seconds", 300))
        history_retention_hours = int(history.get("retention_hours", 24))
        if not (300 <= history_sample_seconds <= 3600):
            raise ValueError("历史采样间隔必须在 300 到 3600 秒之间")
        if history_retention_hours != 24:
            raise ValueError("历史保留时间必须固定为 24 小时")
        data_dir = Path(str(server.get("data_dir", public_path.parent / "data")))
        geoip_database_path = Path(
            str(
                geoip.get(
                    "database_path",
                    data_dir / "geoip" / "dbip-city-lite.mmdb",
                )
            )
        )
        if not geoip_database_path.is_absolute() or geoip_database_path.suffix != ".mmdb":
            raise ValueError("GeoIP 数据库必须是绝对路径下的 .mmdb 文件")
        geoip_city_names_path = Path(
            str(
                geoip.get(
                    "city_names_path",
                    data_dir / "geoip" / "geonames-city-zh.tsv",
                )
            )
        )
        if not geoip_city_names_path.is_absolute() or geoip_city_names_path.suffix != ".tsv":
            raise ValueError("GeoIP 中文地名表必须是绝对路径下的 .tsv 文件")
        return cls(
            bind=bind,
            port=port,
            base_path=base_path,
            public_origin=origin.rstrip("/"),
            cookie_name=str(
                security.get("cookie_name", f"{program_id}_sid")
            ),
            session_hours=float(security.get("session_hours", 12)),
            wrapper_path=str(control.get("wrapper_path", "/usr/local/libexec/vpsops-control")),
            web_dir=Path(os.environ.get("HOSTOPS_WEB_DIR") or str(server.get("web_dir", public_path.parent / "web"))),
            data_dir=data_dir,
            private_path=private_path,
            login_failures=int(security.get("login_failures", 5)),
            login_window_seconds=int(security.get("login_window_seconds", 600)),
            login_lock_seconds=int(security.get("login_lock_seconds", 900)),
            telegram_poll_seconds=max(30, min(50, int(telegram.get("poll_seconds", 40)))),
            alert_interval_seconds=max(60, int(telegram.get("alert_interval_seconds", 120))),
            alert_cooldown_seconds=max(300, int(telegram.get("alert_cooldown_seconds", 1800))),
            history_enabled=bool(history.get("enabled", True)),
            history_sample_seconds=history_sample_seconds,
            history_retention_hours=history_retention_hours,
            geoip_enabled=bool(geoip.get("enabled", False)),
            geoip_database_path=geoip_database_path,
            geoip_database_label=bounded_text(geoip.get("database_label", "DB-IP City Lite"), 80),
            geoip_city_names_path=geoip_city_names_path,
            program_id=program_id,
            management_service_id=management_service_id,
            server_id=server_id,
            display_name=display_name,
            private_group=private_group,
            password_helper_path=password_helper_path,
        )


@dataclass
class SecretConfig:
    password_hash: str = ""
    password_change_required: bool = False
    session_secret: str = ""
    fleet_read_key: str = ""
    telegram_enabled: bool = False
    bot_token: str = ""
    allowed_user_ids: set[int] = field(default_factory=set)
    allowed_chat_ids: set[int] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path) -> "SecretConfig":
        if not path.exists():
            return cls()
        raw = load_toml(path)
        auth = raw.get("auth", {})
        fleet = raw.get("fleet", {})
        telegram = raw.get("telegram", {})
        return cls(
            password_hash=str(auth.get("password_hash", "")),
            password_change_required=bool(auth.get("password_change_required", False)),
            session_secret=str(auth.get("session_secret", "")),
            fleet_read_key=str(fleet.get("read_key", "")),
            telegram_enabled=bool(telegram.get("enabled", False)),
            bot_token=str(telegram.get("bot_token", "")),
            allowed_user_ids={int(item) for item in telegram.get("allowed_user_ids", [])},
            allowed_chat_ids={int(item) for item in telegram.get("allowed_chat_ids", [])},
        )


class Sessions:
    def __init__(self, lifetime_seconds: float, session_secret: str) -> None:
        self.lifetime = lifetime_seconds
        self.secret = session_secret.encode("utf-8")
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def create(self, authenticated: bool = False) -> tuple[str, dict[str, Any]]:
        token = secrets.token_urlsafe(32)
        signature = b64(hmac.new(self.secret, token.encode("ascii"), hashlib.sha256).digest())
        sid = f"{token}.{signature}"
        session = {
            "authenticated": authenticated,
            "csrf": secrets.token_urlsafe(32),
            "expires": time.time() + self.lifetime,
            "created": time.time(),
        }
        with self._lock:
            self._cleanup_locked()
            self._items[sid] = session
        return sid, dict(session)

    def get(self, sid: str | None) -> dict[str, Any] | None:
        if not sid:
            return None
        token, separator, signature = sid.partition(".")
        expected = b64(hmac.new(self.secret, token.encode("ascii", "ignore"), hashlib.sha256).digest())
        if not separator or not hmac.compare_digest(signature, expected):
            return None
        with self._lock:
            item = self._items.get(sid)
            if not item or item["expires"] <= time.time():
                self._items.pop(sid, None)
                return None
            return dict(item)

    def rotate_authenticated(self, old_sid: str | None) -> tuple[str, dict[str, Any]]:
        if old_sid:
            self.delete(old_sid)
        return self.create(authenticated=True)

    def delete(self, sid: str | None) -> None:
        if sid:
            with self._lock:
                self._items.pop(sid, None)

    def _cleanup_locked(self) -> None:
        now = time.time()
        for sid in [key for key, item in self._items.items() if item["expires"] <= now]:
            self._items.pop(sid, None)


class LoginLimiter:
    def __init__(self, limit: int, window: int, lock_seconds: int) -> None:
        self.limit = limit
        self.window = window
        self.lock_seconds = lock_seconds
        self._failures: dict[str, collections.deque[float]] = {}
        self._locked: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_locked(self, address: str) -> tuple[bool, int]:
        with self._lock:
            until = self._locked.get(address, 0)
            if until <= time.time():
                self._locked.pop(address, None)
                return False, 0
            return True, max(1, int(until - time.time()))

    def fail(self, address: str) -> None:
        now = time.time()
        with self._lock:
            bucket = self._failures.setdefault(address, collections.deque())
            while bucket and bucket[0] < now - self.window:
                bucket.popleft()
            bucket.append(now)
            if len(bucket) >= self.limit:
                self._locked[address] = now + self.lock_seconds
                bucket.clear()

    def success(self, address: str) -> None:
        with self._lock:
            self._failures.pop(address, None)
            self._locked.pop(address, None)


class VpsOpsControlClient:
    """构造固定 argv；任何调用都显式 shell=False。"""

    def __init__(self, wrapper_path: str, runner: Callable[..., subprocess.CompletedProcess[str]] | None = None) -> None:
        self.wrapper_path = wrapper_path
        self.runner = runner or subprocess.run

    def _run(self, args: Sequence[str], timeout: float = 30.0) -> dict[str, Any]:
        argv = ["/usr/bin/sudo", "-n", self.wrapper_path, *args]
        result = self.runner(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            detail = bounded_text(redact_text(result.stderr), 240)
            suffix = f"：{detail}" if detail else ""
            raise RuntimeError(f"受控命令输出无效（exit={result.returncode}）{suffix}") from exc
        if result.returncode != 0 or not payload.get("ok", False):
            error = payload.get("error") or {}
            if args == ["overview-context"] and error.get("code") == "INVALID_ARGUMENT":
                raise NotImplementedError("旧控制器使用完整体检")
            raise RuntimeError(bounded_text(error.get("message") or result.stderr or "受控命令失败"))
        return payload

    def overview_context(self) -> dict[str, Any]:
        return self._run(["overview-context"])

    def list_services(self) -> list[dict[str, Any]]:
        return list(self._run(["list"])["data"].get("services", []))

    def status(self) -> list[dict[str, Any]]:
        return list(self._run(["status"])["data"].get("services", []))

    def doctor(self) -> dict[str, Any]:
        return self._run(["doctor"])

    def autostart_candidates(self) -> list[dict[str, Any]]:
        return list(self._run(["candidates"], timeout=45.0)["data"].get("candidates", []))

    def adopt_autostart(self, candidate_id: str) -> dict[str, Any]:
        candidate_id = safe_candidate_id(candidate_id)
        return self._run(["adopt", candidate_id], timeout=120.0)

    def action(self, service_id: str, action: str, *, intent: str | None = None) -> dict[str, Any]:
        service_id = safe_service_id(service_id)
        if action not in {"start", "stop", "restart", "enable", "disable"}:
            raise ValueError("不允许的操作")
        if intent not in {None, "--retire", "--resume"}:
            raise ValueError("不允许的运行意图")
        if intent == "--retire" and action != "stop":
            raise ValueError("--retire 只能和 stop 一起使用")
        if intent == "--resume" and action != "start":
            raise ValueError("--resume 只能和 start 一起使用")
        args = ["action", action, service_id]
        if intent is not None:
            args.append(intent)
        return self._run(args, timeout=75.0)

    def logs(self, service_id: str, lines: int) -> str:
        service_id = safe_service_id(service_id)
        if lines not in ALLOWED_LOG_LINES:
            raise ValueError("日志行数只允许 100、200 或 500")
        return str(self._run(["logs", service_id, str(lines)])["data"].get("text", ""))

    def details(self) -> dict[str, dict[str, Any]]:
        items = self._run(["details"])["data"].get("services", [])
        return {str(item["id"]): item for item in items}

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        return list(self._run(["history", str(limit)])["data"].get("operations", []))

    def ports(self) -> list[dict[str, Any]]:
        return list(self._run(["ports"])["data"].get("ports", []))

    def failed_units(self) -> dict[str, Any]:
        return normalize_failed_units(self._run(["failed"])["data"])

    def network_security(self) -> dict[str, Any]:
        return dict(self._run(["network-security"])["data"])

    def traffic_snapshot(self) -> dict[str, Any]:
        return dict(self._run(["traffic-snapshot"], timeout=45.0)["data"])

    def block_ip(self, address: str) -> dict[str, Any]:
        return self._run(["ip-block", safe_public_ip(address)], timeout=30.0)

    def unblock_ip(self, address: str) -> dict[str, Any]:
        return self._run(["ip-unblock", safe_public_ip(address)], timeout=30.0)


class VpsOpsPasswordClient:
    """通过无参数 root 窄包装器原子更新密码散列，不把秘密放进 argv。"""

    def __init__(
        self,
        helper_path: str,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.helper_path = helper_path
        self.runner = runner or subprocess.run

    def update(self, password_hash: str) -> None:
        if not self.helper_path:
            raise RuntimeError("服务器未配置密码更新包装器")
        result = self.runner(
            ["/usr/bin/sudo", "-n", self.helper_path],
            input=json.dumps({"password_hash": password_hash}, separators=(",", ":")),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=15.0,
            check=False,
            shell=False,
        )
        if result.returncode != 0:
            raise RuntimeError("密码更新未完成，请稍后重试")


class ShortCache:
    def __init__(self) -> None:
        self._items: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()
        self._key_locks: dict[str, threading.Lock] = {}
        self._generation = 0

    def get(self, key: str, ttl: float, loader: Callable[[], Any]) -> Any:
        now = time.monotonic()
        with self._lock:
            item = self._items.get(key)
            if item and now - item[0] <= ttl:
                return item[1]
            key_lock = self._key_locks.setdefault(key, threading.Lock())
        with key_lock:
            # 另一个请求可能已在等待期间完成同一 loader，必须再次检查。
            now = time.monotonic()
            with self._lock:
                item = self._items.get(key)
                if item and now - item[0] <= ttl:
                    return item[1]
                generation = self._generation
            value = loader()
            with self._lock:
                if generation == self._generation:
                    self._items[key] = (time.monotonic(), value)
            return value

    def clear(self) -> None:
        with self._lock:
            self._generation += 1
            self._items.clear()


class GeoIPResolver:
    """按需读取固定的本地 MMDB，不向外部服务提交访问者 IP。"""

    ATTRIBUTION_URL = "https://db-ip.com"
    LICENSE_URL = "https://creativecommons.org/licenses/by/4.0/"
    GEONAMES_ATTRIBUTION_URL = "https://www.geonames.org/"
    CHINESE_NAMES_SCHEMA = "# vpsops.geonames-zh.v1"
    MAX_ADDRESSES = 250

    def __init__(
        self,
        database_path: Path,
        *,
        enabled: bool = False,
        database_label: str = "DB-IP City Lite",
        city_names_path: Path | None = None,
        opener: Callable[[str], Any] | None = None,
    ) -> None:
        self.database_path = database_path
        self.enabled = enabled
        self.database_label = bounded_text(database_label, 80)
        self.city_names_path = city_names_path
        self.opener = opener

    def _open(self) -> Any:
        if self.opener is not None:
            return self.opener(str(self.database_path))
        try:
            import maxminddb  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("缺少 python3-maxminddb 本地读取组件") from exc
        return maxminddb.open_database(str(self.database_path))

    @staticmethod
    def _localized_name(node: Any) -> str:
        if not isinstance(node, Mapping):
            return ""
        names = node.get("names")
        if not isinstance(names, Mapping):
            return ""
        for language in ("zh-CN", "zh", "en"):
            value = names.get(language)
            if isinstance(value, str) and value.strip():
                return bounded_text(value, 100)
        return ""

    @classmethod
    def _location(cls, record: Any) -> dict[str, Any] | None:
        if not isinstance(record, Mapping):
            return None
        country_node = record.get("country")
        subdivisions = record.get("subdivisions")
        region_node = (
            subdivisions[0]
            if isinstance(subdivisions, list) and subdivisions and isinstance(subdivisions[0], Mapping)
            else {}
        )
        country = cls._localized_name(country_node)
        region = cls._localized_name(region_node)
        city = cls._localized_name(record.get("city"))
        country_code = (
            str(country_node.get("iso_code") or "")
            if isinstance(country_node, Mapping)
            else ""
        )
        parts: list[str] = []
        for value in (country, region, city):
            if value and value not in parts:
                parts.append(value)
        if not parts:
            return None
        return {
            "country_code": country_code[:2],
            "country": country,
            "region": region,
            "city": city,
            "display": " · ".join(parts),
            "approximate": True,
        }

    @staticmethod
    def _normalized_place(value: Any) -> str:
        text = unicodedata.normalize("NFKC", str(value or "")).casefold()
        return " ".join(re.sub(r"[^\w]+", " ", text, flags=re.UNICODE).split())

    def _apply_chinese_names(
        self, locations: Mapping[str, dict[str, Any]], status: dict[str, Any]
    ) -> None:
        status["chinese_names_available"] = False
        status["chinese_names_attribution_url"] = self.GEONAMES_ATTRIBUTION_URL
        if self.city_names_path is None or not self.city_names_path.is_file():
            status["chinese_names_message"] = "本地中文地名表不存在"
            return

        wanted: set[str] = set()
        keys_by_address: dict[str, tuple[str, str, str]] = {}
        for address, location in locations.items():
            country = str(location.get("country_code") or "").upper()
            region = self._normalized_place(location.get("region"))
            city = self._normalized_place(location.get("city"))
            region_key = f"R|{country}|{region}" if country and region else ""
            exact_key = f"E|{country}|{region}|{city}" if country and city else ""
            generic_key = f"G|{country}|{city}" if country and city else ""
            keys_by_address[address] = (region_key, exact_key, generic_key)
            wanted.update(key for key in (region_key, exact_key, generic_key) if key)

        found: dict[str, str] = {}
        try:
            with self.city_names_path.open("r", encoding="utf-8") as handle:
                header = handle.readline().rstrip("\n")
                if not re.fullmatch(r"# [a-z0-9][a-z0-9-]{0,125}\.geonames-zh\.v1", header):
                    raise ValueError("schema")
                if not wanted:
                    status["chinese_names_available"] = True
                    status["chinese_cities"] = 0
                    status["chinese_regions"] = 0
                    return
                for line in handle:
                    if not wanted:
                        break
                    if line.startswith("#"):
                        continue
                    key, separator, value = line.rstrip("\n").partition("\t")
                    if separator and key in wanted:
                        found[key] = bounded_text(value, 100)
                        wanted.discard(key)
                        if not wanted:
                            break
        except (OSError, UnicodeError, ValueError):
            status["chinese_names_message"] = "本地中文地名表读取失败"
            return

        city_count = 0
        region_count = 0
        for address, location in locations.items():
            region_key, exact_key, generic_key = keys_by_address[address]
            region_zh = found.get(region_key)
            city_zh = found.get(exact_key) or found.get(generic_key)
            if region_zh and region_zh != location.get("region"):
                location["region_original"] = location.get("region")
                location["region"] = region_zh
                region_count += 1
            if city_zh and city_zh != location.get("city"):
                location["city_original"] = location.get("city")
                location["city"] = city_zh
                city_count += 1
            parts: list[str] = []
            for value in (location.get("country"), location.get("region"), location.get("city")):
                if value and value not in parts:
                    parts.append(str(value))
            location["display"] = " · ".join(parts)
        status["chinese_names_available"] = True
        status["chinese_cities"] = city_count
        status["chinese_regions"] = region_count

    def resolve_many(self, addresses: Sequence[Any]) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        status: dict[str, Any] = {
            "enabled": self.enabled,
            "available": False,
            "database": self.database_label,
            "attribution_url": self.ATTRIBUTION_URL,
            "license_url": self.LICENSE_URL,
            "max_addresses": self.MAX_ADDRESSES,
            "note": "城市级近似定位；优先中文，缺少中文地名时保留数据库原文",
        }
        if not self.enabled:
            status["message"] = "本地 IP 归属地未启用"
            return {}, status
        if not self.database_path.is_file():
            status["message"] = "本地 IP 归属地数据库不存在"
            return {}, status

        unique: list[str] = []
        seen: set[str] = set()
        for raw in addresses:
            try:
                address = safe_public_ip(raw)
            except ValueError:
                continue
            if address not in seen:
                seen.add(address)
                unique.append(address)
            if len(unique) >= self.MAX_ADDRESSES:
                break

        reader = None
        result: dict[str, dict[str, Any]] = {}
        try:
            reader = self._open()
            for address in unique:
                location = self._location(reader.get(address))
                if location is not None:
                    result[address] = location
            status["available"] = True
            status["resolved"] = len(result)
            status["queried"] = len(unique)
        except Exception:
            # 登录用户也不需要看到服务器路径或底层解析器异常细节。
            status["message"] = "本地 IP 归属地数据库读取失败"
        finally:
            close = getattr(reader, "close", None)
            if callable(close):
                close()
        if status.get("available"):
            self._apply_chinese_names(result, status)
        return result, status


class HostSampler:
    def __init__(self, client: VpsOpsControlClient) -> None:
        self.client = client
        self._lock = threading.Lock()
        self._last_cpu: tuple[int, int] | None = None
        self._last_net: tuple[float, int, int] | None = None
        self._last_proc: tuple[float, dict[int, int]] | None = None
        self._last_service_cpu: tuple[float, dict[str, int]] | None = None
        self.clock_ticks = int(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
        self.page_size = int(os.sysconf("SC_PAGE_SIZE"))
        self.cpu_count = max(1, os.cpu_count() or 1)

    def _cpu(self) -> float | None:
        fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()[1:]
        values = [int(item) for item in fields]
        total = sum(values)
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        previous = self._last_cpu
        self._last_cpu = (total, idle)
        if not previous or total <= previous[0]:
            return None
        return round((1 - (idle - previous[1]) / (total - previous[0])) * 100, 1)

    @staticmethod
    def _meminfo() -> dict[str, int]:
        result: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition(":")
            match = re.search(r"(\d+)", value)
            if match:
                result[key] = int(match.group(1)) * 1024
        return result

    def _network(self) -> dict[str, float | int | None]:
        received = sent = 0
        for line in Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]:
            name, _, raw = line.partition(":")
            if name.strip() == "lo" or not raw:
                continue
            fields = raw.split()
            received += int(fields[0])
            sent += int(fields[8])
        now = time.monotonic()
        previous = self._last_net
        self._last_net = (now, received, sent)
        if not previous or now <= previous[0]:
            return {"rx_bytes": received, "tx_bytes": sent, "rx_bytes_per_second": None, "tx_bytes_per_second": None}
        elapsed = now - previous[0]
        return {
            "rx_bytes": received,
            "tx_bytes": sent,
            "rx_bytes_per_second": round(max(0, received - previous[1]) / elapsed),
            "tx_bytes_per_second": round(max(0, sent - previous[2]) / elapsed),
        }

    def host(self) -> dict[str, Any]:
        with self._lock:
            mem = self._meminfo()
            disk = shutil.disk_usage("/")
            fs = os.statvfs("/")
            uptime = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
            total = mem.get("MemTotal", 0)
            available = mem.get("MemAvailable", 0)
            swap_total = mem.get("SwapTotal", 0)
            swap_free = mem.get("SwapFree", 0)
            return {
                "time": utc_now(),
                "cpu_percent": self._cpu(),
                "load": [round(item, 2) for item in os.getloadavg()],
                "cpu_count": self.cpu_count,
                "memory_total_bytes": total,
                "memory_used_bytes": max(0, total - available),
                "memory_available_bytes": available,
                "memory_percent": round((total - available) / total * 100, 1) if total else None,
                "swap_total_bytes": swap_total,
                "swap_used_bytes": max(0, swap_total - swap_free),
                "swap_percent": round((swap_total - swap_free) / swap_total * 100, 1) if swap_total else 0,
                "disk_mount": "/",
                "disk_total_bytes": disk.total,
                "disk_used_bytes": disk.used,
                "disk_free_bytes": max(0, disk.total - disk.used),
                "disk_percent": round(disk.used / disk.total * 100, 1) if disk.total else None,
                "inode_total": fs.f_files,
                "inode_used": max(0, fs.f_files - fs.f_ffree),
                "inode_percent": round((fs.f_files - fs.f_ffree) / fs.f_files * 100, 1) if fs.f_files else None,
                "network": self._network(),
                "uptime_seconds": round(uptime),
                "reboot_required": Path("/var/run/reboot-required").exists(),
            }

    def processes(self, limit: int = 20) -> list[dict[str, Any]]:
        now = time.monotonic()
        ticks_by_pid: dict[int, int] = {}
        rows: list[dict[str, Any]] = []
        uptime = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            pid = int(entry.name)
            try:
                stat_text = (entry / "stat").read_text(encoding="utf-8")
                name_start = stat_text.find("(")
                name_end = stat_text.rfind(")")
                if name_start < 0 or name_end <= name_start:
                    continue
                process_name = stat_text[name_start + 1 : name_end]
                # 剩余字段从 proc(5) 的 field 3 state 开始；进程名可以含空格或括号。
                stat_fields = stat_text[name_end + 2 :].split()
                status = (entry / "status").read_text(encoding="utf-8")
                uid_match = re.search(r"^Uid:\s+(\d+)", status, re.MULTILINE)
                rss_match = re.search(r"^VmRSS:\s+(\d+)\s+kB", status, re.MULTILINE)
                uid = int(uid_match.group(1)) if uid_match else -1
                try:
                    user = pwd.getpwuid(uid).pw_name
                except KeyError:
                    user = str(uid)
                ticks = int(stat_fields[11]) + int(stat_fields[12])
                start_seconds = int(stat_fields[19]) / self.clock_ticks
                ticks_by_pid[pid] = ticks
                rows.append(
                    {
                        "pid": pid,
                        "user": user[:32],
                        "name": process_name[:80],
                        "cpu_ticks": ticks,
                        "cpu_percent": 0.0,
                        "memory_bytes": int(rss_match.group(1)) * 1024 if rss_match else 0,
                        "memory_percent": 0.0,
                        "uptime_seconds": max(0, round(uptime - start_seconds)),
                    }
                )
            except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError, IndexError):
                continue
        mem_total = self._meminfo().get("MemTotal", 0)
        previous = self._last_proc
        self._last_proc = (now, ticks_by_pid)
        if previous and now > previous[0]:
            elapsed = now - previous[0]
            for row in rows:
                old = previous[1].get(row["pid"], row["cpu_ticks"])
                row["cpu_percent"] = round(max(0, row["cpu_ticks"] - old) / self.clock_ticks / elapsed * 100, 1)
        for row in rows:
            row.pop("cpu_ticks", None)
            row["memory_percent"] = round(row["memory_bytes"] / mem_total * 100, 1) if mem_total else 0
        rows.sort(key=lambda item: (item["cpu_percent"], item["memory_bytes"]), reverse=True)
        return rows[: max(1, min(50, limit))]

    def enrich_services(
        self, statuses: list[dict[str, Any]], details: Mapping[str, Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        now = time.monotonic()
        current_cpu = {service_id: int(item.get("cpu_usage_ns") or 0) for service_id, item in details.items()}
        previous = self._last_service_cpu
        self._last_service_cpu = (now, current_cpu)
        result: list[dict[str, Any]] = []
        for raw in statuses:
            item = dict(raw)
            detail = details.get(str(item.get("id")), {})
            cpu_percent = 0.0
            if previous and now > previous[0] and item.get("id") in previous[1]:
                delta = max(0, current_cpu.get(str(item["id"]), 0) - previous[1][str(item["id"])])
                cpu_percent = round(delta / 1_000_000_000 / (now - previous[0]) * 100, 1)
            item.update(
                {
                    "main_pid": int(detail.get("main_pid") or 0),
                    "memory_bytes": int(detail.get("memory_bytes") or 0),
                    "cpu_percent": cpu_percent,
                    "uptime_seconds": int(detail.get("uptime_seconds") or 0),
                }
            )
            result.append(item)
        return result


class ResourceHistoryStore:
    """以固定低频率记录整机 CPU 和内存，只保留最近 24 小时。"""

    SCHEMA = "vpsops.resource-history.v1"
    FILE_NAME = "resource_history_24h.json"

    def __init__(
        self,
        data_dir: Path,
        *,
        legacy_id: str = "vpsops",
        sample_seconds: int = 300,
        retention_hours: int = 24,
        cpu_reader: Callable[[], tuple[int, int]] | None = None,
        memory_reader: Callable[[], float | None] | None = None,
        now: Callable[[], float] | None = None,
    ) -> None:
        self.legacy_schema = f"{legacy_id}.resource-history.v1"
        self.path = data_dir / self.FILE_NAME
        self.sample_seconds = sample_seconds
        self.retention_seconds = retention_hours * 3600
        self.max_points = self.retention_seconds // sample_seconds + 2
        self.cpu_reader = cpu_reader or self._read_cpu
        self.memory_reader = memory_reader or self._read_memory
        self.now = now or time.time
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_cpu: tuple[int, int] | None = None
        self._samples: list[dict[str, Any]] = []
        self.last_error: str | None = None
        self._load()

    @staticmethod
    def _read_cpu() -> tuple[int, int]:
        fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()[1:]
        values = [int(item) for item in fields]
        total = sum(values)
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return total, idle

    @staticmethod
    def _read_memory() -> float | None:
        values: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, _, raw = line.partition(":")
            match = re.search(r"(\d+)", raw)
            if match:
                values[key] = int(match.group(1))
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", 0)
        return round((total - available) / total * 100, 1) if total else None

    @staticmethod
    def _iso_time(timestamp: int) -> str:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    def _valid_sample(self, item: Any, *, now: int) -> dict[str, Any] | None:
        if not isinstance(item, dict):
            return None
        try:
            timestamp = int(item.get("timestamp"))
            cpu = float(item.get("cpu_percent"))
            memory = float(item.get("memory_percent"))
        except (TypeError, ValueError):
            return None
        if timestamp < now - self.retention_seconds or timestamp > now + self.sample_seconds:
            return None
        if not (0 <= cpu <= 100 and 0 <= memory <= 100):
            return None
        return {
            "timestamp": timestamp,
            "time": self._iso_time(timestamp),
            "cpu_percent": round(cpu, 1),
            "memory_percent": round(memory, 1),
        }

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or payload.get("schema") not in {self.SCHEMA, self.legacy_schema}:
                return
            now = int(self.now())
            rows = [self._valid_sample(item, now=now) for item in payload.get("samples", [])]
            self._samples = [item for item in rows if item is not None][-self.max_points :]
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            self._samples = []

    def _write_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        payload = {
            "schema": self.SCHEMA,
            "sample_seconds": self.sample_seconds,
            "retention_hours": self.retention_seconds // 3600,
            "samples": self._samples,
        }
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.path)

    def prime(self) -> None:
        self._last_cpu = self.cpu_reader()

    def sample_once(self) -> dict[str, Any] | None:
        total, idle = self.cpu_reader()
        memory = self.memory_reader()
        previous = self._last_cpu
        self._last_cpu = (total, idle)
        if previous is None or total <= previous[0] or memory is None:
            return None
        cpu = round((1 - (idle - previous[1]) / (total - previous[0])) * 100, 1)
        timestamp = int(self.now())
        item = {
            "timestamp": timestamp,
            "time": self._iso_time(timestamp),
            "cpu_percent": min(100.0, max(0.0, cpu)),
            "memory_percent": min(100.0, max(0.0, round(memory, 1))),
        }
        with self._lock:
            cutoff = timestamp - self.retention_seconds
            self._samples = [
                sample for sample in self._samples if int(sample.get("timestamp", 0)) >= cutoff
            ]
            self._samples.append(item)
            self._samples = self._samples[-self.max_points :]
            self._write_locked()
        self.last_error = None
        return dict(item)

    def snapshot(self, *, enabled: bool = True) -> dict[str, Any]:
        with self._lock:
            samples = [dict(item) for item in self._samples]
        return {
            "enabled": enabled,
            "sample_seconds": self.sample_seconds,
            "retention_hours": self.retention_seconds // 3600,
            "sample_count": len(samples),
            "samples": samples,
        }

    def _run(self) -> None:
        try:
            self.prime()
        except (OSError, ValueError, IndexError) as exc:
            self.last_error = type(exc).__name__
        if self.stop_event.wait(1.0):
            return
        while not self.stop_event.is_set():
            try:
                self.sample_once()
            except (OSError, ValueError, IndexError) as exc:
                self.last_error = type(exc).__name__
            if self.stop_event.wait(self.sample_seconds):
                return

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="resource-history", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)


def traffic_period_keys(timestamp: float | int | None = None) -> tuple[str, str]:
    local = datetime.fromtimestamp(timestamp or time.time(), TRAFFIC_TIMEZONE)
    current = local.strftime("%Y-%m")
    first_of_month = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    previous = (first_of_month - timedelta(seconds=1)).strftime("%Y-%m")
    return previous, current


def traffic_counter(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return max(0, number)


class TrafficHistoryStore:
    """以五分钟低频保存登记 systemd 服务的月度网络增量。"""

    FILE_NAME = "traffic_history_2m.json"

    def __init__(
        self,
        data_dir: Path,
        *,
        sample_seconds: int = 300,
        reader: Callable[[], dict[str, Any]] | None = None,
        now: Callable[[], float] | None = None,
    ) -> None:
        self.path = data_dir / self.FILE_NAME
        self.sample_seconds = sample_seconds
        self.reader = reader
        self.now = now or time.time
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._periods: dict[str, dict[str, dict[str, Any]]] = {}
        self._last_counters: dict[str, dict[str, int]] = {}
        self._host: dict[str, Any] = {}
        self.last_sample_at: str | None = None
        self.last_error: str | None = None
        self._load()

    def _allowed_periods(self) -> tuple[str, str]:
        return traffic_period_keys(self.now())

    def _prune_locked(self) -> None:
        allowed = set(self._allowed_periods())
        self._periods = {
            period: rows
            for period, rows in self._periods.items()
            if period in allowed and isinstance(rows, dict)
        }

    @staticmethod
    def _sanitize_host(value: Any) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            return {}
        months = []
        for raw in value.get("months", []) if isinstance(value.get("months"), list) else []:
            if not isinstance(raw, Mapping):
                continue
            period = str(raw.get("period") or "")
            if not re.fullmatch(r"\d{4}-\d{2}", period):
                continue
            rx = traffic_counter(raw.get("rx_bytes"))
            tx = traffic_counter(raw.get("tx_bytes"))
            months.append(
                {
                    "period": period,
                    "available": bool(raw.get("available", rx is not None and tx is not None)),
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "total_bytes": rx + tx if rx is not None and tx is not None else None,
                }
            )
        return {
            "available": bool(value.get("available", bool(months))),
            "interface": bounded_text(value.get("interface"), 32) or "eth0",
            "updated_at": bounded_text(value.get("updated_at"), 40) or None,
            "months": months,
        }

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or payload.get("schema") != TRAFFIC_SCHEMA:
                return
            periods = payload.get("periods")
            if isinstance(periods, dict):
                for period, rows in periods.items():
                    if not re.fullmatch(r"\d{4}-\d{2}", str(period)) or not isinstance(rows, dict):
                        continue
                    clean_rows = {}
                    for service_id, raw in rows.items():
                        if not SERVICE_ID_RE.fullmatch(str(service_id)) or not isinstance(raw, Mapping):
                            continue
                        rx = traffic_counter(raw.get("rx_bytes"))
                        tx = traffic_counter(raw.get("tx_bytes"))
                        if rx is None or tx is None:
                            continue
                        clean_rows[str(service_id)] = {
                            "name": bounded_text(raw.get("name") or service_id, 160),
                            "rx_bytes": rx,
                            "tx_bytes": tx,
                            "samples": max(0, int(raw.get("samples") or 0)),
                            "counter_resets": max(0, int(raw.get("counter_resets") or 0)),
                        }
                    self._periods[str(period)] = clean_rows
            counters = payload.get("last_counters")
            if isinstance(counters, dict):
                for service_id, raw in counters.items():
                    if not SERVICE_ID_RE.fullmatch(str(service_id)) or not isinstance(raw, Mapping):
                        continue
                    rx = traffic_counter(raw.get("rx_bytes"))
                    tx = traffic_counter(raw.get("tx_bytes"))
                    if rx is not None and tx is not None:
                        self._last_counters[str(service_id)] = {"rx_bytes": rx, "tx_bytes": tx}
            self._host = self._sanitize_host(payload.get("host"))
            last_sample_at = payload.get("last_sample_at")
            self.last_sample_at = str(last_sample_at) if isinstance(last_sample_at, str) else None
            self._prune_locked()
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            self._periods = {}
            self._last_counters = {}
            self._host = {}

    def _write_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        payload = {
            "schema": TRAFFIC_SCHEMA,
            "sample_seconds": self.sample_seconds,
            "timezone": "Asia/Shanghai",
            "last_sample_at": self.last_sample_at,
            "host": self._host,
            "periods": self._periods,
            "last_counters": self._last_counters,
        }
        temporary.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.path)

    def _ingest(self, snapshot: Mapping[str, Any]) -> None:
        timestamp = self.now()
        _, current_period = traffic_period_keys(timestamp)
        services = snapshot.get("services") if isinstance(snapshot.get("services"), list) else []
        with self._lock:
            self._prune_locked()
            period_rows = self._periods.setdefault(current_period, {})
            for raw in services:
                if not isinstance(raw, Mapping):
                    continue
                service_id = str(raw.get("service_id") or "")
                if not SERVICE_ID_RE.fullmatch(service_id) or raw.get("ip_accounting") is not True:
                    continue
                rx = traffic_counter(raw.get("ip_ingress_bytes"))
                tx = traffic_counter(raw.get("ip_egress_bytes"))
                if rx is None or tx is None:
                    continue
                previous = self._last_counters.get(service_id)
                resets = 0
                if previous is None:
                    delta_rx, delta_tx = rx, tx
                elif rx >= previous["rx_bytes"] and tx >= previous["tx_bytes"]:
                    delta_rx = rx - previous["rx_bytes"]
                    delta_tx = tx - previous["tx_bytes"]
                else:
                    resets = 1
                    delta_rx, delta_tx = rx, tx
                row = period_rows.setdefault(
                    service_id,
                    {
                        "name": bounded_text(raw.get("name") or service_id, 160),
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                        "samples": 0,
                        "counter_resets": 0,
                    },
                )
                row["name"] = bounded_text(raw.get("name") or row.get("name") or service_id, 160)
                row["rx_bytes"] += delta_rx
                row["tx_bytes"] += delta_tx
                row["samples"] += 1
                row["counter_resets"] += resets
                self._last_counters[service_id] = {"rx_bytes": rx, "tx_bytes": tx}
            self._host = self._sanitize_host(snapshot.get("host"))
            self.last_sample_at = utc_now()
            self._write_locked()

    def sample_once(self) -> dict[str, Any] | None:
        if self.reader is None:
            self.last_error = "NO_READER"
            return None
        try:
            snapshot = self.reader()
            if not isinstance(snapshot, Mapping):
                raise ValueError("流量采样格式无效")
            self._ingest(snapshot)
            self.last_error = None
            return dict(snapshot)
        except (OSError, ValueError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
            self.last_error = type(exc).__name__
            return None

    def snapshot(self, *, enabled: bool = True) -> dict[str, Any]:
        previous_period, current_period = self._allowed_periods()
        periods = (previous_period, current_period)
        with self._lock:
            self._prune_locked()
            host = self._sanitize_host(self._host)
            host_months = {str(row.get("period")): row for row in host.get("months", [])}
            host["months"] = [
                host_months.get(period, {"period": period, "available": False, "rx_bytes": None, "tx_bytes": None, "total_bytes": None})
                for period in periods
            ]
            service_ids = {
                service_id
                for period in periods
                for service_id in self._periods.get(period, {})
            }
            services = []
            for service_id in sorted(service_ids):
                rows = [
                    {
                        "period": period,
                        "available": service_id in self._periods.get(period, {}),
                        **(
                            {
                                "rx_bytes": self._periods[period][service_id]["rx_bytes"],
                                "tx_bytes": self._periods[period][service_id]["tx_bytes"],
                                "total_bytes": self._periods[period][service_id]["rx_bytes"] + self._periods[period][service_id]["tx_bytes"],
                                "samples": self._periods[period][service_id]["samples"],
                                "counter_resets": self._periods[period][service_id]["counter_resets"],
                            }
                            if service_id in self._periods.get(period, {})
                            else {"rx_bytes": None, "tx_bytes": None, "total_bytes": None, "samples": 0, "counter_resets": 0}
                        ),
                    }
                    for period in periods
                ]
                name = next(
                    (
                        self._periods[period][service_id].get("name")
                        for period in periods
                        if service_id in self._periods.get(period, {})
                    ),
                    service_id,
                )
                services.append({"service_id": service_id, "name": bounded_text(name, 160), "periods": rows})
            return {
                "schema": TRAFFIC_SCHEMA,
                "enabled": enabled,
                "sample_seconds": self.sample_seconds,
                "timezone": "Asia/Shanghai",
                "last_sample_at": self.last_sample_at,
                "last_error": self.last_error,
                "host": host,
                "services": services,
            }

    def _run(self) -> None:
        if self.stop_event.wait(1.0):
            return
        while not self.stop_event.is_set():
            self.sample_once()
            if self.stop_event.wait(self.sample_seconds):
                return

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="traffic-history", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)


def normalize_failed_units(value: Any) -> dict[str, Any]:
    """统一失败单元的显示数据，并兼容旧 wrapper 仅返回 count 的格式。"""
    if isinstance(value, Mapping):
        raw_count = value.get("count", 0)
        raw_actionable_count = value.get("actionable_count")
        raw_units = value.get("units")
        if not isinstance(raw_units, list):
            raw_units = value.get("names")
    else:
        raw_count = value
        raw_actionable_count = None
        raw_units = None

    try:
        count = max(0, int(raw_count))
    except (TypeError, ValueError):
        count = 0
    try:
        actionable_count = max(0, int(raw_actionable_count))
    except (TypeError, ValueError):
        actionable_count = count

    units: list[dict[str, Any]] = []
    if isinstance(raw_units, list):
        for raw in raw_units:
            if isinstance(raw, Mapping):
                name = bounded_text(raw.get("unit") or raw.get("name"), 200)
                actionable = raw.get("actionable") is not False
                scope = raw.get("scope") if raw.get("scope") in {"registered", "system"} else "system"
                reason = bounded_text(raw.get("reason"), 240) or None
            else:
                name = bounded_text(raw, 200)
                actionable = True
                scope = "system"
                reason = None
            if not name:
                continue
            units.append(
                {
                    "unit": name,
                    "scope": scope,
                    "actionable": actionable,
                    "reason": reason,
                }
            )

    if units:
        count = max(count, len(units))
        actionable_count = sum(1 for item in units if item["actionable"])
    else:
        actionable_count = min(count, actionable_count)
    return {
        "count": count,
        "actionable_count": actionable_count,
        "units": units,
        "names": [item["unit"] for item in units],
    }


def overview_diagnostics(context: Mapping[str, Any], services: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Combine host checks with the exact rows already shown in the service list."""
    warnings = list(context.get("warnings") or [])
    ports = {port["service"]: port for port in context["data"]["ports"]}
    for row in services:
        sid = row["id"]
        active = row["active"]
        expected = row.get("runtime_expected_state")
        if not row["systemd"]["query_ok"]:
            warnings.append(f"{sid}: systemd unit 不可用")
        else:
            if expected == "active" and not active:
                warnings.append(f"{sid}: 运行期望 active 但当前未 active")
            if expected == "stopped" and active:
                warnings.append(f"{sid}: 运行期望 stopped 但当前仍 active")
            if row.get("autostart") is True and not row["enabled"]:
                warnings.append(f"{sid}: 声明开机自启但当前未 enabled")
            if row.get("autostart") is False and row["enabled"]:
                warnings.append(f"{sid}: 声明不开机自启但当前仍 enabled")
        if row["health"]["configured"] and active and row.get("healthy") is not True:
            warnings.append(f"{sid}: 业务 health 未通过")
        port = ports.get(sid)
        if port and port["listening"] is False and (active or expected == "active"):
            warnings.append(f"{sid}: 声明端口 {port['bind']}:{port['port']} 未监听")
    return {**context, "warnings": warnings}


def overview_notice(
    host: Mapping[str, Any],
    services: Sequence[Mapping[str, Any]],
    doctor: Mapping[str, Any],
    failed: Mapping[str, Any] | int,
) -> dict[str, str]:
    def notice(kind: str, severity: str, summary: str, title: str, guidance: str) -> dict[str, str]:
        return {"kind": kind, "severity": severity, "summary": summary, "title": title, "guidance": guidance}

    failed_data = normalize_failed_units(failed)
    abnormal = [
        item
        for item in services
        if item.get("active") and item.get("health", {}).get("configured") and item.get("healthy") is not True
    ]
    inactive_expected = [item for item in services if item.get("runtime_expected_state") == "active" and not item.get("active")]
    unexpected_active = [item for item in services if item.get("runtime_expected_state") == "stopped" and item.get("active")]
    for items, description, guidance in (
        (abnormal, "健康检查未通过", "打开服务卡片查看日志，先确认失败原因。"),
        (inactive_expected, "当前已停止", "打开服务卡片查看日志，确认是故障还是计划内停机。"),
        (unexpected_active, "已声明停用但当前仍在运行", "打开服务卡片，核对是否有人有意启动了这个服务。"),
    ):
        if items:
            item = items[0]
            service_id = str(item["id"])
            service_name = item.get("name") or service_id
            result = notice(
                "service", "bad", f"需要处理：{service_id} {description}。",
                f"{service_name} · {description}", guidance,
            )
            return {**result, "service_id": service_id}
    if host.get("disk_percent", 0) >= 90:
        usage = f"磁盘使用已达 {host['disk_percent']}%"
        return notice("disk", "bad", f"需要处理：{usage}。", "磁盘空间即将用完", f"{usage}。请联系运维确认占用来源和可清理范围。")
    if failed_data["actionable_count"]:
        names = [
            item["unit"]
            for item in failed_data["units"]
            if item["actionable"]
        ]
        detail = f"：{'、'.join(names[:3])}" if names else ""
        if len(names) > 3:
            detail += f" 等 {failed_data['actionable_count']} 个"
        return notice(
            "failed_units", "warn", f"需要处理：有 {failed_data['actionable_count']} 个系统任务失败{detail}。",
            "有系统任务执行失败", "请把详情发给运维核实。原因和影响待确认。",
        )
    if host.get("disk_percent", 0) >= 85:
        usage = f"磁盘使用已达 {host['disk_percent']}%"
        return notice("disk", "warn", f"需要注意：{usage}。", "磁盘剩余空间偏少", f"{usage}。请安排检查占用来源。")
    if host.get("reboot_required"):
        return notice("reboot", "warn", "需要注意：系统存在待重启状态。", "系统提示需要重启", "请和运维约定维护时间。页面上的刷新只更新状态。")
    warnings = doctor.get("warnings") or []
    if warnings:
        return notice("health_warnings", "warn", f"需要注意：系统自检报告 {len(warnings)} 项告警。", "系统自检发现异常", "请联系运维检查系统自检结果。")
    running = sum(1 for item in services if item.get("active"))
    if failed_data["count"]:
        names = "、".join(item["unit"] for item in failed_data["units"][:3])
        detail = f"（{names}）" if names else ""
        summary = f"全部正常：{running} 个服务运行中；系统辅助任务{detail}当前不影响已登记服务。"
        return notice("auxiliary", "ok", summary, "纳管服务未发现异常", "发现系统辅助任务的历史失败记录，当前无需操作。")
    summary = f"全部正常：{running} 个服务运行中，磁盘使用 {host.get('disk_percent', '—')}%。"
    return notice("healthy", "ok", summary, "纳管服务未发现异常", "当前无需操作。")


class NonceStore:
    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def create(self, payload: Mapping[str, Any], ttl: int = 60) -> str:
        nonce = secrets.token_urlsafe(12)
        with self._lock:
            self._cleanup_locked()
            self._items[nonce] = {**payload, "expires": time.time() + ttl}
        return nonce

    def consume(self, nonce: str, *, expected_user: int | None = None) -> dict[str, Any] | None:
        with self._lock:
            self._cleanup_locked()
            item = self._items.pop(nonce, None)
        if not item or (expected_user is not None and int(item.get("user_id", -1)) != expected_user):
            return None
        return item

    def _cleanup_locked(self) -> None:
        now = time.time()
        for key in [key for key, item in self._items.items() if item["expires"] <= now]:
            self._items.pop(key, None)


class TelegramBot:
    def __init__(
        self,
        app: "VpsOpsApplication",
        api_call: Callable[[str, Mapping[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.app = app
        self.secret = app.secret
        self.api_call = api_call or self._api_call
        self.intent_nonces = NonceStore()
        self.confirm_nonces = NonceStore()
        self.detail_nonces = NonceStore()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.state_path = app.config.data_dir / "telegram_state.json"
        self.candidate_path = app.config.data_dir / "telegram_candidates.json"
        self.last_update_id = self._load_update_id()
        self._alert_state: dict[str, Any] = {}
        self._alert_sent_at: dict[str, float] = {}
        self._health_failures: dict[str, int] = {}
        self._last_alert_check = 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.secret.telegram_enabled and self.secret.bot_token)

    def authorized(self, update: Mapping[str, Any]) -> bool:
        message = update.get("message") or update.get("callback_query", {}).get("message") or {}
        sender = update.get("message", {}).get("from") or update.get("callback_query", {}).get("from") or {}
        chat = message.get("chat") or {}
        try:
            return (
                chat.get("type") == "private"
                and int(sender.get("id")) in self.secret.allowed_user_ids
                and int(chat.get("id")) in self.secret.allowed_chat_ids
            )
        except (TypeError, ValueError):
            return False

    def start(self) -> None:
        if not self.enabled or self.thread:
            return
        self.thread = threading.Thread(target=self._loop, name="telegram-long-poll", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)

    def _api_call(self, method: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        url = f"https://api.telegram.org/bot{self.secret.bot_token}/{method}"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"{self.app.config.program_id}/{VERSION}",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=self.app.config.telegram_poll_seconds + 10) as response:
            result = json.loads(response.read().decode("utf-8"))
        if not result.get("ok"):
            raise RuntimeError("Telegram API 返回失败")
        return result

    def _load_update_id(self) -> int:
        try:
            return int(json.loads(self.state_path.read_text(encoding="utf-8")).get("last_update_id", -1))
        except (OSError, ValueError, json.JSONDecodeError):
            return -1

    def _persist_update_id(self, update_id: int) -> None:
        self.app.config.data_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"last_update_id": update_id}), encoding="utf-8")
        os.replace(temporary, self.state_path)
        self.last_update_id = update_id

    def _record_candidate(self, update: Mapping[str, Any]) -> None:
        message = update.get("message") or {}
        sender = message.get("from") or {}
        chat = message.get("chat") or {}
        if chat.get("type") != "private":
            return
        candidate = {
            "seen_at": utc_now(),
            "user_id": sender.get("id"),
            "chat_id": chat.get("id"),
            "first_name": bounded_text(sender.get("first_name"), 80),
            "username": bounded_text(sender.get("username"), 80),
        }
        existing: list[dict[str, Any]] = []
        try:
            existing = json.loads(self.candidate_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
        existing = [item for item in existing if item.get("user_id") != candidate["user_id"]][-19:]
        existing.append(candidate)
        self.app.config.data_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.candidate_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporary, self.candidate_path)

    def _send(self, chat_id: int, text: str, reply_markup: Mapping[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": bounded_text(redact_text(text), 3500),
            "disable_web_page_preview": True,
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        self.api_call("sendMessage", payload)

    def _answer_callback(self, callback_id: str, text: str = "") -> None:
        self.api_call("answerCallbackQuery", {"callback_query_id": callback_id, "text": bounded_text(text, 160)})

    def _service_text(self, service: Mapping[str, Any]) -> str:
        active = "运行" if service.get("active") else "停止"
        health = "健康" if service.get("healthy") is True else ("异常" if service.get("healthy") is False else "未配置")
        enabled = "自启开" if service.get("enabled") else "自启关"
        declared = (
            "应运行"
            if service.get("runtime_expected_state") == "active"
            else "声明停用"
            if service.get("runtime_expected_state") == "stopped"
            else "未声明"
        )
        alignment = str(service.get("state_alignment_label") or "实际态未知")
        return f"{service.get('name')} ({service.get('id')})\n声明：{declared} · 实际：{active} · {alignment}\n{health} · {enabled}\n风险：{service.get('risk_class')}"

    def _detail_keyboard(self, service: Mapping[str, Any], user_id: int) -> dict[str, Any]:
        rows: list[list[dict[str, str]]] = []
        refresh = self.detail_nonces.create({"service": service["id"], "user_id": user_id}, ttl=300)
        rows.append([{"text": "刷新", "callback_data": f"detail:{refresh}"}])
        if service.get("public_url"):
            rows[0].append({"text": "打开 Web", "url": str(service["public_url"])})
        if service["id"] != self.app.config.management_service_id:
            actions: list[dict[str, str]] = []
            for action, label in (("start", "启动"), ("stop", "停止"), ("restart", "重启")):
                token = self.intent_nonces.create(
                    {"service": service["id"], "action": action, "user_id": user_id}, ttl=300
                )
                actions.append({"text": label, "callback_data": f"prepare:{token}"})
            if actions:
                rows.append(actions)
            action = "disable" if service.get("enabled") else "enable"
            label = "关闭自启" if action == "disable" else "开启自启"
            token = self.intent_nonces.create(
                {"service": service["id"], "action": action, "user_id": user_id}, ttl=300
            )
            rows.append([{"text": label, "callback_data": f"prepare:{token}"}])
        return {"inline_keyboard": rows}

    def _handle_command(self, message: Mapping[str, Any]) -> None:
        chat_id = int(message["chat"]["id"])
        user_id = int(message["from"]["id"])
        command = str(message.get("text") or "").split()[0].split("@")[0]
        if command in {"/start", "/help"}:
            self._send(chat_id, "/status 总体状态\n/services 服务列表\n/host 主机资源\n/errors 异常摘要\n/doctor 只读体检\n/help 帮助")
        elif command == "/status":
            data = self.app.overview()
            self._send(chat_id, data["summary"])
        elif command == "/host":
            host = self.app.host()
            self._send(
                chat_id,
                f"CPU {host.get('cpu_percent', '—')}% · Load {host['load'][0]}\n"
                f"内存 {host.get('memory_percent', '—')}% · 磁盘 {host.get('disk_percent', '—')}%",
            )
        elif command == "/doctor":
            doctor = self.app.doctor()
            data = doctor.get("data") or {}
            self._send(chat_id, f"doctor：{'健康' if data.get('overall_healthy') else '异常'}，告警 {data.get('warning_count', 0)} 项")
        elif command == "/errors":
            self._send(chat_id, self.app.error_summary())
        elif command == "/services":
            services = self.app.services()
            keyboard: list[list[dict[str, str]]] = []
            lines = []
            for service in services:
                marker = "🟢" if service.get("active") and service.get("healthy") is not False else "🔴"
                lines.append(f"{marker} {service['name']} ({service['id']})")
                nonce = self.detail_nonces.create({"service": service["id"], "user_id": user_id}, ttl=300)
                keyboard.append([{"text": service["name"][:40], "callback_data": f"detail:{nonce}"}])
            self._send(chat_id, "\n".join(lines) or "暂无登记服务", {"inline_keyboard": keyboard})
        else:
            self._send(chat_id, "未知命令，发送 /help 查看帮助。")

    def _handle_callback(self, callback: Mapping[str, Any]) -> None:
        callback_id = str(callback.get("id") or "")
        user_id = int(callback.get("from", {}).get("id"))
        chat_id = int(callback.get("message", {}).get("chat", {}).get("id"))
        raw = str(callback.get("data") or "")
        prefix, _, nonce = raw.partition(":")
        if prefix == "detail":
            item = self.detail_nonces.consume(nonce, expected_user=user_id)
            if not item:
                self._answer_callback(callback_id, "按钮已过期")
                return
            service = self.app.service_by_id(item["service"])
            self._answer_callback(callback_id)
            self._send(chat_id, self._service_text(service), self._detail_keyboard(service, user_id))
            return
        if prefix == "prepare":
            item = self.intent_nonces.consume(nonce, expected_user=user_id)
            if not item:
                self._answer_callback(callback_id, "按钮已过期")
                return
            service = self.app.service_by_id(item["service"])
            confirm = self.confirm_nonces.create(item, ttl=60)
            self._answer_callback(callback_id)
            self._send(
                chat_id,
                f"当前状态：\n{self._service_text(service)}\n\n确认执行：{item['action']}？按钮 60 秒后失效。",
                {"inline_keyboard": [[{"text": "确认执行", "callback_data": f"confirm:{confirm}"}]]},
            )
            return
        if prefix == "confirm":
            item = self.confirm_nonces.consume(nonce, expected_user=user_id)
            if not item:
                self._answer_callback(callback_id, "确认已过期或已使用")
                return
            self._answer_callback(callback_id, "正在执行")
            result = self.app.perform_action(item["service"], item["action"])
            self._send(chat_id, f"操作完成：{item['service']} {item['action']}\n成功：{result.get('ok', False)}")
            return
        self._answer_callback(callback_id, "无效按钮")

    def process_update(self, update: Mapping[str, Any]) -> bool:
        try:
            update_id = int(update.get("update_id"))
        except (TypeError, ValueError):
            return False
        if update_id <= self.last_update_id:
            return False
        self._persist_update_id(update_id)
        if not self.authorized(update):
            self._record_candidate(update)
            return False
        if "callback_query" in update:
            self._handle_callback(update["callback_query"])
        elif "message" in update:
            self._handle_command(update["message"])
        return True

    def _send_alert(self, key: str, active: bool, text: str) -> None:
        previous = bool(self._alert_state.get(key, False))
        self._alert_state[key] = active
        if not active or previous:
            return
        now = time.time()
        if now - self._alert_sent_at.get(key, 0) < self.app.config.alert_cooldown_seconds:
            return
        self._alert_sent_at[key] = now
        for chat_id in sorted(self.secret.allowed_chat_ids):
            self._send(chat_id, f"{self.app.config.display_name} 异常提醒\n{text}")

    def check_alerts(self) -> None:
        doctor = self.app.doctor()
        host = self.app.host()
        services = self.app.services()
        doctor_data = doctor.get("data") or {}
        self._send_alert("caddy", not bool(doctor_data.get("caddy", {}).get("active")), "Caddy 已停止")
        self._send_alert("disk", float(host.get("disk_percent") or 0) >= 90, f"磁盘使用 {host.get('disk_percent')}%")
        self._send_alert("doctor", not bool(doctor_data.get("overall_healthy")), "doctor 由健康变为异常")
        for service in services:
            key = str(service["id"])
            failed = service.get("active") and service.get("health", {}).get("configured") and service.get("healthy") is not True
            self._health_failures[key] = self._health_failures.get(key, 0) + 1 if failed else 0
            self._send_alert(f"health:{key}", self._health_failures[key] >= 2, f"{key} 连续两次 health 失败")
            restarts = int(service.get("systemd", {}).get("restart_count") or 0)
            self._send_alert(f"restarts:{key}", restarts >= 3, f"{key} 已重启 {restarts} 次，可能进入重启循环")

    def _loop(self) -> None:
        backoff = 1.0
        while not self.stop_event.is_set():
            try:
                payload = {
                    "timeout": self.app.config.telegram_poll_seconds,
                    "allowed_updates": ["message", "callback_query"],
                }
                if self.last_update_id >= 0:
                    payload["offset"] = self.last_update_id + 1
                response = self.api_call("getUpdates", payload)
                for update in response.get("result", []):
                    self.process_update(update)
                if time.monotonic() - self._last_alert_check >= self.app.config.alert_interval_seconds:
                    self._last_alert_check = time.monotonic()
                    self.check_alerts()
                backoff = 1.0
            except Exception:
                self.stop_event.wait(backoff)
                backoff = min(60.0, backoff * 2)


class VpsOpsApplication:
    def __init__(
        self,
        config: VpsOpsConfig,
        secret: SecretConfig,
        client: VpsOpsControlClient | None = None,
        sampler: HostSampler | None = None,
        geoip_resolver: GeoIPResolver | None = None,
        password_writer: VpsOpsPasswordClient | Any | None = None,
    ) -> None:
        self.config = config
        self.secret = secret
        self.client = client or VpsOpsControlClient(config.wrapper_path)
        self.sampler = sampler or HostSampler(self.client)
        self.geoip = geoip_resolver or GeoIPResolver(
            config.geoip_database_path,
            enabled=config.geoip_enabled,
            database_label=config.geoip_database_label,
            city_names_path=config.geoip_city_names_path,
        )
        self.sessions = Sessions(config.session_hours * 3600, secret.session_secret)
        self.password_writer = password_writer or VpsOpsPasswordClient(config.password_helper_path)
        self.limiter = LoginLimiter(config.login_failures, config.login_window_seconds, config.login_lock_seconds)
        self.cache = ShortCache()
        self.resource_history = ResourceHistoryStore(
            config.data_dir,
            legacy_id=config.management_service_id,
            sample_seconds=config.history_sample_seconds,
            retention_hours=config.history_retention_hours,
        )
        self.traffic_history = TrafficHistoryStore(
            config.data_dir,
            sample_seconds=config.history_sample_seconds,
            reader=self.client.traffic_snapshot,
        )
        self.telegram = TelegramBot(self)

    def host(self) -> dict[str, Any]:
        return self.cache.get("host", 2.0, self.sampler.host)

    def services(self, ttl: float = 60.0) -> list[dict[str, Any]]:
        def load() -> list[dict[str, Any]]:
            with ThreadPoolExecutor(max_workers=2) as reads:
                details = reads.submit(self.client.details)
                history = reads.submit(self._history)
                statuses = self.client.status()
                rows = self.sampler.enrich_services(statuses, details.result())
            latest: dict[str, dict[str, Any]] = {}
            for operation in history.result():
                service_id = str(operation.get("service") or "")
                if service_id and service_id not in latest:
                    latest[service_id] = operation
            for row in rows:
                row["last_operation"] = latest.get(str(row.get("id")))
                public_path = row.get("public_path")
                explicit_frontend_url = safe_frontend_url(row.get("frontend_url"))
                row["public_url"] = explicit_frontend_url or (
                    f"{self.config.public_origin}{public_path}"
                    if row.get("exposure") == "public" and public_path
                    else None
                )
            return rows

        return self.cache.get("services", ttl, load)

    def _history(self) -> list[dict[str, Any]]:
        return self.cache.get("history", 60.0, lambda: self.client.history(100))

    def autostart_candidates(self, ttl: float = 30.0) -> list[dict[str, Any]]:
        def load() -> list[dict[str, Any]]:
            rows: list[dict[str, Any]] = []
            seen: set[str] = set()
            for raw in self.client.autostart_candidates():
                if not isinstance(raw, Mapping):
                    raise RuntimeError("自启候选程序返回格式无效")
                candidate_id = safe_candidate_id(raw.get("id"))
                risk = raw.get("risk_class")
                state = raw.get("state")
                exposure = raw.get("exposure")
                if (
                    candidate_id in seen
                    or candidate_id == self.config.management_service_id
                    or risk not in RISK_CLASSES
                    or state not in {"ready", "unavailable", "already_managed"}
                    or exposure not in {"private", "public"}
                ):
                    raise RuntimeError("自启候选程序未通过平台校验")
                seen.add(candidate_id)
                rows.append(
                    {
                        "id": candidate_id,
                        "name": bounded_text(raw.get("name") or candidate_id, 200),
                        "risk_class": risk,
                        "exposure": exposure,
                        "state": state,
                        "ready": state == "ready" and raw.get("ready") is True,
                        "reason": bounded_text(raw.get("reason"), 240) or None,
                    }
                )
            return rows

        return self.cache.get("autostart-candidates", ttl, load)

    def adopt_autostart(self, candidate_id: str, *, confirmed: bool = False) -> dict[str, Any]:
        candidate_id = safe_candidate_id(candidate_id)
        # Re-read the root-owned catalog immediately before a mutating request.
        self.cache.clear()
        candidate = next(
            (item for item in self.autostart_candidates() if item["id"] == candidate_id),
            None,
        )
        if candidate is None:
            raise ValueError("程序不在已审核的自启候清单中")
        if candidate["state"] != "ready" or not candidate["ready"]:
            raise PermissionError(candidate.get("reason") or "该程序尚未就绪")
        if not confirmed:
            raise PermissionError("需要确认后才能开启自动运行")
        result = self.client.adopt_autostart(candidate_id)
        self.cache.clear()
        return result

    def service_by_id(self, service_id: str) -> dict[str, Any]:
        service_id = safe_service_id(service_id)
        for service in self.services():
            if service.get("id") == service_id:
                return service
        raise ValueError("服务不在 registry 白名单中")

    def doctor(self) -> dict[str, Any]:
        return self.cache.get("doctor", 60.0, self.client.doctor)

    def _overview_context(self) -> dict[str, Any]:
        reader = getattr(self.client, "overview_context", None)
        if reader:
            try:
                return reader()
            except NotImplementedError:
                pass
        return self.doctor()

    def overview(self) -> dict[str, Any]:
        host = self.host()
        services = self.services()
        doctor = self.cache.get("overview-context", 60.0, self._overview_context)
        if doctor.get("command") == "overview-context":
            doctor = overview_diagnostics(doctor, services)
        failed = normalize_failed_units(self.cache.get("failed", 60.0, self.client.failed_units))
        notice = overview_notice(host, services, doctor, failed)
        abnormal = sum(
            1
            for item in services
            if (
                item.get("runtime_expected_state") == "active" and not item.get("active")
            )
            or item.get("runtime_expected_state") == "stopped" and item.get("active")
            or (item.get("health", {}).get("configured") and item.get("healthy") is not True)
        )
        return {
            "summary": notice["summary"],
            "notice": notice,
            "host": host,
            "caddy_active": bool((doctor.get("data") or {}).get("caddy", {}).get("active")),
            "failed_units": failed["count"],
            "failed_units_actionable": failed["actionable_count"],
            "failed_unit_names": failed["names"],
            "failed_unit_items": failed["units"],
            "service_total": len(services),
            "service_running": sum(1 for item in services if item.get("active")),
            "service_abnormal": abnormal,
        }

    def performance(self) -> dict[str, Any]:
        return {
            "host": self.host(),
            # 性能页仍每 5 秒刷新主机与进程采样，但不应每次都派生新的
            # sudo/控制包装器/systemctl 进程。离开性能页后，普通页面会重新
            # 使用 60 秒昂贵快照缓存；任何生命周期操作也会清空全部缓存。
            "services": self.services(ttl=60.0),
            "processes": self.cache.get("processes", 3.0, lambda: self.sampler.processes(20)),
            "ports": self.cache.get("ports", 60.0, self.client.ports),
        }

    def performance_history(self) -> dict[str, Any]:
        return self.resource_history.snapshot(enabled=self.config.history_enabled)

    def traffic_history_snapshot(self) -> dict[str, Any]:
        return self.traffic_history.snapshot(enabled=self.config.history_enabled)

    def fleet_summary(self) -> dict[str, Any]:
        def load() -> dict[str, Any]:
            host = self.host()
            # 统一只读摘要只需要 registry 服务状态和健康结果；不要在同一
            # 个冷请求里再完整执行一次 doctor。doctor 会逐项复查服务、Caddy、
            # journald 和端口，和 status 的健康采集重复，容易把中心的首轮
            # 只读请求拖过其网络超时。
            services = self.cache.get("fleet-summary-services", 60.0, self.client.status)
            failed = normalize_failed_units(self.cache.get("failed", 60.0, self.client.failed_units))
            items = []
            abnormal = 0
            running = 0
            for service in services:
                health_configured = bool(service.get("health", {}).get("configured"))
                healthy = service.get("healthy") if health_configured else None
                active = bool(service.get("active"))
                if active:
                    running += 1
                runtime_mismatch = (
                    service.get("runtime_expected_state") == "active" and not active
                ) or (
                    service.get("runtime_expected_state") == "stopped" and active
                )
                if runtime_mismatch or (health_configured and healthy is not True):
                    abnormal += 1
                items.append(
                    {
                        "name": bounded_text(service.get("name") or service.get("id"), 120),
                        "active": active,
                        "runtime_expected_state": service.get("runtime_expected_state"),
                        "declared_state": (
                            "active"
                            if service.get("runtime_expected_state") == "active"
                            else "stopped"
                            if service.get("runtime_expected_state") == "stopped"
                            else "unknown"
                        ),
                        "actual_state": "active" if active else "inactive",
                        "state_alignment": service.get("state_alignment"),
                        "health_configured": health_configured,
                        "healthy": healthy,
                    }
                )
            overall_healthy = bool(
                failed["actionable_count"] == 0
                and abnormal == 0
            )
            return {
                "schema": "vpsops.fleet-summary.v1",
                "server_id": self.config.server_id,
                "display_name": self.config.display_name,
                "version": VERSION,
                "observed_at": host.get("time"),
                "management_url": f"{self.config.public_origin}{self.config.base_path}",
                "status": "healthy" if overall_healthy else "degraded",
                "host": {
                    "cpu_percent": host.get("cpu_percent"),
                    "cpu_count": host.get("cpu_count"),
                    "memory_total_bytes": host.get("memory_total_bytes"),
                    "memory_used_bytes": host.get("memory_used_bytes"),
                    "memory_available_bytes": host.get("memory_available_bytes"),
                    "memory_percent": host.get("memory_percent"),
                    "disk_mount": host.get("disk_mount", "/"),
                    "disk_total_bytes": host.get("disk_total_bytes"),
                    "disk_used_bytes": host.get("disk_used_bytes"),
                    "disk_free_bytes": host.get("disk_free_bytes"),
                    "disk_percent": host.get("disk_percent"),
                    "uptime_seconds": host.get("uptime_seconds"),
                },
                "services": {
                    "total": len(services),
                    "running": running,
                    "abnormal": abnormal,
                    "failed_units": failed["count"],
                    "actionable_failed_units": failed["actionable_count"],
                    "items": items,
                },
            }

        return self.cache.get("fleet-summary", 15.0, load)

    def operations(self) -> list[dict[str, Any]]:
        return self._history()

    def network_security(self, browser_ip: str) -> dict[str, Any]:
        # 后续会给来源条目附加浏览器和归属地字段，必须深复制缓存结果，
        # 避免把某次请求的浏览器 IP 状态写回共享缓存。
        data = copy.deepcopy(self.cache.get("network-security", 30.0, self.client.network_security))
        try:
            current_ip = safe_public_ip(browser_ip)
        except ValueError:
            current_ip = None
        data["browser_ip"] = current_ip
        source_ips = [item.get("ip") for item in data.get("sources", []) if isinstance(item, Mapping)]
        program_ips = [
            row.get("ip")
            for program in data.get("programs", [])
            if isinstance(program, Mapping)
            for row in (program.get("top_ips") or [])
            if isinstance(row, Mapping)
        ]
        locations, geoip_status = self.geoip.resolve_many([*source_ips, *program_ips])
        data["geoip"] = geoip_status
        for item in data.get("sources", []):
            item["current_browser"] = bool(current_ip and item.get("ip") == current_ip)
            item["location"] = locations.get(str(item.get("ip") or ""))
        for program in data.get("programs", []):
            for row in program.get("top_ips") or []:
                row["location"] = locations.get(str(row.get("ip") or ""))
        return data

    def perform_ip_action(self, address: str, action: str, *, browser_ip: str, confirmed: bool) -> dict[str, Any]:
        address = safe_public_ip(address)
        if action not in {"block", "unblock"}:
            raise ValueError("不允许的 IP 操作")
        try:
            current_ip = safe_public_ip(browser_ip)
        except ValueError:
            current_ip = None
        if action == "block":
            if current_ip and hmac.compare_digest(address, current_ip):
                raise PermissionError("不能封锁当前浏览器正在使用的公网 IP")
            if not confirmed:
                raise PermissionError("整机 IP 封锁需要输入目标 IP 二次确认")
            result = self.client.block_ip(address)
        else:
            result = self.client.unblock_ip(address)
        self.cache.clear()
        return result

    def read_logs(self, service_id: str, lines: int) -> dict[str, Any]:
        self.service_by_id(service_id)
        if lines not in ALLOWED_LOG_LINES:
            raise ValueError("日志行数只允许 100、200 或 500")
        redacted = redact_text(self.client.logs(service_id, lines))
        return {"service": service_id, "lines": lines, "text": html.escape(redacted, quote=True)}

    def perform_action(self, service_id: str, action: str) -> dict[str, Any]:
        service = self.service_by_id(service_id)
        if action not in ALLOWED_ACTIONS:
            raise ValueError("不允许的操作")
        base_action, intent = ACTION_INTENTS.get(action, (action, None))
        if service_id == self.config.management_service_id:
            raise PermissionError("管理控制台自身只能查看，不能从页面或 Bot 控制")
        risk = service.get("risk_class")
        if risk not in RISK_CLASSES:
            raise PermissionError("服务风险等级无效")
        result = self.client.action(service_id, base_action, intent=intent)
        self.cache.clear()
        return result

    def change_password(self, new_password: str) -> None:
        if not self.secret.password_change_required:
            raise ValueError("当前不需要强制修改密码")
        password_hash = make_password_hash(new_password)
        self.password_writer.update(password_hash)
        self.secret.password_hash = password_hash
        self.secret.password_change_required = False

    def error_summary(self) -> str:
        lines: list[str] = []
        for service in self.services():
            if service.get("runtime_expected_state") == "active" and not service.get("active"):
                lines.append(f"{service['id']}：声明应运行但当前已停止")
            elif service.get("runtime_expected_state") == "stopped" and service.get("active"):
                lines.append(f"{service['id']}：已声明停用但当前仍在运行")
            if service.get("boot_alignment") not in {None, "consistent"}:
                lines.append(f"{service['id']}：开机自启声明与 enabled 实际态偏离")
            if service.get("health", {}).get("configured") and service.get("healthy") is not True:
                lines.append(f"{service['id']}：health {service.get('health', {}).get('status')}")
        for item in self.operations():
            if not item.get("success"):
                lines.append(f"{item.get('time')} {item.get('service')} {item.get('operation')} 失败")
            if len(lines) >= 8:
                break
        return "\n".join(lines) if lines else "最近没有明显异常。"


class VpsOpsHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: VpsOpsApplication):
        self.app = app
        super().__init__(address, VpsOpsHandler)


class VpsOpsHandler(http.server.BaseHTTPRequestHandler):
    server: VpsOpsHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        # Dispatch can reject a request before reading its body. Don't reuse
        # the connection when unread bytes could remain in the stream.
        if (
            self.command == "POST"
            or "Transfer-Encoding" in self.headers
            or any(value.strip() != "0" for value in self.headers.get_all("Content-Length", ()))
        ):
            self.close_connection = True
        return True

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # The standard handler sometimes includes raw request text in these arguments.
        self.close_connection = True
        super().send_error(code)

    @property
    def app(self) -> VpsOpsApplication:
        return self.server.app

    def _path(self) -> str:
        return urllib.parse.urlsplit(self.path).path

    def _query(self) -> dict[str, list[str]]:
        return urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)

    def _session_id(self) -> str | None:
        try:
            cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            morsel = cookie.get(self.app.config.cookie_name)
            return morsel.value if morsel else None
        except http.cookies.CookieError:
            return None

    def _session(self) -> dict[str, Any] | None:
        return self.app.sessions.get(self._session_id())

    def _client_ip(self) -> str:
        peer = self.client_address[0]
        candidate = peer
        if peer in {"127.0.0.1", "::1"}:
            forwarded = self.headers.get("X-Forwarded-For", "").strip()
            if forwarded and "," not in forwarded:
                candidate = forwarded
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return peer

    def _cookie(self, sid: str, *, delete: bool = False) -> str:
        cookie = http.cookies.SimpleCookie()
        cookie[self.app.config.cookie_name] = "" if delete else sid
        morsel = cookie[self.app.config.cookie_name]
        morsel["path"] = self.app.config.base_path
        morsel["secure"] = self.app.config.public_origin.startswith("https://")
        morsel["httponly"] = True
        morsel["samesite"] = "Strict"
        if delete:
            morsel["max-age"] = 0
            morsel["expires"] = "Thu, 01 Jan 1970 00:00:00 GMT"
        else:
            morsel["max-age"] = int(self.app.config.session_hours * 3600)
        return morsel.OutputString()

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            response_headers = {**BASE_SECURITY_HEADERS, **(headers or {})}
            if response_headers["Cache-Control"] != BASE_SECURITY_HEADERS["Cache-Control"]:
                response_headers.pop("Pragma", None)
            for key, value in response_headers.items():
                self.send_header(key, value)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _json(
        self, status: int, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", headers=headers)

    def _error(self, status: int, code: str, message: str) -> None:
        self._json(status, {"ok": False, "error": {"code": code, "message": bounded_text(message)}})

    def _body_json(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length 无效") from exc
        if length <= 0 or length > 65536:
            raise ValueError("请求体大小无效")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("JSON 格式无效") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON 顶层必须是对象")
        return data

    def _origin_csrf_ok(self, session: Mapping[str, Any] | None) -> bool:
        origin = self.headers.get("Origin", "")
        csrf = self.headers.get("X-CSRF-Token", "")
        return bool(
            session
            and hmac.compare_digest(origin, self.app.config.public_origin)
            and hmac.compare_digest(csrf, str(session.get("csrf", "")))
        )

    def _authenticated(self) -> bool:
        session = self._session()
        return bool(session and session.get("authenticated"))

    def _require_auth(self) -> bool:
        if self._authenticated():
            return True
        self._error(401, "AUTH_REQUIRED", "请先登录")
        return False

    def _fleet_key_ok(self) -> bool:
        expected = self.app.secret.fleet_read_key
        supplied = self.headers.get("Authorization", "")
        scheme, separator, value = supplied.partition(" ")
        return bool(
            expected
            and scheme.lower() == "bearer"
            and separator
            and hmac.compare_digest(value.strip(), expected)
        )

    def _require_password_change_complete(self) -> bool:
        if not self.app.secret.password_change_required:
            return True
        self._error(403, "PASSWORD_CHANGE_REQUIRED", "首次登录必须先修改管理密码")
        return False

    def _static(self, name: str, content_type: str) -> None:
        web_dir = self.app.config.web_dir
        try:
            body = (web_dir / name).read_bytes()
            headers = {}
            if name.endswith(".html"):
                body = body.replace(
                    b"__VPSOPS_BASE_PATH__", self.app.config.base_path.encode("utf-8"),
                )
                for asset in ("vpsops_styles.css", "vpsops_app.js"):
                    url = f"web/{asset}".encode()
                    if url in body:
                        version = hashlib.sha256((web_dir / asset).read_bytes()).hexdigest()
                        body = body.replace(url, url + b"?v=" + version.encode())
            elif self._query().get("v") == [hashlib.sha256(body).hexdigest()]:
                headers["Cache-Control"] = "private, max-age=31536000, immutable"
        except OSError:
            self._error(404, "NOT_FOUND", "静态资源不存在")
            return
        self._send(200, body, content_type, headers=headers)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        path = self._path()
        base = self.app.config.base_path.rstrip("/")
        try:
            if path == f"{base}/health":
                self._json(
                    200,
                    {
                        "ok": True,
                        "configured": bool(self.app.secret.password_hash),
                        "password_change_required": bool(self.app.secret.password_change_required),
                        "version": VERSION,
                    },
                )
                return
            if path == f"{base}/api/hostops/ready" and os.environ.get("HOSTOPS_RELEASE"):
                self._json(200, {"ok": True, "release": os.environ["HOSTOPS_RELEASE"]})
                return
            if path == f"{base}/api/session":
                sid = self._session_id()
                session = self._session()
                headers: dict[str, str] = {}
                if session is None:
                    sid, session = self.app.sessions.create(False)
                    headers["Set-Cookie"] = self._cookie(sid)
                self._json(
                    200,
                    {
                        "ok": True,
                        "authenticated": bool(session.get("authenticated")),
                        "password_change_required": bool(self.app.secret.password_change_required),
                        "csrf_token": session["csrf"],
                        "telegram_enabled": self.app.telegram.enabled,
                        "management_service_id": self.app.config.management_service_id,
                        "program_id": self.app.config.program_id,
                        "server_id": self.app.config.server_id,
                        "display_name": self.app.config.display_name,
                    },
                    headers=headers,
                )
                return
            if path == f"{base}/api/fleet-summary":
                if not self._fleet_key_ok():
                    self._error(401, "FLEET_READ_AUTH_REQUIRED", "只读节点鉴权失败")
                    return
                self._json(
                    200,
                    {"ok": True, "data": self.app.fleet_summary()},
                    headers={"Cache-Control": "no-store, max-age=0", "X-Robots-Tag": "noindex"},
                )
                return
            if path == f"{base}/api/traffic-history":
                if not self._fleet_key_ok():
                    self._error(401, "FLEET_READ_AUTH_REQUIRED", "只读节点鉴权失败")
                    return
                self._json(
                    200,
                    {"ok": True, "data": self.app.traffic_history_snapshot()},
                    headers={"Cache-Control": "no-store, max-age=0", "X-Robots-Tag": "noindex"},
                )
                return
            if path in {f"{base}/login", f"{base}/login/"}:
                if self._authenticated():
                    target = (
                        f"{base}/password-change"
                        if self.app.secret.password_change_required
                        else self.app.config.base_path
                    )
                    self._send(303, b"", "text/plain; charset=utf-8", headers={"Location": target})
                else:
                    self._static("vpsops_login.html", "text/html; charset=utf-8")
                return
            if path in {f"{base}/password-change", f"{base}/password-change/"}:
                if not self._authenticated():
                    self._send(303, b"", "text/plain; charset=utf-8", headers={"Location": f"{base}/login"})
                elif not self.app.secret.password_change_required:
                    self._send(303, b"", "text/plain; charset=utf-8", headers={"Location": self.app.config.base_path})
                else:
                    self._static("vpsops_password.html", "text/html; charset=utf-8")
                return
            legacy_asset = self.app.config.management_service_id.replace("-", "_")
            if path in {
                f"{base}/web/vpsops_styles.css",
                f"{base}/web/{legacy_asset}_styles.css",
            }:
                self._static("vpsops_styles.css", "text/css; charset=utf-8")
                return
            if path in {
                f"{base}/web/vpsops_app.js",
                f"{base}/web/{legacy_asset}_app.js",
            }:
                self._static("vpsops_app.js", "application/javascript; charset=utf-8")
                return
            if path in {base, f"{base}/"}:
                if not self._authenticated():
                    self._send(303, b"", "text/plain; charset=utf-8", headers={"Location": f"{base}/login"})
                elif self.app.secret.password_change_required:
                    self._send(303, b"", "text/plain; charset=utf-8", headers={"Location": f"{base}/password-change"})
                else:
                    self._static("vpsops_index.html", "text/html; charset=utf-8")
                return
            if not path.startswith(f"{base}/api/"):
                self._error(404, "NOT_FOUND", "路径不存在")
                return
            if not self._require_auth():
                return
            if not self._require_password_change_complete():
                return
            if path == f"{base}/api/hostops/services" and os.environ.get("HOSTOPS_RELEASE"):
                from hostops_shared import service_view
                self._json(200, service_view(self.app.services(), "linux"))
            elif path == f"{base}/api/overview":
                payload = {"host": self.app.host()} if self._query().get("brief") == ["1"] else self.app.overview()
                self._json(200, {"ok": True, "data": payload})
            elif path == f"{base}/api/services":
                self._json(200, {"ok": True, "data": {"services": self.app.services()}})
            elif path == f"{base}/api/autostart-candidates":
                self._json(
                    200,
                    {"ok": True, "data": {"candidates": self.app.autostart_candidates()}},
                )
            elif path == f"{base}/api/performance":
                self._json(200, {"ok": True, "data": self.app.performance()})
            elif path == f"{base}/api/performance/history":
                self._json(200, {"ok": True, "data": self.app.performance_history()})
            elif path == f"{base}/api/operations":
                self._json(200, {"ok": True, "data": {"operations": self.app.operations()}})
            elif path == f"{base}/api/doctor":
                self._json(200, {"ok": True, "data": self.app.doctor()})
            elif path == f"{base}/api/security/network":
                self._json(200, {"ok": True, "data": self.app.network_security(self._client_ip())})
            else:
                match = re.fullmatch(re.escape(base) + r"/api/services/([^/]+)/logs", path)
                if not match:
                    self._error(404, "NOT_FOUND", "API 不存在")
                    return
                values = self._query().get("lines", ["200"])
                if len(values) != 1 or not values[0].isdecimal():
                    raise ValueError("日志行数无效")
                self._json(200, {"ok": True, "data": self.app.read_logs(match.group(1), int(values[0]))})
        except PermissionError as exc:
            self._error(403, "FORBIDDEN", str(exc))
        except ValueError as exc:
            self._error(400, "INVALID_REQUEST", str(exc))
        except Exception as exc:
            self._error(503, "UPSTREAM_ERROR", str(exc))

    def do_POST(self) -> None:
        path = self._path()
        base = self.app.config.base_path.rstrip("/")
        session = self._session()
        try:
            if path == f"{base}/api/login":
                if not self._origin_csrf_ok(session):
                    self._error(403, "CSRF_OR_ORIGIN", "Origin 或 CSRF 校验失败")
                    return
                locked, retry = self.app.limiter.is_locked(self._client_ip())
                if locked:
                    self._json(
                        429,
                        {"ok": False, "error": {"code": "LOGIN_LOCKED", "message": "登录尝试过多，请稍后再试"}},
                        headers={"Retry-After": str(retry)},
                    )
                    return
                body = self._body_json()
                password = body.get("password")
                if (
                    not isinstance(password, str)
                    or not self.app.secret.password_hash
                    or not verify_password(password, self.app.secret.password_hash)
                ):
                    self.app.limiter.fail(self._client_ip())
                    self._error(401, "INVALID_LOGIN", "密码错误")
                    return
                self.app.limiter.success(self._client_ip())
                new_sid, new_session = self.app.sessions.rotate_authenticated(self._session_id())
                self._json(
                    200,
                    {
                        "ok": True,
                        "csrf_token": new_session["csrf"],
                        "password_change_required": bool(self.app.secret.password_change_required),
                    },
                    headers={"Set-Cookie": self._cookie(new_sid)},
                )
                return
            if not self._require_auth():
                return
            if not self._origin_csrf_ok(session):
                self._error(403, "CSRF_OR_ORIGIN", "Origin 或 CSRF 校验失败")
                return
            if path == f"{base}/api/logout":
                self.app.sessions.delete(self._session_id())
                self._json(200, {"ok": True}, headers={"Set-Cookie": self._cookie("", delete=True)})
                return
            if path == f"{base}/api/password":
                if not self.app.secret.password_change_required:
                    self._error(400, "PASSWORD_CHANGE_NOT_REQUIRED", "当前不需要修改初始密码")
                    return
                body = self._body_json()
                current_password = body.get("current_password")
                new_password = body.get("new_password")
                confirm_password = body.get("confirm_password")
                if (
                    not isinstance(current_password, str)
                    or not self.app.secret.password_hash
                    or not verify_password(current_password, self.app.secret.password_hash)
                ):
                    self._error(401, "INVALID_CURRENT_PASSWORD", "当前密码错误")
                    return
                if not isinstance(new_password, str) or not isinstance(confirm_password, str):
                    self._error(400, "INVALID_PASSWORD", "新密码格式无效")
                    return
                if new_password != confirm_password:
                    self._error(400, "PASSWORD_MISMATCH", "两次新密码不一致")
                    return
                if hmac.compare_digest(new_password, current_password):
                    self._error(400, "PASSWORD_UNCHANGED", "新密码不能与初始密码相同")
                    return
                self.app.change_password(new_password)
                new_sid, new_session = self.app.sessions.rotate_authenticated(self._session_id())
                self._json(
                    200,
                    {
                        "ok": True,
                        "csrf_token": new_session["csrf"],
                        "password_change_required": False,
                    },
                    headers={"Set-Cookie": self._cookie(new_sid)},
                )
                return
            if not self._require_password_change_complete():
                return
            if path == f"{base}/api/security/ip":
                body = self._body_json()
                address = body.get("ip")
                action = body.get("action")
                confirmed = body.get("confirm_ip") == address
                result = self.app.perform_ip_action(
                    address,
                    action,
                    browser_ip=self._client_ip(),
                    confirmed=confirmed,
                )
                self._json(200, {"ok": True, "data": result})
                return
            match = re.fullmatch(re.escape(base) + r"/api/autostart-candidates/([^/]+)/adopt", path)
            if match:
                body = self._body_json()
                if set(body) != {"confirm_candidate_id"}:
                    raise ValueError("确认请求格式无效")
                candidate_id = safe_candidate_id(match.group(1))
                confirmed = body.get("confirm_candidate_id") == candidate_id
                result = self.app.adopt_autostart(candidate_id, confirmed=confirmed)
                self._json(200, {"ok": True, "data": result})
                return
            match = re.fullmatch(re.escape(base) + r"/api/services/([^/]+)/action", path)
            if not match:
                self._error(404, "NOT_FOUND", "API 不存在")
                return
            body = self._body_json()
            action = body.get("action")
            result = self.app.perform_action(match.group(1), action)
            self._json(200, {"ok": True, "data": result})
        except PermissionError as exc:
            self._error(403, "FORBIDDEN", str(exc))
        except ValueError as exc:
            self._error(400, "INVALID_REQUEST", str(exc))
        except Exception as exc:
            self._error(503, "UPSTREAM_ERROR", str(exc))

    def do_PUT(self) -> None:
        self._error(405, "METHOD_NOT_ALLOWED", "不支持此方法")

    def do_DELETE(self) -> None:
        self._error(405, "METHOD_NOT_ALLOWED", "不支持此方法")

    def do_PATCH(self) -> None:
        self._error(405, "METHOD_NOT_ALLOWED", "不支持此方法")


def private_toml(secret: SecretConfig) -> str:
    users = ", ".join(str(item) for item in sorted(secret.allowed_user_ids))
    chats = ", ".join(str(item) for item in sorted(secret.allowed_chat_ids))
    return (
        "[auth]\n"
        f'password_hash = {json.dumps(secret.password_hash)}\n'
        f"password_change_required = {'true' if secret.password_change_required else 'false'}\n"
        f'session_secret = {json.dumps(secret.session_secret)}\n\n'
        "[fleet]\n"
        f'read_key = {json.dumps(secret.fleet_read_key)}\n\n'
        "[telegram]\n"
        f"enabled = {'true' if secret.telegram_enabled else 'false'}\n"
        f'bot_token = {json.dumps(secret.bot_token)}\n'
        f"allowed_user_ids = [{users}]\n"
        f"allowed_chat_ids = [{chats}]\n"
    )


def write_private(path: Path, secret: SecretConfig, group_name: str = "vpsops") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, 0o600)
    try:
        os.write(fd, private_toml(secret).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    os.chmod(path, 0o640)
    try:
        shutil.chown(path, user="root", group=group_name)
    except (LookupError, PermissionError):
        if os.geteuid() == 0:
            raise


def initialize_private(path: Path, group_name: str = "vpsops") -> None:
    secret = SecretConfig.load(path)
    if not secret.session_secret:
        secret.session_secret = secrets.token_urlsafe(48)
    write_private(path, secret, group_name)
    print(f"已初始化私密配置：{path}（未设置登录密码）")


def configure_password(path: Path, group_name: str = "vpsops", *, force_change: bool = False) -> None:
    secret = SecretConfig.load(path)
    if not secret.session_secret:
        secret.session_secret = secrets.token_urlsafe(48)
    first = getpass.getpass("输入管理台新密码（至少 12 个字符）：")
    second = getpass.getpass("再次输入新密码：")
    if not hmac.compare_digest(first, second):
        raise SystemExit("两次密码不一致，未写入")
    secret.password_hash = make_password_hash(first)
    if force_change:
        secret.password_change_required = True
    first = second = ""
    write_private(path, secret, group_name)
    print("登录密码散列已写入私密配置；明文未保存。")


def configure_fleet_read_key(path: Path, group_name: str = "vpsops") -> None:
    secret = SecretConfig.load(path)
    if not secret.session_secret:
        secret.session_secret = secrets.token_urlsafe(48)
    first = getpass.getpass("输入只读 Fleet API key（至少 32 个字符）：").strip()
    second = getpass.getpass("再次输入只读 Fleet API key：").strip()
    if len(first) < 32:
        raise SystemExit("Fleet API key 至少需要 32 个字符，未写入")
    if not hmac.compare_digest(first, second):
        raise SystemExit("两次 Fleet API key 不一致，未写入")
    secret.fleet_read_key = first
    first = second = ""
    write_private(path, secret, group_name)
    print("Fleet 只读 API key 已写入私密配置；明文未保存。")


def configure_fleet_read_key_stdin(path: Path, group_name: str = "vpsops") -> None:
    secret = SecretConfig.load(path)
    if not secret.session_secret:
        secret.session_secret = secrets.token_urlsafe(48)
    key = sys.stdin.readline().strip()
    if len(key) < 32:
        raise SystemExit("Fleet API key 至少需要 32 个字符，未写入")
    secret.fleet_read_key = key
    key = ""
    write_private(path, secret, group_name)
    print("Fleet 只读 API key 已写入私密配置；明文未保存。")


def configure_telegram_token(path: Path, group_name: str = "vpsops") -> None:
    secret = SecretConfig.load(path)
    if not secret.session_secret:
        secret.session_secret = secrets.token_urlsafe(48)
    token = getpass.getpass("输入 Telegram Bot Token：").strip()
    if not token:
        raise SystemExit("Token 为空，未写入")
    secret.bot_token = token
    secret.telegram_enabled = True
    token = ""
    write_private(path, secret, group_name)
    print("Telegram Bot Token 已写入；Bot 可开始记录未授权私聊候选 ID。")


def authorize_telegram(path: Path, group_name: str = "vpsops") -> None:
    secret = SecretConfig.load(path)
    if not secret.bot_token:
        raise SystemExit("尚未配置 Bot Token")
    user_raw = input("允许的数字 user ID：").strip()
    chat_raw = input("允许的数字私聊 chat ID：").strip()
    user_id, chat_id = int(user_raw), int(chat_raw)
    if user_id <= 0 or chat_id == 0:
        raise SystemExit("ID 必须是有效数字")
    secret.allowed_user_ids = {user_id}
    secret.allowed_chat_ids = {chat_id}
    secret.telegram_enabled = True
    write_private(path, secret, group_name)
    print("已写入允许的 Telegram 数字 user ID 和私聊 chat ID。")


def show_candidates(data_dir: Path) -> None:
    path = data_dir / "telegram_candidates.json"
    try:
        candidates = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print("尚无候选账号。先让 Bot 收到私聊 /start。")
        return
    for item in candidates:
        print(
            f"{item.get('seen_at')} user_id={item.get('user_id')} chat_id={item.get('chat_id')} "
            f"name={bounded_text(item.get('first_name'), 60)} username={bounded_text(item.get('username'), 60)}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="vpsops VPS 运维管理台")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--private-config", type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--initialize-private", action="store_true")
    group.add_argument("--configure-password", action="store_true")
    parser.add_argument(
        "--force-password-change",
        action="store_true",
        help="设置密码后要求首次网页登录先修改密码",
    )
    group.add_argument("--configure-telegram-token", action="store_true")
    group.add_argument("--configure-fleet-read-key", action="store_true")
    group.add_argument("--configure-fleet-read-key-stdin", action="store_true")
    group.add_argument("--authorize-telegram", action="store_true")
    group.add_argument("--show-telegram-candidates", action="store_true")
    group.add_argument("--check-config", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = VpsOpsConfig.from_files(args.config, args.private_config)
    if args.initialize_private:
        initialize_private(args.private_config, config.private_group)
        return 0
    if args.configure_password:
        configure_password(
            args.private_config,
            config.private_group,
            force_change=args.force_password_change,
        )
        return 0
    if args.configure_telegram_token:
        configure_telegram_token(args.private_config, config.private_group)
        return 0
    if args.configure_fleet_read_key:
        configure_fleet_read_key(args.private_config, config.private_group)
        return 0
    if args.configure_fleet_read_key_stdin:
        configure_fleet_read_key_stdin(args.private_config, config.private_group)
        return 0
    if args.authorize_telegram:
        authorize_telegram(args.private_config, config.private_group)
        return 0
    if args.show_telegram_candidates:
        show_candidates(config.data_dir)
        return 0
    secret = SecretConfig.load(args.private_config)
    if args.check_config:
        if not secret.session_secret:
            raise SystemExit("私密配置缺少 session_secret")
        _, geoip_status = GeoIPResolver(
            config.geoip_database_path,
            enabled=config.geoip_enabled,
            database_label=config.geoip_database_label,
            city_names_path=config.geoip_city_names_path,
        ).resolve_many(["1.1.1.1"])
        if config.geoip_enabled and not geoip_status.get("available"):
            raise SystemExit(f"GeoIP 配置检查失败：{geoip_status.get('message') or '未知错误'}")
        if config.geoip_enabled and not geoip_status.get("chinese_names_available"):
            raise SystemExit(
                f"GeoIP 中文地名检查失败："
                f"{geoip_status.get('chinese_names_message') or '未知错误'}"
            )
        print("配置检查通过")
        return 0
    if not secret.session_secret:
        raise SystemExit("私密配置未初始化")
    application = VpsOpsApplication(config, secret)
    server = VpsOpsHTTPServer((config.bind, config.port), application)
    stop_event = threading.Event()

    def stop_handler(_signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    if config.history_enabled:
        application.resource_history.start()
        application.traffic_history.start()
    application.telegram.start()
    print(f"{config.program_id} {VERSION} listening on {config.bind}:{config.port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        application.telegram.stop()
        application.resource_history.stop()
        application.traffic_history.stop()
        server.server_close()
    return 0


ManagerConfig = VpsOpsConfig
ManagerApplication = VpsOpsApplication
ManagerHTTPServer = VpsOpsHTTPServer
ManagerHandler = VpsOpsHandler


if __name__ == "__main__":
    raise SystemExit(main())
