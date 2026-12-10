#!/usr/bin/python3 -I
"""Single-host, registry-gated systemd control tool.

This file intentionally uses only the Python standard library.  Its public
inputs are service IDs from the fixed registry; callers can never supply a
systemd unit, PID, path, or shell fragment.

Registry schema (versioned envelope recommended)::

    {
      "schema": "vpsops.services.v1",
      "services": [
        {
          "id": "demo-web",
          "name": "Demo Web",
          "unit": "aiapp-demo-web.service",
          "risk_class": "readonly",
          "exposure": "public",
          "public_path": "/demo-web/",
          "frontend_url": "https://example.invalid/demo-web/",
          "retired_reason": "仅在显式停用时存在",
          "retired_at": "2026-08-30T00:00:00Z",
          "autostart": true,
          "runtime_expected_state": "active",
          "bind": "127.0.0.1",
          "port": 8101,
          "health_path": "/health",
          "health_status_codes": [200]
        }
      ]
    }

``unit`` is optional, but when present it must exactly equal the unit derived
from ``id``.  ``runtime_expected_state`` is the declared normal-period state
(``active`` or ``stopped``) used by doctor; ``autostart`` is only the boot
activation declaration matched with systemd ``enabled``.  Health checks are
restricted to loopback HTTP endpoints.  ``retired_reason`` and ``retired_at``
are an optional pair written by ``stop --retire``.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import argparse
import copy
import errno
import fcntl
import getpass
import grp
import json
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence


SCHEMA = "vpsopsctl.v1"
REGISTRY_SCHEMA = "vpsops.services.v1"
OPERATION_SCHEMA = "vpsopsctl.operation.v1"
REGISTRY_PATH = Path("/srv/hostops/ops/registry/services.json")
HISTORY_PATH = Path("/srv/hostops/ops/history/operations.jsonl")
LOCK_PATH = Path("/run/lock/vpsopsctl-operation.lock")
SHARED_PYTHON_DIR = Path("/srv/hostops/shared/python/current")
BACKUPS_DIR = Path("/srv/hostops/backups")
AUTOSTART_CANDIDATES_PATH = Path("/srv/hostops/ops/registry/autostart_candidates.json")
MANAGED_DESCRIPTOR_DIR = Path("/srv/hostops/ops/managed-services")
SYSTEMD_UNIT_DIR = Path("/etc/systemd/system")
APPS_ROOT = Path("/srv/hostops/apps")
SERVICE_LAUNCHER_PATH = Path("__HOSTOPS_LAUNCHER__")
SYSTEM_PYTHON = Path("/usr/bin/python3")
NODE_BINARY = Path("/opt/node/current/bin/node")
SYSTEMCTL = "/usr/bin/systemctl"
JOURNALCTL = "/usr/bin/journalctl"
STARTUP_HEALTH_TIMEOUT_SECONDS = 10.0
STARTUP_HEALTH_POLL_INTERVAL_SECONDS = 0.5

SERVICE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,125}[a-z0-9])?$")
CANDIDATE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$")
SAFE_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")
SAFE_ENTRYPOINT_RE = re.compile(r"^[A-Za-z0-9_./-]{1,240}$")
SAFE_HEALTH_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")
PUBLIC_PATH_RE = re.compile(r"^/[a-z0-9]+(?:-[a-z0-9]+)*/$")
RESERVED_PUBLIC_PATHS = {"/", "/health", "/health/", "/hostops/"}
MANAGEMENT_PUBLIC_PATH = "/hostops/"
MANAGEMENT_SERVICE_ID = "hostops"
ENABLED_STATES = {"enabled", "enabled-runtime"}
WRITE_ACTIONS = {"start", "stop", "restart", "enable", "disable"}
RETIREMENT_REASON_MAX_LENGTH = 500
RETIREMENT_AT_MAX_LENGTH = 64
RUNTIME_EXPECTED_STATES = {"active", "stopped"}
def local_policy():
    path = Path("/etc/hostops/control-policy.toml")
    try:
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode):
                raise ValueError("控制策略需要 root 所有且仅允许 root 写入")
            policy = tomllib.load(stream)
    except FileNotFoundError:
        return {}, frozenset()
    dependencies = policy.get("start_dependencies", {})
    stopped = policy.get("legacy_stopped_services", [])
    def valid_list(items):
        return isinstance(items, list) and all(isinstance(item, str) and SERVICE_ID_RE.fullmatch(item) for item in items)
    if not isinstance(dependencies, dict) or not valid_list(stopped) or not all(
        SERVICE_ID_RE.fullmatch(key) and valid_list(items) for key, items in dependencies.items()
    ):
        raise ValueError("服务依赖或历史停用清单格式无效")
    return dependencies, frozenset(stopped)


DECLARED_START_DEPENDENCIES, LEGACY_STOPPED_SERVICE_IDS = local_policy()
RISK_CLASSES = {"readonly", "product_write", "trading_write"}
EXPOSURES = {"private", "public"}
AUTOSTART_CANDIDATE_SCHEMA = "vpsops.autostart-candidates.v1"
MANAGED_LAUNCH_SCHEMA = "vpsops.managed-launch.v1"
RUNTIME_PROFILES = {"python", "node", "binary"}
RESOURCE_PROFILES = {
    "small": {"memory_max": "256M", "cpu_quota": "50%", "tasks_max": 128, "nofile": 4096},
    "standard": {"memory_max": "512M", "cpu_quota": "100%", "tasks_max": 256, "nofile": 8192},
    "large": {"memory_max": "1G", "cpu_quota": "200%", "tasks_max": 512, "nofile": 16384},
}
WRITABLE_DIRECTORY_NAMES = {"data", "runtime", "logs"}
SENSITIVE_ARGUMENT_RE = re.compile(r"(?i)(?:password|passwd|secret|token|api[-_]?key)")
SYSTEMD_PROPERTIES = (
    "Job",
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "NRestarts",
    "ExecMainStatus",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def clipped(value: str, limit: int = 800) -> str:
    value = value.strip()
    if len(value) <= limit:
        return value
    return value[:limit] + "..."


def declared_runtime_state(value: str | None) -> str:
    return value if value in RUNTIME_EXPECTED_STATES else "unknown"


def runtime_alignment(
    runtime_expected_state: str | None,
    *,
    query_ok: bool,
    active: bool,
) -> dict[str, str]:
    """Compare the registry's desired runtime state with actual ActiveState.

    systemd enabled/disabled and registry ``autostart`` are deliberately not
    part of this comparison: they describe boot activation, while
    ``runtime_expected_state`` describes the normal running period.
    """
    if not query_ok:
        return {"code": "unknown", "label": "实际态未知"}
    if runtime_expected_state not in RUNTIME_EXPECTED_STATES:
        return {"code": "undeclared", "label": "未声明"}
    if runtime_expected_state == "active" and not active:
        return {"code": "expected_running_but_stopped", "label": "该跑没跑"}
    if runtime_expected_state == "stopped" and active:
        return {"code": "unexpectedly_active", "label": "不该跑却跑着"}
    return {"code": "consistent", "label": "一致"}


def boot_alignment(
    autostart: bool | None,
    *,
    query_ok: bool,
    enabled: bool,
) -> dict[str, str]:
    """Compare the boot-autostart declaration with systemd UnitFileState."""
    if not query_ok:
        return {"code": "unknown", "label": "开机态未知"}
    if autostart is None:
        return {"code": "undeclared", "label": "未声明"}
    if autostart and not enabled:
        return {"code": "expected_enabled_but_disabled", "label": "该开机自启却没开"}
    if not autostart and enabled:
        return {"code": "unexpectedly_enabled", "label": "声明不开机自启却开着"}
    return {"code": "consistent", "label": "一致"}


def validate_retirement_reason(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > RETIREMENT_REASON_MAX_LENGTH
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise CtlError("INVALID_RETIREMENT_REASON", "停用原因必须是 1 到 500 个不含控制字符的文本")
    return value.strip()


def validate_retired_at(value: Any, *, service_id: str) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > RETIREMENT_AT_MAX_LENGTH
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 retired_at 格式无效")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 retired_at 必须是 ISO-8601 时间") from exc
    if parsed.tzinfo is None:
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 retired_at 必须包含时区")
    return value


class CtlError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        recommended_action: str | None = None,
        details: Mapping[str, Any] | None = None,
        exit_code: int = 2,
        changed: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.recommended_action = recommended_action
        self.details = dict(details or {})
        self.exit_code = exit_code
        self.changed = changed


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    unit: str
    risk_class: str | None
    autostart: bool | None
    runtime_expected_state: str | None
    retired_reason: str | None
    retired_at: str | None
    exposure: str | None
    public_path: str | None
    frontend_url: str | None
    bind: str | None
    port: int | None
    health_url: str | None
    health_status_codes: tuple[int, ...]
    health_timeout_seconds: float

    def public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "unit": self.unit,
            "risk_class": self.risk_class,
            "autostart": self.autostart,
            "runtime_expected_state": self.runtime_expected_state,
            "declared_state": declared_runtime_state(self.runtime_expected_state),
            "retired_reason": self.retired_reason,
            "retired_at": self.retired_at,
            "exposure": self.exposure,
            "public_path": self.public_path,
            "frontend_url": self.frontend_url,
            "bind": self.bind,
            "port": self.port,
            "health_configured": self.health_url is not None,
        }


@dataclass(frozen=True)
class AutostartCandidate:
    id: str
    name: str
    risk_class: str
    runtime_profile: str
    resource_profile: str
    app_dir: Path
    entrypoint_path: Path
    argv: tuple[str, ...]
    writable_paths: tuple[Path, ...]
    exposure: str
    public_path: str | None
    bind: str | None
    port: int | None
    health_path: str | None
    health_status_codes: tuple[int, ...]

    @property
    def unit(self) -> str:
        return derived_unit(self.id)

    def registry_item(self) -> dict[str, Any]:
        item: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "unit": self.unit,
            "risk_class": self.risk_class,
            "exposure": self.exposure,
            "autostart": True,
            "runtime_expected_state": "active",
        }
        if self.bind is not None:
            item["bind"] = self.bind
        if self.port is not None:
            item["port"] = self.port
        if self.public_path is not None:
            item["public_path"] = self.public_path
        if self.health_path is not None:
            item["health_path"] = self.health_path
            item["health_status_codes"] = list(self.health_status_codes)
        return item

    def public_dict(self, *, state: str, reason: str | None = None) -> dict[str, Any]:
        # Never expose paths, argv, accounts or unit details to the browser.
        return {
            "id": self.id,
            "name": self.name,
            "risk_class": self.risk_class,
            "exposure": self.exposure,
            "state": state,
            "ready": state == "ready",
            "reason": reason,
        }


class CommandRunner:
    """Small injectable subprocess boundary.  Never invokes a shell."""

    def run(self, argv: Sequence[str], *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            return subprocess.CompletedProcess(list(argv), 127, "", str(exc))
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(list(argv), 124, "", "command timed out")
        except OSError as exc:
            return subprocess.CompletedProcess(list(argv), 126, "", str(exc))


HealthChecker = Callable[[Service], dict[str, Any]]


@dataclass(frozen=True)
class ServiceAccount:
    name: str
    uid: int
    gid: int
    group: str
    shell: str


def resolve_service_account(name: str) -> ServiceAccount:
    try:
        account = pwd.getpwnam(name)
        group = grp.getgrgid(account.pw_gid)
    except KeyError as exc:
        raise CtlError("SERVICE_USER_MISSING", f"程序 {name} 还没有独立运行用户") from exc
    return ServiceAccount(
        name=name,
        uid=account.pw_uid,
        gid=account.pw_gid,
        group=group.gr_name,
        shell=account.pw_shell,
    )


@dataclass
class Context:
    registry_path: Path = REGISTRY_PATH
    history_path: Path = HISTORY_PATH
    lock_path: Path = LOCK_PATH
    shared_python_dir: Path = SHARED_PYTHON_DIR
    backups_dir: Path = BACKUPS_DIR
    autostart_candidates_path: Path = AUTOSTART_CANDIDATES_PATH
    managed_descriptor_dir: Path = MANAGED_DESCRIPTOR_DIR
    systemd_unit_dir: Path = SYSTEMD_UNIT_DIR
    apps_root: Path = APPS_ROOT
    service_launcher_path: Path = SERVICE_LAUNCHER_PATH
    system_python_path: Path = SYSTEM_PYTHON
    node_binary_path: Path = NODE_BINARY
    proc_root: Path = Path("/proc")
    filesystem_path: Path = Path("/")
    proc_meminfo_path: Path = Path("/proc/meminfo")
    reboot_required_path: Path = Path("/var/run/reboot-required")
    systemctl_bin: str = SYSTEMCTL
    journalctl_bin: str = JOURNALCTL
    runner: Any = field(default_factory=CommandRunner)
    account_resolver: Callable[[str], ServiceAccount] = field(default=resolve_service_account)
    expected_root_uid: int = 0
    expected_root_gid: int = 0
    health_checker: HealthChecker = field(default=lambda service: default_health_check(service))
    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    startup_health_timeout_seconds: float = STARTUP_HEALTH_TIMEOUT_SECONDS
    startup_health_poll_interval_seconds: float = STARTUP_HEALTH_POLL_INTERVAL_SECONDS


def validate_service_id(value: Any, *, source: str) -> str:
    if not isinstance(value, str):
        raise CtlError("INVALID_SERVICE_ID", f"{source} 必须是字符串服务 ID")
    if value.isdecimal():
        raise CtlError("PID_NOT_ALLOWED", "不接受 PID；请提供 registry 中的服务 ID")
    if not SERVICE_ID_RE.fullmatch(value):
        raise CtlError(
            "INVALID_SERVICE_ID",
            "服务 ID 只能包含小写字母、数字和连字符，且不能包含路径、unit 后缀或控制字符",
        )
    return value


def derived_unit(service_id: str) -> str:
    return f"aiapp-{service_id}.service"


def validate_health_url(url: Any) -> str:
    if not isinstance(url, str) or len(url) > 500 or any(ord(ch) < 32 for ch in url):
        raise CtlError("INVALID_REGISTRY", "health URL 格式无效")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}:
        raise CtlError("INVALID_REGISTRY", "health URL 只能使用回环地址上的 http")
    if parsed.username or parsed.password or parsed.fragment or parsed.query:
        raise CtlError("INVALID_REGISTRY", "health URL 不得包含凭据、查询参数或片段")
    if parsed.port is None or not (1 <= parsed.port <= 65535):
        raise CtlError("INVALID_REGISTRY", "health URL 必须包含有效端口")
    path = parsed.path or "/"
    if not SAFE_HEALTH_PATH_RE.fullmatch(path) or ".." in urllib.parse.unquote(path).split("/"):
        raise CtlError("INVALID_REGISTRY", "health path 含不安全字符")
    return url


def _optional_string(item: Mapping[str, Any], key: str, *, max_length: int = 200) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > max_length or any(ord(ch) < 32 for ch in value):
        raise CtlError("INVALID_REGISTRY", f"registry 字段 {key} 格式无效")
    return value


def validate_public_path(value: Any, *, service_id: str) -> str:
    """Validate the canonical, single-segment Caddy path for a public service."""
    if not isinstance(value, str):
        raise CtlError(
            "INVALID_REGISTRY_PUBLIC_PATH",
            f"public 服务 {service_id} 必须声明 public_path",
        )
    # /vpsops/ 是平台管理保留路径。只有用户明确授权、固定 ID 的管理控制台
    # 可以占用；普通项目仍不能通过放宽通用 slug 校验绕过该边界。
    if value == MANAGEMENT_PUBLIC_PATH and service_id == MANAGEMENT_SERVICE_ID:
        return value
    if value in RESERVED_PUBLIC_PATHS:
        raise CtlError(
            "INVALID_REGISTRY_PUBLIC_PATH",
            f"public 服务 {service_id} 的 public_path {value!r} 是保留路径",
        )
    if len(value) > 65 or not PUBLIC_PATH_RE.fullmatch(value):
        raise CtlError(
            "INVALID_REGISTRY_PUBLIC_PATH",
            f"public 服务 {service_id} 的 public_path 必须是 ASCII 小写单段 slug，格式如 /heatmap/",
        )
    return value


def validate_frontend_url(value: Any, *, service_id: str) -> str | None:
    """Validate an optional user-facing HTTPS URL independently from health exposure."""
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 500
        or any(ord(character) < 33 or ord(character) == 127 for character in value)
    ):
        raise CtlError("INVALID_REGISTRY_FRONTEND_URL", f"服务 {service_id} 的 frontend_url 格式无效")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise CtlError(
            "INVALID_REGISTRY_FRONTEND_URL",
            f"服务 {service_id} 的 frontend_url 端口无效",
        ) from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise CtlError(
            "INVALID_REGISTRY_FRONTEND_URL",
            f"服务 {service_id} 的 frontend_url 必须是无凭据、查询参数和片段的绝对 HTTPS URL",
        )
    return value


def parse_service(item: Any) -> Service:
    if not isinstance(item, dict):
        raise CtlError("INVALID_REGISTRY", "registry services 每项必须是对象")
    service_id = validate_service_id(item.get("id"), source="registry id")
    unit = derived_unit(service_id)
    declared_unit = item.get("unit")
    if declared_unit is not None and declared_unit != unit:
        raise CtlError(
            "INVALID_REGISTRY_UNIT",
            f"服务 {service_id} 的 unit 必须固定为 {unit}",
        )

    name = item.get("name", service_id)
    if not isinstance(name, str) or not SAFE_NAME_RE.fullmatch(name):
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 name 格式无效")

    risk_class = item.get("risk_class")
    if risk_class not in RISK_CLASSES:
        raise CtlError(
            "INVALID_REGISTRY_RISK_CLASS",
            f"服务 {service_id} 的 risk_class 必填且只能是 readonly/product_write/trading_write",
        )
    autostart = item.get("autostart")
    if autostart is not None and not isinstance(autostart, bool):
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 autostart 必须是布尔值")
    runtime_expected_state = item.get("runtime_expected_state")
    if runtime_expected_state not in RUNTIME_EXPECTED_STATES:
        raise CtlError(
            "INVALID_REGISTRY_RUNTIME_EXPECTATION",
            f"服务 {service_id} 必须声明 runtime_expected_state=active 或 stopped",
        )
    retired_reason = _optional_string(
        item,
        "retired_reason",
        max_length=RETIREMENT_REASON_MAX_LENGTH,
    )
    retired_at = validate_retired_at(item.get("retired_at"), service_id=service_id)
    if (retired_reason is None) != (retired_at is None):
        raise CtlError(
            "INVALID_REGISTRY",
            f"服务 {service_id} 的 retired_reason 与 retired_at 必须同时存在或同时省略",
        )
    exposure = item.get("exposure")
    if exposure not in EXPOSURES:
        raise CtlError(
            "INVALID_REGISTRY_EXPOSURE",
            f"服务 {service_id} 的 exposure 必填且只能是 private/public",
        )
    bind = _optional_string(item, "bind", max_length=100)

    port = item.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 port 无效")
    if exposure == "public" and (bind not in {"127.0.0.1", "::1"} or port is None):
        raise CtlError(
            "UNSAFE_PUBLIC_BIND",
            f"public 服务 {service_id} 必须声明回环 bind（127.0.0.1/::1）和有效 port，由 Caddy 对外提供 HTTPS",
        )
    if exposure == "public":
        public_path = validate_public_path(item.get("public_path"), service_id=service_id)
    else:
        if "public_path" in item:
            raise CtlError(
                "INVALID_REGISTRY_PUBLIC_PATH",
                f"private 服务 {service_id} 不得声明 public_path",
            )
        public_path = None
    frontend_url = validate_frontend_url(item.get("frontend_url"), service_id=service_id)

    nested_health = item.get("health")
    if nested_health is None:
        nested_health = {}
    if not isinstance(nested_health, dict):
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health 必须是对象")

    health_url = nested_health.get("url", item.get("health_url"))
    health_path = nested_health.get("path", item.get("health_path"))
    if health_url is None and health_path is not None:
        if bind not in {"127.0.0.1", "::1"} or port is None:
            raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health_path 需要回环 bind 和有效 port")
        if not isinstance(health_path, str) or not SAFE_HEALTH_PATH_RE.fullmatch(health_path):
            raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health_path 无效")
        if ".." in urllib.parse.unquote(health_path).split("/"):
            raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health_path 不安全")
        host = f"[{bind}]" if bind == "::1" else bind
        health_url = f"http://{host}:{port}{health_path}"
    if health_url is not None:
        health_url = validate_health_url(health_url)

    status_codes = nested_health.get("status_codes", item.get("health_status_codes", [200]))
    if not isinstance(status_codes, list) or not status_codes:
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health_status_codes 无效")
    parsed_codes: list[int] = []
    for code in status_codes:
        if isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599:
            raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health_status_codes 无效")
        parsed_codes.append(code)

    timeout_value = nested_health.get("timeout_seconds", item.get("health_timeout_seconds", 2.0))
    if isinstance(timeout_value, bool) or not isinstance(timeout_value, (int, float)):
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health timeout 无效")
    timeout_seconds = float(timeout_value)
    if not 0.1 <= timeout_seconds <= 10.0:
        raise CtlError("INVALID_REGISTRY", f"服务 {service_id} 的 health timeout 必须在 0.1 到 10 秒")

    return Service(
        id=service_id,
        name=name,
        unit=unit,
        risk_class=risk_class,
        autostart=autostart,
        runtime_expected_state=runtime_expected_state,
        retired_reason=retired_reason,
        retired_at=retired_at,
        exposure=exposure,
        public_path=public_path,
        frontend_url=frontend_url,
        bind=bind,
        port=port,
        health_url=health_url,
        health_status_codes=tuple(sorted(set(parsed_codes))),
        health_timeout_seconds=timeout_seconds,
    )


def load_registry(path: Path) -> list[Service]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise CtlError(
            "REGISTRY_NOT_FOUND",
            f"服务 registry 不存在：{path}",
            recommended_action="先由初始化流程生成并校验服务 registry",
        ) from exc
    except OSError as exc:
        raise CtlError("REGISTRY_UNREADABLE", f"无法读取服务 registry：{clipped(str(exc))}") from exc
    try:
        raw = json.loads(raw_text)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise CtlError("REGISTRY_INVALID_JSON", f"服务 registry 不是有效 JSON：{exc}") from exc
    if not isinstance(raw, dict):
        raise CtlError("INVALID_REGISTRY", "registry 顶层必须是对象")
    if raw.get("schema") != REGISTRY_SCHEMA:
        raise CtlError(
            "UNSUPPORTED_REGISTRY_SCHEMA",
            f"registry schema 必须严格等于 {REGISTRY_SCHEMA}",
        )
    if not isinstance(raw.get("services"), list):
        raise CtlError("INVALID_REGISTRY", "registry 顶层必须包含 services 数组")
    services = [parse_service(item) for item in raw["services"]]
    seen: set[str] = set()
    seen_public_paths: dict[str, str] = {}
    for service in services:
        if service.id in seen:
            raise CtlError("DUPLICATE_SERVICE", f"registry 存在重复服务 ID：{service.id}")
        seen.add(service.id)
        if service.public_path is not None:
            previous_id = seen_public_paths.get(service.public_path)
            if previous_id is not None:
                raise CtlError(
                    "DUPLICATE_PUBLIC_PATH",
                    f"registry 的 public_path {service.public_path} 被 {previous_id} 和 {service.id} 重复声明",
                )
            seen_public_paths[service.public_path] = service.id
    return sorted(services, key=lambda service: service.id)


def lookup_service(services: Iterable[Service], requested: Any) -> Service:
    service_id = validate_service_id(requested, source="服务 ID")
    for service in services:
        if service.id == service_id:
            return service
    raise CtlError(
        "UNKNOWN_SERVICE",
        f"服务不在 registry 白名单中：{service_id}",
        recommended_action="先运行 vpsopsctl list 查看允许管理的服务",
    )


def validate_candidate_id(value: Any) -> str:
    if not isinstance(value, str) or not CANDIDATE_ID_RE.fullmatch(value):
        raise CtlError("INVALID_CANDIDATE_ID", "候选程序 ID 格式无效")
    if value == MANAGEMENT_SERVICE_ID:
        raise CtlError("MANAGEMENT_SERVICE_PROTECTED", "管理平台不能通过业务程序接管流程修改")
    return value


def _candidate_optional_string(item: Mapping[str, Any], key: str, *, max_length: int = 200) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > max_length or any(ord(ch) < 32 for ch in value):
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序字段 {key} 格式无效")
    return value


def parse_autostart_candidate(item: Any, ctx: Context) -> AutostartCandidate:
    if not isinstance(item, dict):
        raise CtlError("INVALID_AUTOSTART_CATALOG", "candidates 每项必须是对象")
    allowed_keys = {
        "id", "name", "risk_class", "boot_safe", "runtime_profile", "resource_profile",
        "entrypoint", "arguments", "writable_directories", "exposure", "public_path",
        "bind", "port", "health_path", "health_status_codes",
    }
    unknown_keys = sorted(set(item) - allowed_keys)
    if unknown_keys:
        raise CtlError("INVALID_AUTOSTART_CATALOG", "候选程序包含未允许字段")

    candidate_id = validate_candidate_id(item.get("id"))
    name = item.get("name", candidate_id)
    if not isinstance(name, str) or not SAFE_NAME_RE.fullmatch(name):
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 的名称无效")
    risk_class = item.get("risk_class")
    if risk_class not in RISK_CLASSES:
        raise CtlError(
            "INVALID_AUTOSTART_CATALOG",
            f"候选程序 {candidate_id} 的风险等级无效",
        )
    if item.get("boot_safe") is not True:
        raise CtlError("BOOT_SAFETY_NOT_APPROVED", f"候选程序 {candidate_id} 未通过开机运行审核")
    runtime_profile = item.get("runtime_profile")
    if runtime_profile not in RUNTIME_PROFILES:
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 的运行类型无效")
    resource_profile = item.get("resource_profile", "small")
    if resource_profile not in RESOURCE_PROFILES:
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 的资源档位无效")

    entrypoint = item.get("entrypoint")
    if (
        not isinstance(entrypoint, str)
        or not SAFE_ENTRYPOINT_RE.fullmatch(entrypoint)
        or entrypoint.startswith("/")
        or ".." in Path(entrypoint).parts
        or Path(entrypoint).name in {"", ".", ".."}
    ):
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 的入口无效")
    arguments = item.get("arguments", [])
    if not isinstance(arguments, list) or len(arguments) > 24:
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 的启动参数无效")
    parsed_arguments: list[str] = []
    for argument in arguments:
        if (
            not isinstance(argument, str)
            or not argument
            or len(argument) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in argument)
            or SENSITIVE_ARGUMENT_RE.search(argument)
        ):
            raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 含不安全启动参数")
        parsed_arguments.append(argument)

    writable_names = item.get("writable_directories", [])
    if (
        not isinstance(writable_names, list)
        or len(writable_names) > len(WRITABLE_DIRECTORY_NAMES)
        or any(name not in WRITABLE_DIRECTORY_NAMES for name in writable_names)
        or len(set(writable_names)) != len(writable_names)
    ):
        raise CtlError("INVALID_AUTOSTART_CATALOG", f"候选程序 {candidate_id} 的可写目录声明无效")

    app_root = ctx.apps_root / candidate_id
    app_dir = app_root / "app"
    entrypoint_path = app_dir / entrypoint
    if runtime_profile == "python":
        executable = ctx.shared_python_dir / "bin" / "python"
    elif runtime_profile == "node":
        executable = ctx.node_binary_path
    else:
        executable = entrypoint_path
    argv = (str(executable), str(entrypoint_path), *parsed_arguments) if runtime_profile != "binary" else (
        str(entrypoint_path), *parsed_arguments
    )

    registry_item: dict[str, Any] = {
        "id": candidate_id,
        "name": name,
        "risk_class": risk_class,
        "exposure": item.get("exposure"),
        "autostart": True,
        "runtime_expected_state": "active",
    }
    for key in ("public_path", "bind", "port", "health_path", "health_status_codes"):
        if key in item:
            registry_item[key] = item[key]
    parsed_service = parse_service(registry_item)
    if parsed_service.exposure != "private":
        raise CtlError(
            "AUTOSTART_PUBLIC_EXPOSURE_NOT_ALLOWED",
            f"候选程序 {candidate_id} 需要公网入口，必须先单独完成路由审核",
        )
    health_path = _candidate_optional_string(item, "health_path", max_length=240)
    return AutostartCandidate(
        id=candidate_id,
        name=name,
        risk_class=risk_class,
        runtime_profile=runtime_profile,
        resource_profile=resource_profile,
        app_dir=app_dir,
        entrypoint_path=entrypoint_path,
        argv=tuple(argv),
        writable_paths=tuple(app_root / name for name in sorted(writable_names)),
        exposure=parsed_service.exposure or "private",
        public_path=parsed_service.public_path,
        bind=parsed_service.bind,
        port=parsed_service.port,
        health_path=health_path,
        health_status_codes=parsed_service.health_status_codes,
    )


def _require_root_owned_regular(path: Path, ctx: Context, *, label: str, executable: bool = False) -> os.stat_result:
    try:
        file_stat = path.lstat()
    except OSError as exc:
        raise CtlError("AUTOSTART_PREREQUISITE_MISSING", f"{label}尚未就绪") from exc
    if not stat.S_ISREG(file_stat.st_mode) or stat.S_ISLNK(file_stat.st_mode):
        raise CtlError("UNSAFE_AUTOSTART_PREREQUISITE", f"{label}类型不安全")
    if file_stat.st_uid != ctx.expected_root_uid or file_stat.st_mode & 0o022:
        raise CtlError("UNSAFE_AUTOSTART_PREREQUISITE", f"{label}所有权或权限不安全")
    if executable and not file_stat.st_mode & 0o111:
        raise CtlError("AUTOSTART_PREREQUISITE_MISSING", f"{label}不可执行")
    return file_stat


def _require_trusted_executable(path: Path, ctx: Context, *, label: str) -> None:
    try:
        link_stat = path.lstat()
        # Symlink write bits are not meaningful on Linux (normally 0777); its
        # root ownership plus the resolved target's mode is the trust boundary.
        if link_stat.st_uid != ctx.expected_root_uid or (
            not stat.S_ISLNK(link_stat.st_mode) and link_stat.st_mode & 0o022
        ):
            raise CtlError("UNSAFE_AUTOSTART_PREREQUISITE", f"{label}权限不安全")
        resolved = path.resolve(strict=True)
    except CtlError:
        raise
    except OSError as exc:
        raise CtlError("AUTOSTART_PREREQUISITE_MISSING", f"{label}尚未就绪") from exc
    _require_root_owned_regular(resolved, ctx, label=label, executable=True)


def load_autostart_candidates(ctx: Context) -> list[AutostartCandidate]:
    _require_root_owned_regular(ctx.autostart_candidates_path, ctx, label="自启候选清单")
    try:
        raw = json.loads(ctx.autostart_candidates_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CtlError("INVALID_AUTOSTART_CATALOG", "自启候选清单无法读取") from exc
    if not isinstance(raw, dict) or set(raw) != {"schema", "candidates"}:
        raise CtlError("INVALID_AUTOSTART_CATALOG", "自启候选清单结构无效")
    if raw.get("schema") != AUTOSTART_CANDIDATE_SCHEMA or not isinstance(raw.get("candidates"), list):
        raise CtlError("INVALID_AUTOSTART_CATALOG", "自启候选清单版本或内容无效")
    candidates = [parse_autostart_candidate(item, ctx) for item in raw["candidates"]]
    ids = [candidate.id for candidate in candidates]
    if len(ids) != len(set(ids)):
        raise CtlError("INVALID_AUTOSTART_CATALOG", "自启候选清单存在重复 ID")
    return sorted(candidates, key=lambda candidate: candidate.id)


def lookup_candidate(candidates: Iterable[AutostartCandidate], requested: Any) -> AutostartCandidate:
    candidate_id = validate_candidate_id(requested)
    for candidate in candidates:
        if candidate.id == candidate_id:
            return candidate
    raise CtlError("UNKNOWN_AUTOSTART_CANDIDATE", "该程序不在已审核的自启候选清单中")


def _require_secure_app_tree(candidate: AutostartCandidate, ctx: Context) -> None:
    try:
        app_stat = candidate.app_dir.lstat()
    except OSError as exc:
        raise CtlError("AUTOSTART_APP_NOT_READY", "程序文件尚未就绪") from exc
    if (
        not stat.S_ISDIR(app_stat.st_mode)
        or stat.S_ISLNK(app_stat.st_mode)
        or app_stat.st_uid != ctx.expected_root_uid
        or app_stat.st_mode & 0o022
    ):
        raise CtlError("UNSAFE_AUTOSTART_APP", "程序目录类型、所有权或权限不安全")
    checked = 0
    for directory, directory_names, file_names in os.walk(candidate.app_dir, followlinks=False):
        for name in [*directory_names, *file_names]:
            checked += 1
            if checked > 10000:
                raise CtlError("AUTOSTART_APP_TOO_LARGE", "程序文件过多，需要先单独审核")
            path = Path(directory) / name
            try:
                item_stat = path.lstat()
            except OSError as exc:
                raise CtlError("UNSAFE_AUTOSTART_APP", "程序文件检查失败") from exc
            if stat.S_ISLNK(item_stat.st_mode) or item_stat.st_uid != ctx.expected_root_uid or item_stat.st_mode & 0o022:
                raise CtlError("UNSAFE_AUTOSTART_APP", "程序文件所有权或权限不安全")
            if not (stat.S_ISREG(item_stat.st_mode) or stat.S_ISDIR(item_stat.st_mode)):
                raise CtlError("UNSAFE_AUTOSTART_APP", "程序目录含不支持的文件类型")
    _require_root_owned_regular(candidate.entrypoint_path, ctx, label="程序入口", executable=candidate.runtime_profile == "binary")


def _candidate_has_running_process(account: ServiceAccount, ctx: Context) -> bool:
    try:
        process_dirs = list(ctx.proc_root.iterdir())
    except OSError as exc:
        raise CtlError("PROCESS_CHECK_FAILED", "无法确认程序是否已在运行") from exc
    for process_dir in process_dirs:
        if not process_dir.name.isdecimal():
            continue
        try:
            status_text = (process_dir / "status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in status_text.splitlines():
            if not line.startswith("Uid:"):
                continue
            fields = line.split()
            if len(fields) >= 2 and fields[1].isdecimal() and int(fields[1]) == account.uid:
                return True
            break
    return False


def validate_candidate_readiness(
    candidate: AutostartCandidate,
    services: Sequence[Service],
    ctx: Context,
) -> ServiceAccount:
    if any(service.id == candidate.id for service in services):
        raise CtlError("AUTOSTART_ALREADY_MANAGED", "该程序已由管理台管理")
    if candidate.public_path is not None and any(service.public_path == candidate.public_path for service in services):
        raise CtlError("AUTOSTART_PUBLIC_PATH_CONFLICT", "该程序的网页入口已被占用")
    unit_path = ctx.systemd_unit_dir / candidate.unit
    descriptor_path = ctx.managed_descriptor_dir / f"{candidate.id}.json"
    if unit_path.exists() or unit_path.is_symlink() or descriptor_path.exists() or descriptor_path.is_symlink():
        raise CtlError("AUTOSTART_ARTIFACT_CONFLICT", "发现同名启动配置，需要先人工核对")
    if not _unit_absent(query_unit(candidate.unit, ctx)):
        raise CtlError("AUTOSTART_UNIT_CONFLICT", "发现同名系统服务，需要先人工核对")

    account = ctx.account_resolver(candidate.id)
    if (
        account.name != candidate.id
        or account.uid == 0
        or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", account.group)
        or account.shell not in {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"}
    ):
        raise CtlError("UNSAFE_SERVICE_ACCOUNT", "程序的独立运行账号不符合安全要求")
    _require_secure_directory(ctx.systemd_unit_dir, ctx, label="systemd 配置目录")
    _require_secure_directory(ctx.managed_descriptor_dir, ctx, label="受控启动配置目录")
    _registry_snapshot(ctx)
    _require_secure_app_tree(candidate, ctx)
    _require_trusted_executable(ctx.system_python_path, ctx, label="系统 Python")
    _require_trusted_executable(ctx.service_launcher_path, ctx, label="受控启动器")
    _require_trusted_executable(Path(candidate.argv[0]), ctx, label="程序运行时")
    for path in candidate.writable_paths:
        try:
            path_stat = path.lstat()
        except OSError as exc:
            raise CtlError("AUTOSTART_WRITABLE_DIR_NOT_READY", "程序数据目录尚未就绪") from exc
        if (
            not stat.S_ISDIR(path_stat.st_mode)
            or stat.S_ISLNK(path_stat.st_mode)
            or path_stat.st_uid != account.uid
            or path_stat.st_mode & 0o022
        ):
            raise CtlError("UNSAFE_AUTOSTART_WRITABLE_DIR", "程序数据目录权限不安全")
    if _candidate_has_running_process(account, ctx):
        raise CtlError("AUTOSTART_PROCESS_ALREADY_RUNNING", "程序可能已在运行，为避免重复启动已停止接管")
    return account


def list_candidate_states(
    candidates: Sequence[AutostartCandidate],
    services: Sequence[Service],
    ctx: Context,
) -> list[dict[str, Any]]:
    states: list[dict[str, Any]] = []
    for candidate in candidates:
        try:
            validate_candidate_readiness(candidate, services, ctx)
        except CtlError as exc:
            state = "already_managed" if exc.code == "AUTOSTART_ALREADY_MANAGED" else "unavailable"
            states.append(candidate.public_dict(state=state, reason=exc.message))
        else:
            states.append(candidate.public_dict(state="ready"))
    return states


def parse_properties(output: str) -> dict[str, str]:
    properties: dict[str, str] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in SYSTEMD_PROPERTIES:
            properties[key] = value
    return properties


def query_unit(unit: str, ctx: Context) -> dict[str, Any]:
    result = ctx.runner.run(
        [
            ctx.systemctl_bin,
            "show",
            unit,
            "--no-pager",
            "--all",
            "--property=" + ",".join(SYSTEMD_PROPERTIES),
        ],
        timeout=15.0,
    )
    props = parse_properties(result.stdout)
    load_state = props.get("LoadState", "unknown")
    query_ok = result.returncode == 0 and load_state not in {"unknown", "not-found"}
    unit_file_state = props.get("UnitFileState", "unknown")
    try:
        restarts = int(props.get("NRestarts", "0"))
    except ValueError:
        restarts = 0
    try:
        exec_main_status = int(props.get("ExecMainStatus", "0"))
    except ValueError:
        exec_main_status = 0
    return {
        "query_ok": query_ok,
        "query_returncode": result.returncode,
        "job": props.get("Job"),
        "query_error": None if query_ok else clipped(result.stderr or "unit 未加载"),
        "load_state": load_state,
        "active_state": props.get("ActiveState", "unknown"),
        "sub_state": props.get("SubState", "unknown"),
        "unit_file_state": unit_file_state,
        "active": props.get("ActiveState") == "active",
        "enabled": unit_file_state in ENABLED_STATES,
        "restart_count": max(0, restarts),
        "exec_main_status": exec_main_status,
    }


def default_health_check(service: Service) -> dict[str, Any]:
    if service.health_url is None:
        return {"configured": False, "healthy": None, "status": "not_configured"}
    request = urllib.request.Request(
        service.health_url,
        method="GET",
        headers={"User-Agent": "vpsopsctl/1"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    started = time.monotonic()
    status_code: int | None = None
    error: str | None = None
    try:
        with opener.open(request, timeout=service.health_timeout_seconds) as response:
            status_code = int(response.status)
    except urllib.error.HTTPError as exc:
        status_code = int(exc.code)
        error = f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error = clipped(str(exc), 300)
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)
    healthy = status_code in service.health_status_codes if status_code is not None else False
    return {
        "configured": True,
        "healthy": healthy,
        "status": "healthy" if healthy else "unhealthy",
        "status_code": status_code,
        "allowed_status_codes": list(service.health_status_codes),
        "elapsed_ms": elapsed_ms,
        "error": error,
    }


def service_status(service: Service, ctx: Context, *, check_health: bool = True) -> dict[str, Any]:
    systemd = query_unit(service.unit, ctx)
    if not check_health:
        health = {"configured": service.health_url is not None, "healthy": None, "status": "not_checked"}
    elif service.health_url is None:
        health = {"configured": False, "healthy": None, "status": "not_configured"}
    elif not systemd["active"]:
        health = {"configured": True, "healthy": False, "status": "inactive", "error": "service is not active"}
    else:
        try:
            health = ctx.health_checker(service)
        except Exception as exc:  # A checker failure is diagnostic, never a controller crash.
            health = {
                "configured": True,
                "healthy": False,
                "status": "check_failed",
                "error": clipped(str(exc), 300),
            }
    status = {
        **service.public_dict(),
        "systemd": systemd,
        "enabled": systemd["enabled"],
        "active": systemd["active"],
        "healthy": health.get("healthy"),
        "health": health,
    }
    alignment = runtime_alignment(
        service.runtime_expected_state,
        query_ok=systemd["query_ok"],
        active=systemd["active"],
    )
    boot = boot_alignment(
        service.autostart,
        query_ok=systemd["query_ok"],
        enabled=systemd["enabled"],
    )
    status.update(
        {
            "actual_state": (
                "running"
                if systemd["active"]
                else "stopped"
                if systemd["query_ok"]
                else "unknown"
            ),
            "state_alignment": alignment["code"],
            "state_alignment_label": alignment["label"],
            "boot_alignment": boot["code"],
            "boot_alignment_label": boot["label"],
        }
    )
    return status


def _refresh_declaration_fields(status: dict[str, Any], service: Service) -> dict[str, Any]:
    """Apply a newly committed registry declaration without rechecking health."""
    refreshed = {**status, **service.public_dict()}
    alignment = runtime_alignment(
        service.runtime_expected_state,
        query_ok=bool(status.get("systemd", {}).get("query_ok")),
        active=bool(status.get("active")),
    )
    boot = boot_alignment(
        service.autostart,
        query_ok=bool(status.get("systemd", {}).get("query_ok")),
        enabled=bool(status.get("enabled")),
    )
    refreshed.update(
        {
            "actual_state": (
                "running"
                if status.get("active")
                else "stopped"
                if status.get("systemd", {}).get("query_ok")
                else "unknown"
            ),
            "state_alignment": alignment["code"],
            "state_alignment_label": alignment["label"],
            "boot_alignment": boot["code"],
            "boot_alignment_label": boot["label"],
        }
    )
    return refreshed


def state_evidence(status: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if status is None:
        return None
    systemd = status.get("systemd", {})
    health = status.get("health", {})
    return {
        "query_ok": systemd.get("query_ok"),
        "job": systemd.get("job"),
        "load_state": systemd.get("load_state"),
        "active_state": systemd.get("active_state"),
        "sub_state": systemd.get("sub_state"),
        "unit_file_state": systemd.get("unit_file_state"),
        "active": status.get("active"),
        "enabled": status.get("enabled"),
        "healthy": status.get("healthy"),
        "health_status": health.get("status"),
        "health_status_code": health.get("status_code"),
        "autostart": status.get("autostart"),
        "runtime_expected_state": status.get("runtime_expected_state"),
        "declared_state": status.get("declared_state"),
        "actual_state": status.get("actual_state"),
        "state_alignment": status.get("state_alignment"),
        "state_alignment_label": status.get("state_alignment_label"),
        "boot_alignment": status.get("boot_alignment"),
        "boot_alignment_label": status.get("boot_alignment_label"),
        "retired_reason": status.get("retired_reason"),
        "retired_at": status.get("retired_at"),
    }


class OperationLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.fd: int | None = None

    def __enter__(self) -> "OperationLock":
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            self.fd = os.open(self.path, flags, 0o600)
            file_stat = os.fstat(self.fd)
            if not stat.S_ISREG(file_stat.st_mode):
                raise CtlError("UNSAFE_LOCK_FILE", "操作锁不是普通文件", exit_code=5)
            os.fchmod(self.fd, 0o600)
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self.close()
            raise CtlError(
                "OPERATION_BUSY",
                "已有另一个 vpsopsctl 写操作正在执行",
                recommended_action="等待当前操作结束后重试；不要并发控制同一服务器",
                exit_code=5,
            ) from exc
        except CtlError:
            self.close()
            raise
        except OSError as exc:
            self.close()
            code = "UNSAFE_LOCK_FILE" if exc.errno in {errno.ELOOP, errno.EINVAL} else "LOCK_FAILED"
            raise CtlError(code, f"无法取得操作锁：{clipped(str(exc))}", exit_code=5) from exc
        return self

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()


def operator_identity() -> dict[str, Any]:
    uid = os.getuid()
    euid = os.geteuid()
    try:
        login_name = pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        login_name = getpass.getuser()
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", sudo_user):
        sudo_user = None
    return {"user": login_name, "sudo_user": sudo_user, "uid": uid, "effective_uid": euid}


def append_operation(path: Path, record: Mapping[str, Any]) -> None:
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            file_stat = os.fstat(fd)
            if not stat.S_ISREG(file_stat.st_mode):
                raise OSError("history path is not a regular file")
            os.fchmod(fd, 0o600)
            encoded = line.encode("utf-8")
            written = os.write(fd, encoded)
            if written != len(encoded):
                raise OSError("short history write")
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise CtlError(
            "AUDIT_WRITE_FAILED",
            f"操作已执行但审计记录写入失败：{clipped(str(exc))}",
            recommended_action="先检查 operations.jsonl 目录权限和磁盘，再依据返回的验证状态决定是否重试",
            exit_code=5,
        ) from exc


def _require_secure_directory(path: Path, ctx: Context, *, label: str) -> None:
    try:
        directory_stat = path.lstat()
    except OSError as exc:
        raise CtlError("AUTOSTART_PREREQUISITE_MISSING", f"{label}尚未就绪") from exc
    if (
        not stat.S_ISDIR(directory_stat.st_mode)
        or stat.S_ISLNK(directory_stat.st_mode)
        or directory_stat.st_uid != ctx.expected_root_uid
        or directory_stat.st_mode & 0o022
    ):
        raise CtlError("UNSAFE_AUTOSTART_PREREQUISITE", f"{label}所有权或权限不安全")


def _atomic_write_file(path: Path, payload: bytes, *, mode: int, uid: int, gid: int) -> None:
    temporary = path.parent / f".{path.name}.vpsops-{os.getpid()}-{time.time_ns()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(temporary, flags, mode)
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise OSError("temporary path is not a regular file")
        os.fchmod(fd, mode)
        if file_stat.st_uid != uid or file_stat.st_gid != gid:
            os.fchown(fd, uid, gid)
        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise OSError("short file write")
            offset += written
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _registry_snapshot(ctx: Context) -> tuple[bytes, os.stat_result, dict[str, Any]]:
    try:
        registry_stat = ctx.registry_path.lstat()
        payload = ctx.registry_path.read_bytes()
        raw = json.loads(payload.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CtlError("REGISTRY_UNREADABLE", "服务登记表无法安全读取") from exc
    if (
        not stat.S_ISREG(registry_stat.st_mode)
        or stat.S_ISLNK(registry_stat.st_mode)
        or registry_stat.st_uid != ctx.expected_root_uid
        or registry_stat.st_mode & 0o022
    ):
        raise CtlError("UNSAFE_REGISTRY_FILE", "服务登记表所有权或权限不安全")
    if not isinstance(raw, dict) or raw.get("schema") != REGISTRY_SCHEMA or not isinstance(raw.get("services"), list):
        raise CtlError("INVALID_REGISTRY", "服务登记表结构无效")
    return payload, registry_stat, raw


def _declaration_evidence(service: Service) -> dict[str, Any]:
    return {
        "autostart": service.autostart,
        "runtime_expected_state": service.runtime_expected_state,
        "declared_state": declared_runtime_state(service.runtime_expected_state),
        "retired_reason": service.retired_reason,
        "retired_at": service.retired_at,
    }


def _validate_future_registry(services_raw: Any) -> list[Service]:
    if not isinstance(services_raw, list):
        raise CtlError("INVALID_REGISTRY", "服务登记表 services 必须是数组")
    services = [parse_service(item) for item in services_raw]
    seen: set[str] = set()
    seen_public_paths: dict[str, str] = {}
    for service in services:
        if service.id in seen:
            raise CtlError("DUPLICATE_SERVICE", f"registry 存在重复服务 ID：{service.id}")
        seen.add(service.id)
        if service.public_path is not None:
            previous_id = seen_public_paths.get(service.public_path)
            if previous_id is not None:
                raise CtlError(
                    "DUPLICATE_PUBLIC_PATH",
                    f"registry 的 public_path {service.public_path} 被 {previous_id} 和 {service.id} 重复声明",
                )
            seen_public_paths[service.public_path] = service.id
    return sorted(services, key=lambda service: service.id)


def _commit_runtime_intent(
    service_id: str,
    ctx: Context,
    *,
    intent: str,
    retirement_reason: str | None = None,
) -> tuple[Service, dict[str, Any], dict[str, Any]]:
    """Atomically commit the operator's runtime intent into the registry."""
    if intent not in {"retire", "resume"}:
        raise CtlError("INVALID_ACTION", "不允许的运行意图")
    _old_payload, registry_stat, registry_raw = _registry_snapshot(ctx)
    raw_items = registry_raw["services"]
    matches = [item for item in raw_items if isinstance(item, dict) and item.get("id") == service_id]
    if len(matches) != 1:
        raise CtlError("UNKNOWN_SERVICE", f"服务不在 registry 白名单中：{service_id}")
    old_services = _validate_future_registry(raw_items)
    old_service = lookup_service(old_services, service_id)
    updated_registry = copy.deepcopy(registry_raw)
    target = next(item for item in updated_registry["services"] if item.get("id") == service_id)
    if intent == "retire":
        target["autostart"] = False
        target["runtime_expected_state"] = "stopped"
        target["retired_reason"] = validate_retirement_reason(
            retirement_reason or "通过 stop --retire 显式停用"
        )
        target["retired_at"] = utc_now()
    else:
        target["autostart"] = True
        target["runtime_expected_state"] = "active"
        # These are current retirement markers.  The completed stop operation
        # remains in operations.jsonl; a resumed service must not look retired.
        target.pop("retired_reason", None)
        target.pop("retired_at", None)

    future_services = _validate_future_registry(updated_registry["services"])
    updated_payload = (json.dumps(updated_registry, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    try:
        _atomic_write_file(
            ctx.registry_path,
            updated_payload,
            mode=stat.S_IMODE(registry_stat.st_mode),
            uid=registry_stat.st_uid,
            gid=registry_stat.st_gid,
        )
    except OSError as exc:
        raise CtlError(
            "REGISTRY_WRITE_FAILED",
            "运行意图未能原子写入服务登记表",
            recommended_action="先检查 registry 所在目录权限和磁盘；确认当前运行态后再重试",
            exit_code=5,
        ) from exc
    new_service = lookup_service(future_services, service_id)
    return new_service, _declaration_evidence(old_service), _declaration_evidence(new_service)



def migrate_legacy_runtime_expectations(ctx: Context) -> tuple[dict[str, Any], list[str], str | None]:
    """Backfill split runtime declarations without changing any Unit state."""
    with OperationLock(ctx.lock_path):
        _old_payload, registry_stat, registry_raw = _registry_snapshot(ctx)
        updated_registry = copy.deepcopy(registry_raw)
        migrated: list[str] = []
        for item in updated_registry["services"]:
            if not isinstance(item, dict):
                raise CtlError("INVALID_REGISTRY", "服务登记表 services 每项必须是对象")
            if item.get("runtime_expected_state") is None:
                service_id = item.get("id")
                if not isinstance(service_id, str):
                    raise CtlError("INVALID_REGISTRY", "迁移时发现无效 service id")
                retired = item.get("retired_reason") is not None or item.get("retired_at") is not None
                item["runtime_expected_state"] = (
                    "stopped" if retired or service_id in LEGACY_STOPPED_SERVICE_IDS else "active"
                )
                migrated.append(service_id)
        if not migrated:
            _validate_future_registry(updated_registry["services"])
            return {"changed": False, "migrated": [], "unit_actions": []}, [], None
        future_services = _validate_future_registry(updated_registry["services"])
        updated_payload = (json.dumps(updated_registry, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        try:
            _atomic_write_file(
                ctx.registry_path,
                updated_payload,
                mode=stat.S_IMODE(registry_stat.st_mode),
                uid=registry_stat.st_uid,
                gid=registry_stat.st_gid,
            )
        except OSError as exc:
            raise CtlError(
                "REGISTRY_MIGRATION_FAILED",
                "runtime_expected_state 未能原子补齐，未执行任何 systemd 动作",
                recommended_action="检查 registry 权限和磁盘后重试迁移",
                exit_code=5,
            ) from exc
        append_operation(
            ctx.history_path,
            {
                "schema": OPERATION_SCHEMA,
                "time": utc_now(),
                "operator": operator_identity(),
                "operation": "migrate-runtime-expectations",
                "target": {"registry": str(ctx.registry_path)},
                "changed": True,
                "old_state": {"runtime_expected_state_missing": migrated},
                "result": {"ok": True, "code": "OK"},
                "verification": {
                    "runtime_expected_state_migrated": migrated,
                    "services_validated": len(future_services),
                    "unit_actions": [],
                },
            },
        )
        return {"changed": True, "migrated": migrated, "unit_actions": []}, [], None


def _systemctl_or_error(ctx: Context, *arguments: str, timeout: float = 60.0) -> None:
    result = ctx.runner.run([ctx.systemctl_bin, *arguments], timeout=timeout)
    if result.returncode != 0:
        raise CtlError(
            "SYSTEMCTL_FAILED",
            "系统服务配置未能完成",
            details={"step": arguments[0], "returncode": result.returncode, "error": clipped(result.stderr or result.stdout)},
            exit_code=3,
        )


def _render_managed_descriptor(candidate: AutostartCandidate) -> bytes:
    payload = {
        "schema": MANAGED_LAUNCH_SCHEMA,
        "service_id": candidate.id,
        "working_directory": str(candidate.app_dir),
        "argv": list(candidate.argv),
    }
    return (json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _render_managed_unit(candidate: AutostartCandidate, account: ServiceAccount, ctx: Context) -> bytes:
    resources = RESOURCE_PROFILES[candidate.resource_profile]
    descriptor_path = ctx.managed_descriptor_dir / f"{candidate.id}.json"
    lines = [
        "[Unit]",
        f"Description=vpsops managed program {candidate.id}",
        "After=network-online.target",
        "Wants=network-online.target",
        "StartLimitIntervalSec=60",
        "StartLimitBurst=5",
        "",
        "[Service]",
        "Type=simple",
        f"User={account.name}",
        f"Group={account.group}",
        f"WorkingDirectory={candidate.app_dir}",
        f"ExecStart={ctx.system_python_path} -B {ctx.service_launcher_path} {descriptor_path}",
        "Restart=on-failure",
        "RestartSec=3",
        "TimeoutStartSec=30",
        "TimeoutStopSec=20",
        "UMask=0027",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "PrivateDevices=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "ProtectHostname=true",
        "ProtectClock=true",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "ProtectKernelLogs=true",
        "ProtectControlGroups=true",
        "RestrictSUIDSGID=true",
        "RestrictRealtime=true",
        "LockPersonality=true",
        "SystemCallArchitectures=native",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        f"MemoryMax={resources['memory_max']}",
        f"CPUQuota={resources['cpu_quota']}",
        f"TasksMax={resources['tasks_max']}",
        f"LimitNOFILE={resources['nofile']}",
    ]
    lines.extend(f"ReadWritePaths={path}" for path in candidate.writable_paths)
    lines.extend(["", "[Install]", "WantedBy=multi-user.target", ""])
    return "\n".join(lines).encode("utf-8")


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def perform_autostart_adoption(candidate_id: Any, ctx: Context) -> tuple[dict[str, Any], list[str], str | None]:
    requested_id = validate_candidate_id(candidate_id)
    with OperationLock(ctx.lock_path):
        candidates = load_autostart_candidates(ctx)
        candidate = lookup_candidate(candidates, requested_id)
        services = load_registry(ctx.registry_path)
        account = validate_candidate_readiness(candidate, services, ctx)
        _require_secure_directory(ctx.systemd_unit_dir, ctx, label="systemd 配置目录")
        _require_secure_directory(ctx.managed_descriptor_dir, ctx, label="受控启动配置目录")
        old_registry, registry_stat, registry_raw = _registry_snapshot(ctx)
        unit_path = ctx.systemd_unit_dir / candidate.unit
        descriptor_path = ctx.managed_descriptor_dir / f"{candidate.id}.json"
        unit_written = False
        descriptor_written = False
        registry_written = False
        activation_attempted = False
        service = parse_service(candidate.registry_item())
        new_status: dict[str, Any] | None = None

        try:
            descriptor_written = True
            _atomic_write_file(
                descriptor_path,
                _render_managed_descriptor(candidate),
                mode=0o640,
                uid=ctx.expected_root_uid,
                gid=account.gid,
            )
            unit_written = True
            _atomic_write_file(
                unit_path,
                _render_managed_unit(candidate, account, ctx),
                mode=0o644,
                uid=ctx.expected_root_uid,
                gid=ctx.expected_root_gid,
            )
            _systemctl_or_error(ctx, "daemon-reload", timeout=30.0)

            updated_registry = copy.deepcopy(registry_raw)
            updated_registry["services"].append(candidate.registry_item())
            # Validate the complete future registry, including duplicate paths.
            future_services = [parse_service(item) for item in updated_registry["services"]]
            if len({service.id for service in future_services}) != len(future_services):
                raise CtlError("DUPLICATE_SERVICE", "服务登记表存在重复 ID")
            future_paths = [service.public_path for service in future_services if service.public_path is not None]
            if len(set(future_paths)) != len(future_paths):
                raise CtlError("DUPLICATE_PUBLIC_PATH", "服务网页入口存在冲突")
            updated_payload = (json.dumps(updated_registry, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            registry_written = True
            _atomic_write_file(
                ctx.registry_path,
                updated_payload,
                mode=stat.S_IMODE(registry_stat.st_mode),
                uid=registry_stat.st_uid,
                gid=registry_stat.st_gid,
            )

            activation_attempted = True
            _systemctl_or_error(ctx, "enable", candidate.unit)
            _systemctl_or_error(ctx, "start", candidate.unit)
            verification_started_at = ctx.monotonic()
            new_status = service_status(service, ctx)
            new_status = wait_for_startup_health(service, new_status, ctx, started_at=verification_started_at)
            verified_start, start_error = verify_action("start", new_status)
            verified_enable, enable_error = verify_action("enable", new_status)
            if not verified_start or not verified_enable:
                raise CtlError(
                    "VERIFICATION_FAILED",
                    f"启动后验证未通过：{start_error or enable_error}",
                    details={"verification": state_evidence(new_status)},
                    exit_code=4,
                )

            append_operation(
                ctx.history_path,
                {
                    "schema": OPERATION_SCHEMA,
                    "time": utc_now(),
                    "operator": operator_identity(),
                    "operation": "adopt-autostart",
                    "target": {"service": candidate.id, "unit": candidate.unit},
                    "changed": True,
                    "old_state": {"registered": False, "unit_present": False},
                    "result": {"ok": True, "code": "OK"},
                    "verification": state_evidence(new_status),
                },
            )
        except (CtlError, OSError) as exc:
            original = exc if isinstance(exc, CtlError) else CtlError("AUTOSTART_WRITE_FAILED", "无法写入受控启动配置")
            rollback_errors: list[str] = []
            if activation_attempted:
                # Before installation the candidate had no unit, process or boot link.
                baseline = {
                    "query_ok": True, "load_state": "loaded", "job": "", "active_state": "inactive",
                    "unit_file_state": "disabled", "active": False, "enabled": False,
                }
                try:
                    rollback_errors.extend(_restore_systemd_state(service, baseline, ctx))
                except (CtlError, OSError):
                    rollback_errors.append("status_unknown")
            if not rollback_errors:
                # Retain the stop/diagnosis entry points if the unit may still be running.
                try:
                    if registry_written:
                        _atomic_write_file(
                            ctx.registry_path, old_registry, mode=stat.S_IMODE(registry_stat.st_mode),
                            uid=registry_stat.st_uid, gid=registry_stat.st_gid,
                        )
                    if unit_written:
                        _safe_unlink(unit_path)
                    if descriptor_written:
                        _safe_unlink(descriptor_path)
                    if unit_written:
                        _systemctl_or_error(ctx, "daemon-reload", timeout=30.0)
                    if ctx.registry_path.read_bytes() != old_registry:
                        rollback_errors.append("registry")
                    if os.path.lexists(unit_path) or os.path.lexists(descriptor_path):
                        rollback_errors.append("files")
                    if not _unit_absent(query_unit(candidate.unit, ctx)):
                        rollback_errors.append("unit_absence_unverified")
                except (OSError, CtlError):
                    rollback_errors.append("cleanup_unverified")
            try:
                append_operation(
                    ctx.history_path,
                    {
                        "schema": OPERATION_SCHEMA,
                        "time": utc_now(),
                        "operator": operator_identity(),
                        "operation": "adopt-autostart",
                        "target": {"service": candidate.id, "unit": candidate.unit},
                        "changed": bool(rollback_errors),
                        "old_state": {"registered": False, "unit_present": False},
                        "result": {
                            "ok": False,
                            "code": original.code,
                            "rollback_complete": not rollback_errors,
                            "rollback_errors": rollback_errors,
                        },
                        "verification": state_evidence(new_status),
                    },
                )
            except CtlError:
                rollback_errors.append("audit")
            if rollback_errors:
                raise CtlError(
                    "AUTOSTART_ROLLBACK_INCOMPLETE",
                    "开启失败，且未能完整恢复原状态",
                    recommended_action="请立即交由管理员检查，不要重复点击",
                    details={"failed_step": original.code, "rollback_complete": False, "rollback_errors": rollback_errors},
                    exit_code=5,
                    changed=True,
                ) from exc
            raise CtlError(
                "AUTOSTART_ADOPTION_FAILED",
                "未能开启自动运行，已恢复原状态",
                recommended_action="根据管理台提示修复前置条件后再试",
                details={"failed_step": original.code, "rollback_complete": True},
                exit_code=original.exit_code,
                changed=False,
            ) from exc

        assert new_status is not None
        return (
            {
                "candidate": candidate.public_dict(state="managed"),
                "new_state": state_evidence(new_status),
                "changed": True,
            },
            [],
            None,
        )


def action_satisfied(action: str, status: Mapping[str, Any]) -> bool:
    if action == "start":
        return bool(status["active"])
    if action == "stop":
        return not bool(status["active"])
    if action == "enable":
        return bool(status["enabled"])
    if action == "disable":
        return not bool(status["enabled"])
    return False


def service_is_retired(service: Service) -> bool:
    return service.runtime_expected_state == "stopped"


def _systemctl_action(action: str, service: Service, ctx: Context) -> None:
    result = ctx.runner.run([ctx.systemctl_bin, action, service.unit], timeout=60.0)
    if result.returncode != 0:
        raise CtlError(
            "SYSTEMCTL_FAILED",
            f"systemctl {action} 执行失败：{clipped(result.stderr or result.stdout)}",
            recommended_action=f"运行 vpsopsctl status {service.id} 和 vpsopsctl logs {service.id} 诊断",
            details={"returncode": result.returncode, "action": action},
            exit_code=3,
        )


def _unit_settled(unit: Mapping[str, Any]) -> bool:
    return bool(
        unit["query_ok"]
        and unit["load_state"] == "loaded"
        and unit["job"] in {"", "0"}
        and unit["active_state"] in {"active", "inactive", "failed"}
        and unit["unit_file_state"] not in {"", "unknown", "bad"}
    )


def _unit_absent(unit: Mapping[str, Any]) -> bool:
    return (
        unit["load_state"] == "not-found"
        and unit["query_returncode"] in {0, 1, 4}
        and unit["active_state"] == "inactive"
        and unit["job"] in {"", "0"}
        and unit["unit_file_state"] == ""
    )


def _restore_systemd_state(
    service: Service, previous: Mapping[str, Any], ctx: Context,
    *, completed_actions: Sequence[str] = (),
) -> list[str]:
    """Only compensate from observed, settled state. Verify the resulting facts."""
    current = query_unit(service.unit, ctx)
    if not _unit_settled(current) or not _unit_settled(previous):
        return ["status_unknown"]
    # A missing stop/disable receipt cannot authorize reactivation. Check both
    # fields before any write so a later boot-state mismatch cannot leave a service running.
    changed_fields = {field for field in ("active", "enabled") if previous[field] != current[field]}
    for field, required_receipt in (("active", "stop"), ("enabled", "disable")):
        if field in changed_fields and previous[field]:
            if (required_receipt not in completed_actions or service.risk_class == "trading_write"
                    or service_is_retired(service)):
                return ["project_recovery_required"]
    for field, activate, deactivate in (("active", "start", "stop"), ("enabled", "enable", "disable")):
        if current[field] == previous[field]:
            continue
        if field not in changed_fields:
            return ["state_changed_during_recovery"]
        if field == "enabled" and previous["unit_file_state"] not in {"enabled", "disabled"}:
            return ["unit_file_state"]
        if field == "active" and previous["active"]:
            _check_declared_start_dependencies(service, load_registry(ctx.registry_path))
        try:
            _systemctl_action(activate if previous[field] else deactivate, service, ctx)
        except CtlError:
            # Failure or timeout can still have changed systemd. Read before deciding.
            pass
        current = query_unit(service.unit, ctx)
        if not _unit_settled(current):
            return ["status_unknown"]
        if current[field] != previous[field]:
            return [field]
    return [field for field in ("active_state", "unit_file_state") if current[field] != previous[field]]


def _check_declared_start_dependencies(
    service: Service,
    services: Sequence[Service],
) -> None:
    """Refuse a start that would revive a declared-stopped dependency."""
    by_id = {item.id: item for item in services}
    for dependency_id in DECLARED_START_DEPENDENCIES.get(service.id, ()):
        dependency = by_id.get(dependency_id)
        if dependency is None:
            raise CtlError(
                "REQUIRED_SERVICE_MISSING",
                f"{service.id} 的声明依赖 {dependency_id} 不在 registry 中",
                recommended_action=f"先核对 registry，再决定是否显式恢复 {dependency_id}",
                exit_code=3,
            )
        if dependency.runtime_expected_state != "active":
            raise CtlError(
                "REQUIRED_SERVICE_DECLARED_STOPPED",
                f"{service.id} 启动会带起已声明 stopped 的依赖 {dependency_id}",
                recommended_action=f"先执行 vpsopsctl start {dependency_id} --resume，再启动 {service.id}",
                exit_code=3,
            )


def verify_action(action: str, status: Mapping[str, Any]) -> tuple[bool, str | None]:
    if not status["systemd"]["query_ok"]:
        return False, "无法读取变更后的 systemd 状态"
    if action in {"start", "restart"}:
        if not status["active"]:
            return False, "服务未处于 active"
        if status["health"]["configured"] and status["healthy"] is not True:
            return False, "服务 active 但业务 health 未通过"
    elif action == "stop" and status["active"]:
        return False, "服务仍处于 active"
    elif action == "enable" and not status["enabled"]:
        return False, "服务未变为 enabled"
    elif action == "disable" and status["enabled"]:
        return False, "服务仍处于 enabled"
    return True, None


def wait_for_startup_health(
    service: Service,
    status: dict[str, Any],
    ctx: Context,
    *,
    started_at: float,
) -> dict[str, Any]:
    """Poll declared health after a successful start/restart, without mutation.

    The initial ``status`` already contains the first health attempt.  Polling
    happens only while systemd reported the unit active and the service has a
    declared health endpoint.  Injected clock/sleep functions keep tests fast.
    """
    if not status["active"] or not status["health"]["configured"] or status["healthy"] is True:
        return status

    timeout_seconds = max(0.0, float(ctx.startup_health_timeout_seconds))
    interval_seconds = max(0.05, float(ctx.startup_health_poll_interval_seconds))
    deadline = started_at + timeout_seconds
    attempts = 1
    # The cap also prevents a broken injected clock from creating an infinite loop.
    maximum_attempts = max(1, int(timeout_seconds / interval_seconds) + 2)

    while attempts < maximum_attempts and status["active"] and status["healthy"] is not True:
        now = ctx.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            break
        ctx.sleep(min(interval_seconds, remaining))
        status = service_status(service, ctx)
        attempts += 1

    elapsed_seconds = max(0.0, ctx.monotonic() - started_at)
    status["health"] = {
        **status["health"],
        "startup_attempts": attempts,
        "startup_wait_ms": round(elapsed_seconds * 1000, 1),
        "startup_timeout_seconds": timeout_seconds,
    }
    status["healthy"] = status["health"].get("healthy")
    return status


def perform_action(
    action: str,
    service: Service,
    ctx: Context,
    *,
    retire: bool = False,
    resume: bool = False,
    retirement_reason: str | None = None,
) -> tuple[dict[str, Any], list[str], str | None]:
    if action not in WRITE_ACTIONS:
        raise CtlError("INVALID_ACTION", "不允许的写操作")
    if retire and (action != "stop" or resume):
        raise CtlError("INVALID_ARGUMENT", "--retire 只能和 stop 一起使用")
    if resume and action != "start":
        raise CtlError("INVALID_ARGUMENT", "--resume 只能和 start 一起使用")
    if retirement_reason is not None and not retire:
        raise CtlError("INVALID_ARGUMENT", "停用原因只能和 --retire 一起使用")
    if retire:
        retirement_reason = validate_retirement_reason(
            retirement_reason or "通过 stop --retire 显式停用"
        )
    intent = "retire" if retire else "resume" if resume else None
    with OperationLock(ctx.lock_path):
        current_services = load_registry(ctx.registry_path)
        service = lookup_service(current_services, service.id)
        old_status: dict[str, Any] | None = None
        new_status: dict[str, Any] | None = None
        changed = False
        action_error: CtlError | None = None
        result_code = "OK"
        warnings: list[str] = []
        recommended_action: str | None = None
        declaration_before: dict[str, Any] | None = None
        declaration_after: dict[str, Any] | None = None
        systemd_actions: list[str] = []
        attempted_actions: list[str] = []
        rollback_errors: list[str] = []
        try:
            old_status = service_status(service, ctx, check_health=action == "start")
            if not old_status["systemd"]["query_ok"] or (intent and not _unit_settled(old_status["systemd"])):
                raise CtlError(
                    "SYSTEMD_STATUS_FAILED",
                    f"无法确认 {service.id} 的当前 systemd 状态",
                    recommended_action="先检查 unit 是否已正确安装，再重试",
                    details={"systemd": old_status["systemd"]},
                    exit_code=3,
                )
            if service_is_retired(service) and action in {"start", "restart", "enable"} and not resume:
                raise CtlError(
                    "SERVICE_RETIRED",
                    f"{service.id} 已处于 retired/stopped 状态，不能执行 plain {action}",
                    recommended_action=f"如确认恢复，请执行 vpsopsctl start {service.id} --resume",
                    exit_code=3,
                )

            if intent == "retire":
                if old_status["active"]:
                    attempted_actions.append("stop")
                    _systemctl_action("stop", service, ctx)
                    systemd_actions.append("stop")
                new_status = service_status(service, ctx, check_health=False)
                verified, verification_error = verify_action("stop", new_status)
                if not verified:
                    raise CtlError(
                        "VERIFICATION_FAILED",
                        f"stop 已执行，但验证失败：{verification_error}",
                        recommended_action=f"先检查 vpsopsctl status {service.id}，不要重复停用",
                        details={"verification": state_evidence(new_status)},
                        exit_code=4,
                    )
                if old_status["enabled"]:
                    attempted_actions.append("disable")
                    _systemctl_action("disable", service, ctx)
                    systemd_actions.append("disable")
                new_status = service_status(service, ctx, check_health=False)
                verified, verification_error = verify_action("disable", new_status)
                if not verified:
                    raise CtlError(
                        "VERIFICATION_FAILED",
                        f"disable 已执行，但验证失败：{verification_error}",
                        recommended_action=f"先检查 vpsopsctl status {service.id}，不要重复停用",
                        details={"verification": state_evidence(new_status)},
                        exit_code=4,
                    )
            elif intent == "resume":
                if not old_status["active"]:
                    _check_declared_start_dependencies(service, current_services)
                if not old_status["enabled"]:
                    attempted_actions.append("enable")
                    _systemctl_action("enable", service, ctx)
                    systemd_actions.append("enable")
                if not old_status["active"]:
                    attempted_actions.append("start")
                    _systemctl_action("start", service, ctx)
                    systemd_actions.append("start")
                    verification_started_at = ctx.monotonic()
                    new_status = service_status(service, ctx, check_health=True)
                    new_status = wait_for_startup_health(
                        service,
                        new_status,
                        ctx,
                        started_at=verification_started_at,
                    )
                    verified, verification_error = verify_action("start", new_status)
                    if not verified:
                        raise CtlError(
                            "VERIFICATION_FAILED",
                            f"resume 启动后验证失败：{verification_error}",
                            recommended_action=f"不要盲目重试；先检查 vpsopsctl status {service.id} 和日志",
                            details={"verification": state_evidence(new_status)},
                            exit_code=4,
                        )
                else:
                    new_status = old_status
                    if old_status["health"]["configured"] and old_status["healthy"] is not True:
                        warnings.append("服务已经 active，但业务 health 未通过")
                        recommended_action = f"运行 vpsopsctl logs {service.id} 并检查 health 配置"
            else:
                if action == "restart" or (action == "start" and not old_status["active"]):
                    _check_declared_start_dependencies(service, current_services)
                if action_satisfied(action, old_status):
                    new_status = old_status
                    if action == "start" and old_status["health"]["configured"] and old_status["healthy"] is not True:
                        warnings.append("服务已经 active，但业务 health 未通过")
                        recommended_action = f"运行 vpsopsctl logs {service.id} 并检查 health 配置"
                else:
                    _systemctl_action(action, service, ctx)
                    systemd_actions.append(action)
                    verification_started_at = ctx.monotonic()
                    new_status = service_status(service, ctx, check_health=action in {"start", "restart"})
                    if action in {"start", "restart"}:
                        new_status = wait_for_startup_health(
                            service,
                            new_status,
                            ctx,
                            started_at=verification_started_at,
                        )
                    verified, verification_error = verify_action(action, new_status)
                    if not verified:
                        raise CtlError(
                            "VERIFICATION_FAILED",
                            f"{action} 已执行，但验证失败：{verification_error}",
                            recommended_action=f"不要盲目重试；先检查 vpsopsctl status {service.id} 和日志",
                            details={"verification": state_evidence(new_status)},
                            exit_code=4,
                        )
            if intent is not None:
                new_status = service_status(service, ctx, check_health=intent == "resume")
                expected = intent == "resume"
                actual = new_status["systemd"]
                expected_state = "active" if expected else "inactive"
                if (not _unit_settled(actual) or actual["active_state"] != expected_state
                        or new_status["enabled"] != expected):
                    raise CtlError("VERIFICATION_FAILED", "运行、自启或待处理任务未能验证，运行意图未提交",
                                   details={"verification": state_evidence(new_status)}, exit_code=4)
                updated_service, declaration_before, declaration_after = _commit_runtime_intent(
                    service.id,
                    ctx,
                    intent=intent,
                    retirement_reason=retirement_reason,
                )
                changed = changed or declaration_before != declaration_after
                service = updated_service
                assert new_status is not None
                new_status = _refresh_declaration_fields(new_status, service)
            changed = changed or bool(systemd_actions)
        except CtlError as exc:
            action_error = exc
            result_code = exc.code
            if intent is not None:
                try:
                    declared = lookup_service(load_registry(ctx.registry_path), service.id)
                    if _declaration_evidence(declared) != _declaration_evidence(service):
                        rollback_errors.append("registry_changed")
                    if old_status is None or not _unit_settled(old_status["systemd"]):
                        rollback_errors.append("original_status_unknown")
                    elif attempted_actions and not rollback_errors:
                        rollback_errors.extend(_restore_systemd_state(
                            service, old_status["systemd"], ctx, completed_actions=systemd_actions,
                        ))
                    new_status = service_status(declared, ctx, check_health=False)
                    final = new_status["systemd"]
                    if not _unit_settled(final):
                        rollback_errors.append("final_status_unknown")
                    elif old_status and any(final[k] != old_status["systemd"][k]
                                            for k in ("active_state", "unit_file_state")):
                        rollback_errors.append("state_mismatch")
                except (CtlError, OSError):
                    rollback_errors.append("verification_unavailable")
                    new_status = None
            if new_status is None:
                try:
                    new_status = service_status(service, ctx, check_health=action in {"start", "restart"})
                except Exception:
                    new_status = None
            if old_status is not None and new_status is not None:
                if action in {"start", "stop", "restart"}:
                    changed = old_status["active"] != new_status["active"] or (
                        action == "restart"
                        and old_status["systemd"]["restart_count"] != new_status["systemd"]["restart_count"]
                    )
                elif action in {"enable", "disable"}:
                    changed = old_status["enabled"] != new_status["enabled"]
            if intent is not None and declaration_before is not None and declaration_after is not None:
                changed = changed or declaration_before != declaration_after
            if rollback_errors:
                action_error.message += "。恢复未证实，请先核对服务状态和登记"
                action_error.recommended_action = "按该项目的恢复契约核对登记、运行和自启状态；勿重复操作"
                action_error.details["rollback_complete"] = False
                action_error.details["rollback_errors"] = rollback_errors
            elif intent is not None:
                action_error.details["rollback_complete"] = True
            action_error.changed = True if rollback_errors else changed
            action_error.details.setdefault("old_state", state_evidence(old_status))
            action_error.details.setdefault("verification", state_evidence(new_status))

        record = {
            "schema": OPERATION_SCHEMA,
            "time": utc_now(),
            "operator": operator_identity(),
            "operation": action,
            "target": {"service": service.id, "unit": service.unit},
            "changed": changed,
            "old_state": state_evidence(old_status),
            "result": {"ok": action_error is None, "code": result_code},
            "verification": state_evidence(new_status),
        }
        if attempted_actions:
            record["systemd_attempts"] = attempted_actions
        if action_error and intent:
            record["result"]["rollback_complete"] = action_error.details["rollback_complete"]
        if systemd_actions:
            record["systemd_actions"] = list(systemd_actions)
        if rollback_errors:
            record["rollback_errors"] = list(rollback_errors)
        if intent is not None:
            record["intent"] = intent
            record["declaration_before"] = declaration_before or _declaration_evidence(service)
            record["declaration_after"] = declaration_after
        try:
            append_operation(ctx.history_path, record)
        except CtlError as audit_error:
            if action_error is not None:
                action_error.details["audit_error"] = audit_error.message
            else:
                audit_error.changed = changed
                if intent is not None:
                    audit_error.details.update(rollback_complete=False, rollback_errors=["audit"],
                                              declaration_after=declaration_after)
                    audit_error.message += "。运行意图已提交，恢复未证实，请勿重复操作"
                    audit_error.recommended_action = "先核对已提交的声明、运行及自启状态"
                audit_error.details["verification"] = state_evidence(new_status)
                raise
        if action_error is not None:
            raise action_error
        assert old_status is not None and new_status is not None
        data = {
            "action": action,
            "service": service.id,
            "unit": service.unit,
            "old_state": state_evidence(old_status),
            "new_state": state_evidence(new_status),
        }
        if intent is not None:
            data["intent"] = intent
            data["declaration_before"] = declaration_before
            data["declaration_after"] = declaration_after
        data["changed"] = changed
        return data, warnings, recommended_action


def read_logs(service: Service, lines: int, ctx: Context) -> dict[str, Any]:
    if isinstance(lines, bool) or not isinstance(lines, int) or not 1 <= lines <= 2000:
        raise CtlError("INVALID_LINES", "--lines 必须是 1 到 2000 的整数")
    result = ctx.runner.run(
        [
            ctx.journalctl_bin,
            "--unit",
            service.unit,
            "--no-pager",
            "--lines",
            str(lines),
            "--output",
            "short-iso",
        ],
        timeout=30.0,
    )
    if result.returncode != 0:
        raise CtlError(
            "JOURNAL_READ_FAILED",
            f"读取日志失败：{clipped(result.stderr or result.stdout)}",
            recommended_action="检查 journald 权限和 unit 是否存在",
            exit_code=3,
        )
    return {"service": service.id, "unit": service.unit, "lines_requested": lines, "text": result.stdout}


def read_meminfo(path: Path) -> dict[str, Any]:
    values: dict[str, int] = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            key, separator, rest = line.partition(":")
            if not separator:
                continue
            match = re.match(r"\s*(\d+)\s+kB", rest)
            if match:
                values[key] = int(match.group(1)) * 1024
    except OSError:
        return {"available": False}
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", 0)
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    return {
        "available": True,
        "memory_total_bytes": total,
        "memory_available_bytes": available,
        "memory_available_percent": round(available / total * 100, 1) if total else None,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": max(0, swap_total - swap_free),
    }


def filesystem_metrics(path: Path) -> dict[str, Any]:
    try:
        usage = shutil.disk_usage(path)
        fs = os.statvfs(path)
    except OSError as exc:
        return {"available": False, "error": clipped(str(exc))}
    inode_total = fs.f_files
    inode_free = fs.f_ffree
    return {
        "available": True,
        "path": str(path),
        "disk_total_bytes": usage.total,
        "disk_used_bytes": usage.used,
        "disk_free_bytes": usage.free,
        "disk_free_percent": round(usage.free / usage.total * 100, 1) if usage.total else None,
        "inode_total": inode_total,
        "inode_free": inode_free,
        "inode_free_percent": round(inode_free / inode_total * 100, 1) if inode_total else None,
    }


def read_shared_python_version(directory: Path) -> dict[str, Any]:
    config_path = directory / "pyvenv.cfg"
    try:
        text = config_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"configured": False, "path": str(directory), "version": None}
    except OSError as exc:
        return {"configured": True, "path": str(directory), "version": None, "error": clipped(str(exc))}
    version = None
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip().lower() == "version":
            version = value.strip()
            break
    return {"configured": True, "path": str(directory), "version": version}


def most_recent_backup(root: Path, *, max_entries: int = 2000, max_depth: int = 3) -> dict[str, Any]:
    if not root.is_dir():
        return {"configured": False, "root": str(root), "latest": None}
    latest: tuple[float, Path] | None = None
    seen = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    try:
        while stack and seen < max_entries:
            directory, depth = stack.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    seen += 1
                    if seen > max_entries:
                        break
                    try:
                        entry_stat = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    entry_path = Path(entry.path)
                    if latest is None or entry_stat.st_mtime > latest[0]:
                        latest = (entry_stat.st_mtime, entry_path)
                    if depth < max_depth and entry.is_dir(follow_symlinks=False):
                        stack.append((entry_path, depth + 1))
    except OSError as exc:
        return {"configured": True, "root": str(root), "latest": None, "error": clipped(str(exc))}
    latest_data = None
    if latest is not None:
        latest_data = {
            "path": str(latest[1]),
            "mtime": datetime.fromtimestamp(latest[0], timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        }
    return {"configured": True, "root": str(root), "latest": latest_data, "scan_limited": seen >= max_entries}


def declared_port_status(service: Service) -> dict[str, Any] | None:
    if service.bind is None or service.port is None:
        return None
    result: dict[str, Any] = {"service": service.id, "bind": service.bind, "port": service.port, "listening": None}
    if service.bind not in {"127.0.0.1", "::1"}:
        result["note"] = "非回环地址，仅报告声明值，未主动连接"
        return result
    try:
        with socket.create_connection((service.bind, service.port), timeout=0.4):
            result["listening"] = True
    except OSError:
        result["listening"] = False
    return result


def doctor(services: list[Service], ctx: Context, *, host_only: bool = False) -> tuple[dict[str, Any], list[str], str | None]:
    statuses = [] if host_only else [service_status(service, ctx) for service in services]
    warnings: list[str] = []
    for service, status in zip(services, statuses):
        if not status["systemd"]["query_ok"]:
            warnings.append(f"{service.id}: systemd unit 不可用")
        if service.runtime_expected_state == "active" and status["systemd"]["query_ok"] and not status["active"]:
            warnings.append(f"{service.id}: 运行期望 active 但当前未 active")
        if service.runtime_expected_state == "stopped" and status["systemd"]["query_ok"] and status["active"]:
            warnings.append(f"{service.id}: 运行期望 stopped 但当前仍 active")
        if service.autostart is True and status["systemd"]["query_ok"] and not status["enabled"]:
            warnings.append(f"{service.id}: 声明开机自启但当前未 enabled")
        if service.autostart is False and status["systemd"]["query_ok"] and status["enabled"]:
            warnings.append(f"{service.id}: 声明不开机自启但当前仍 enabled")
        if status["health"]["configured"] and status["active"] and status["healthy"] is not True:
            warnings.append(f"{service.id}: 业务 health 未通过")

    filesystem = filesystem_metrics(ctx.filesystem_path)
    memory = read_meminfo(ctx.proc_meminfo_path)
    if filesystem.get("disk_free_percent") is not None and filesystem["disk_free_percent"] < 15:
        warnings.append("根文件系统剩余空间低于 15%")
    if filesystem.get("inode_free_percent") is not None and filesystem["inode_free_percent"] < 15:
        warnings.append("根文件系统剩余 inode 低于 15%")
    if memory.get("memory_available_percent") is not None and memory["memory_available_percent"] < 10:
        warnings.append("可用内存低于 10%")

    journal_result = ctx.runner.run([ctx.journalctl_bin, "--disk-usage", "--quiet"], timeout=15.0)
    journald = {
        "query_ok": journal_result.returncode == 0,
        "disk_usage": clipped(journal_result.stdout),
        "error": None if journal_result.returncode == 0 else clipped(journal_result.stderr),
    }
    if not journald["query_ok"]:
        warnings.append("无法读取 journald 磁盘用量")

    caddy = query_unit("caddy.service", ctx)
    caddy_required = any(service.exposure == "public" for service in services)
    if caddy_required and not caddy["active"]:
        warnings.append("存在 public 服务，但 Caddy 未 active")

    ports = [port for service in services if (port := declared_port_status(service)) is not None]
    status_by_id = {status["id"]: status for status in statuses}
    service_by_id = {service.id: service for service in services}
    for port in ports if not host_only else ():
        service = service_by_id[port["service"]]
        status = status_by_id[port["service"]]
        if port["listening"] is False and (
            status["active"] or service.runtime_expected_state == "active"
        ):
            warnings.append(f"{port['service']}: 声明端口 {port['bind']}:{port['port']} 未监听")

    reboot_required = ctx.reboot_required_path.exists()
    if reboot_required:
        warnings.append("系统存在待重启状态")

    recent_backup = most_recent_backup(ctx.backups_dir)
    if recent_backup.get("error"):
        warnings.append(f"备份目录扫描失败：{recent_backup['error']}")

    data = {
        "services": statuses,
        "filesystem": filesystem,
        "memory": memory,
        "ports": ports,
        "journald": journald,
        "caddy": caddy,
        "reboot_required": reboot_required,
        "ops_python_version": sys.version.split()[0],
        "shared_python": read_shared_python_version(ctx.shared_python_dir),
        "recent_backup": recent_backup,
        # The envelope's ok=true means the diagnostic command executed.  These
        # two fields express whether the diagnosed server state is healthy.
        "overall_healthy": not warnings,
        "warning_count": len(warnings),
    }
    recommended = "逐项处理 warnings；doctor 不会自动修改服务器" if warnings else None
    return data, warnings, recommended


def response(
    command: str,
    *,
    data: Any,
    changed: bool = False,
    warnings: Iterable[str] = (),
    recommended_action: str | None = None,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "ok": True,
        "command": command,
        "time": utc_now(),
        "changed": bool(changed),
        "warnings": list(warnings),
        "recommended_action": recommended_action,
        "data": data,
        "error": None,
    }


def error_response(command: str | None, error: CtlError) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "ok": False,
        "command": command,
        "time": utc_now(),
        "changed": error.changed,
        "warnings": [],
        "recommended_action": error.recommended_action,
        "data": None,
        "error": {"code": error.code, "message": error.message, "details": error.details},
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise CtlError("INVALID_ARGUMENT", message)


def build_parser() -> SafeArgumentParser:
    parser = SafeArgumentParser(prog="vpsopsctl", description="HostOps registry-gated service controller")
    parser.add_argument("--json", dest="json_output", action="store_true", help="输出稳定 JSON")
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=SafeArgumentParser)

    def add_json(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument(
            "--json",
            dest="json_output",
            action="store_true",
            default=argparse.SUPPRESS,
            help="输出稳定 JSON",
        )

    list_parser = subparsers.add_parser("list", help="列出 registry 白名单及运行态")
    add_json(list_parser)

    status_parser = subparsers.add_parser("status", help="查看一个或全部服务状态")
    status_parser.add_argument("service", nargs="?")
    add_json(status_parser)

    for action in ("start", "stop", "restart", "enable", "disable"):
        action_parser = subparsers.add_parser(action, help=f"{action} registry 服务")
        action_parser.add_argument("service")
        if action == "stop":
            action_parser.add_argument("--retire", action="store_true", help="停用并记录声明态")
            action_parser.add_argument(
                "--reason",
                "--retired-reason",
                dest="retirement_reason",
                help="--retire 的停用原因（可选）",
            )
        elif action == "start":
            action_parser.add_argument("--resume", action="store_true", help="恢复声明态并启动")
        add_json(action_parser)

    logs_parser = subparsers.add_parser("logs", help="读取受限行数的 journald 日志")
    logs_parser.add_argument("service")
    logs_parser.add_argument("--lines", type=int, default=200)
    add_json(logs_parser)

    doctor_parser = subparsers.add_parser("doctor", help="执行只读诊断")
    add_json(doctor_parser)
    add_json(subparsers.add_parser("overview-context", help="只读主机诊断，服务状态由调用方复用"))

    candidates_parser = subparsers.add_parser("candidates", help="列出已审核的自启候选程序")
    add_json(candidates_parser)

    migration_parser = subparsers.add_parser(
        "migrate-runtime-expectations",
        help="仅原子补齐旧 registry 的 runtime_expected_state，不修改任何 Unit",
    )
    add_json(migration_parser)

    adopt_parser = subparsers.add_parser("adopt", help="将已审核程序纳入管理并开启自启")
    adopt_parser.add_argument("candidate")
    add_json(adopt_parser)
    return parser


def dispatch(args: argparse.Namespace, ctx: Context) -> dict[str, Any]:
    command = args.command
    if command == "migrate-runtime-expectations":
        data, warnings, recommended = migrate_legacy_runtime_expectations(ctx)
        return response(
            command,
            data=data,
            changed=data["changed"],
            warnings=warnings,
            recommended_action=recommended,
        )
    services = load_registry(ctx.registry_path)
    if command == "list":
        statuses = [service_status(service, ctx, check_health=False) for service in services]
        warnings = [f"{item['id']}: systemd unit 不可用" for item in statuses if not item["systemd"]["query_ok"]]
        return response(command, data={"services": statuses, "count": len(statuses)}, warnings=warnings)
    if command == "status":
        if args.service is None:
            # Bound concurrent read-only probes and preserve registry order.
            with ThreadPoolExecutor(max_workers=3) as probes:
                statuses = list(probes.map(lambda service: service_status(service, ctx), services))
        else:
            statuses = [service_status(lookup_service(services, args.service), ctx)]
        warnings = [f"{item['id']}: systemd unit 不可用" for item in statuses if not item["systemd"]["query_ok"]]
        return response(command, data={"services": statuses, "count": len(statuses)}, warnings=warnings)
    if command in WRITE_ACTIONS:
        service = lookup_service(services, args.service)
        data, warnings, recommended = perform_action(
            command,
            service,
            ctx,
            retire=bool(getattr(args, "retire", False)),
            resume=bool(getattr(args, "resume", False)),
            retirement_reason=getattr(args, "retirement_reason", None),
        )
        return response(
            command,
            data=data,
            changed=data["changed"],
            warnings=warnings,
            recommended_action=recommended,
        )
    if command == "logs":
        service = lookup_service(services, args.service)
        return response(command, data=read_logs(service, args.lines, ctx))
    if command in {"doctor", "overview-context"}:
        data, warnings, recommended = doctor(services, ctx, host_only=command == "overview-context")
        return response(command, data=data, warnings=warnings, recommended_action=recommended)
    if command == "candidates":
        candidates = load_autostart_candidates(ctx)
        states = list_candidate_states(candidates, services, ctx)
        return response(command, data={"candidates": states, "count": len(states)})
    if command == "adopt":
        data, warnings, recommended = perform_autostart_adoption(args.candidate, ctx)
        return response(
            command,
            data=data,
            changed=data["changed"],
            warnings=warnings,
            recommended_action=recommended,
        )
    raise CtlError("INVALID_ARGUMENT", "未知命令")


def bool_text(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def print_human(payload: Mapping[str, Any]) -> None:
    if not payload["ok"]:
        error = payload["error"]
        print(f"错误 [{error['code']}]: {error['message']}", file=sys.stderr)
        if payload["recommended_action"]:
            print(f"建议: {payload['recommended_action']}", file=sys.stderr)
        return
    command = payload["command"]
    data = payload["data"]
    if command == "list":
        print("SERVICE\tUNIT\tRISK\tAUTOSTART\tBOOT_ALIGNMENT\tDECLARED_STATE\tACTUAL_STATE\tALIGNMENT\tENABLED\tACTIVE\tPUBLIC_PATH\tFRONTEND_URL")
        for service in data["services"]:
            print(
                f"{service['id']}\t{service['unit']}\t{service['risk_class'] or '-'}\t"
                f"{bool_text(service['autostart'])}\t{service['boot_alignment_label']}\t"
                f"{service['declared_state']}\t"
                f"{service['actual_state']}\t{service['state_alignment_label']}\t"
                f"{bool_text(service['enabled'])}\t{bool_text(service['active'])}\t"
                f"{service['public_path'] or '-'}\t"
                f"{service['frontend_url'] or '-'}"
            )
    elif command == "status":
        print("SERVICE\tAUTOSTART\tBOOT_ALIGNMENT\tDECLARED_STATE\tACTUAL_STATE\tALIGNMENT\tENABLED\tACTIVE\tHEALTHY\tSUBSTATE\tRESTARTS\tPUBLIC_PATH\tFRONTEND_URL")
        for item in data["services"]:
            print(
                f"{item['id']}\t{bool_text(item['autostart'])}\t{item['boot_alignment_label']}\t"
                f"{item['declared_state']}\t"
                f"{item['actual_state']}\t{item['state_alignment_label']}\t"
                f"{bool_text(item['enabled'])}\t{bool_text(item['active'])}\t"
                f"{bool_text(item['healthy'])}\t{item['systemd']['sub_state']}\t"
                f"{item['systemd']['restart_count']}\t{item['public_path'] or '-'}\t"
                f"{item['frontend_url'] or '-'}"
            )
    elif command in WRITE_ACTIONS:
        state = data["new_state"]
        intent = f" intent={data['intent']}" if data.get("intent") else ""
        print(
            f"{command} {data['service']}:{intent} changed={str(payload['changed']).lower()} "
            f"declared={state['declared_state']} actual={state['actual_state']} "
            f"alignment={state['state_alignment_label']} boot={state['boot_alignment_label']} "
            f"enabled={bool_text(state['enabled'])} "
            f"active={bool_text(state['active'])} "
            f"healthy={bool_text(state['healthy'])}"
        )
    elif command == "logs":
        sys.stdout.write(data["text"])
        if data["text"] and not data["text"].endswith("\n"):
            print()
    elif command == "doctor":
        print(
            f"doctor: overall_healthy={str(data['overall_healthy']).lower()} "
            f"services={len(data['services'])} warnings={data['warning_count']}"
        )
        for item in data["services"]:
            print(
                f"- {item['id']}: enabled={bool_text(item['enabled'])} "
                f"active={bool_text(item['active'])} declared={item['declared_state']} "
                f"alignment={item['state_alignment_label']} boot={item['boot_alignment_label']} "
                f"healthy={bool_text(item['healthy'])}"
            )
    elif command == "candidates":
        print("PROGRAM\tRISK\tEXPOSURE\tSTATE")
        for item in data["candidates"]:
            print(f"{item['id']}\t{item['risk_class']}\t{item['exposure']}\t{item['state']}")
    elif command == "adopt":
        state = data["new_state"]
        print(
            f"adopt {data['candidate']['id']}: changed={str(payload['changed']).lower()} "
            f"enabled={bool_text(state['enabled'])} active={bool_text(state['active'])} "
            f"healthy={bool_text(state['healthy'])}"
        )
    elif command == "migrate-runtime-expectations":
        print(
            f"migrate-runtime-expectations: changed={str(payload['changed']).lower()} "
            f"migrated={','.join(data['migrated']) or '-'} unit_actions=none"
        )
    for warning in payload["warnings"]:
        print(f"警告: {warning}", file=sys.stderr)
    if payload["recommended_action"]:
        print(f"建议: {payload['recommended_action']}", file=sys.stderr)


def main(argv: Sequence[str] | None = None, ctx: Context | None = None) -> int:
    actual_argv = list(sys.argv[1:] if argv is None else argv)
    json_requested = "--json" in actual_argv
    command_hint = next((value for value in actual_argv if value in {
        "list", "status", "start", "stop", "restart", "enable", "disable", "logs", "doctor",
        "candidates", "adopt", "migrate-runtime-expectations"
    }), None)
    try:
        args = build_parser().parse_args(actual_argv)
        json_requested = bool(args.json_output)
        payload = dispatch(args, ctx or Context())
        exit_code = 0
    except CtlError as exc:
        payload = error_response(command_hint, exc)
        exit_code = exc.exit_code
    except KeyboardInterrupt:
        error = CtlError("INTERRUPTED", "操作被中断", exit_code=130)
        payload = error_response(command_hint, error)
        exit_code = 130
    except Exception as exc:
        error = CtlError(
            "INTERNAL_ERROR",
            f"内部错误：{clipped(str(exc), 300)}",
            recommended_action="保留本次输出并由 AI 检查 vpsopsctl；不要盲目重复写操作",
            exit_code=5,
        )
        payload = error_response(command_hint, error)
        exit_code = 5
    if json_requested:
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    else:
        print_human(payload)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
