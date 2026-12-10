#!/usr/bin/python3 -I
"""vpsops 的 root 所有窄包装器。

sudoers 只授权这个文件。输入只能是固定子命令、registry service ID 和有限日志行数；
所有写操作仍由 vpsopsctl 完成。
"""

from __future__ import annotations

import json
import fcntl
import gzip
import ipaddress
import os
import re
import subprocess
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


REGISTRY = Path("/srv/hostops/ops/registry/services.json")
AUTOSTART_CANDIDATES = Path("/srv/hostops/ops/registry/autostart_candidates.json")
HISTORY = Path("/srv/hostops/ops/history/operations.jsonl")
VPSOPSCTL = "/opt/hostops/current/control"
SYSTEMCTL = "/usr/bin/systemctl"
NETWORKCTL = "/usr/bin/networkctl"
VNSTAT = "/usr/bin/vnstat"
# Included in the fresh-host network wrapper at build time.
def traffic_interface():
    setting = Path("/etc/hostops/network-interface")
    if setting.exists():
        name = setting.read_text().strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,14}", name):
            raise ValueError("无效的流量统计网卡名称")
        return name
    routes = []
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) > 7 and fields[1] == "00000000" and int(fields[3], 16) & 1:
            routes.append((int(fields[6]), fields[0]))
    return min(routes)[1] if routes else "eth0"

TRAFFIC_INTERFACE = traffic_interface()
NETWORK_INTERFACE = TRAFFIC_INTERFACE
NETWORK_WAIT_ONLINE_UNIT = "systemd-networkd-wait-online.service"
SS = "/usr/bin/ss"
IP = "/usr/sbin/ip"
FAIL2BAN = "/usr/bin/fail2ban-client"
UFW_CONF = Path("/etc/ufw/ufw.conf")
UFW_DEFAULTS = Path("/etc/default/ufw")
UFW_RULES = Path("/etc/ufw/user.rules")
UFW6_RULES = Path("/etc/ufw/user6.rules")
ACCESS_LOG = Path("/var/log/caddy/hostops-ip-access.log")
AUTH_LOG = Path("/var/log/auth.log")
UFW_LOG = Path("/var/log/ufw.log")
SECURITY_STATE = Path("/srv/hostops/ops/history/ip_blacklist.json")
SECURITY_LOCK = Path("/run/lock/vpsops-firewall.lock")
SECURITY_SCHEMA = "vpsops.ip-blacklist.v1"
MANUAL_JAIL = "hostops-manual"
ACCESS_READ_LIMIT = 8 * 1024 * 1024
SYSTEM_LOG_READ_LIMIT = 8 * 1024 * 1024
SOURCE_LIMIT = 200
SERVICE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,125}[a-z0-9])?$")
CANDIDATE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$")
PROGRAM_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
ALLOWED_ACTIONS = {"start", "stop", "restart", "enable", "disable"}
INTENT_FLAGS = {"--retire": ("stop", "retire"), "--resume": ("start", "resume")}
ALLOWED_LINES = {"100", "200", "500"}
DETAIL_PROPERTIES = (
    "MainPID",
    "ActiveEnterTimestampMonotonic",
    "CPUUsageNSec",
    "MemoryCurrent",
    "NRestarts",
    "IPAccounting",
    "IPIngressBytes",
    "IPEgressBytes",
)


def response(data: Any) -> dict[str, Any]:
    return {"ok": True, "data": data, "error": None}


def fail(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "data": None, "error": {"code": code, "message": message[:400]}}


def run(argv: Sequence[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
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


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def safe_public_ip(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 45 or value != value.strip():
        raise ValueError("无效公网 IP")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("只允许精确的公网 IPv4 或 IPv6 地址") from exc
    if not address.is_global:
        raise ValueError("只允许精确的公网 IP，不能使用回环、内网、保留地址或网段")
    return str(address)


def normalize_global_ip(value: Any) -> str | None:
    try:
        address = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped:
        address = mapped
    return str(address) if address.is_global else None


def endpoint_ip(value: str) -> str | None:
    raw = value.strip()
    if raw.startswith("[") and "]:" in raw:
        host = raw[1 : raw.rfind("]:")]
    else:
        host, separator, _ = raw.rpartition(":")
        if not separator:
            return None
    return normalize_global_ip(host)


def load_security_state() -> dict[str, Any]:
    try:
        raw = json.loads(SECURITY_STATE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"schema": SECURITY_SCHEMA, "blocked": {}, "operations": []}
    if not isinstance(raw, dict) or raw.get("schema") != SECURITY_SCHEMA:
        raise ValueError("IP 黑名单状态文件无效")
    blocked_raw = raw.get("blocked")
    operations_raw = raw.get("operations")
    if not isinstance(blocked_raw, dict) or not isinstance(operations_raw, list):
        raise ValueError("IP 黑名单状态结构无效")
    blocked: dict[str, dict[str, Any]] = {}
    for value, item in blocked_raw.items():
        address = safe_public_ip(value)
        if not isinstance(item, dict):
            raise ValueError("IP 黑名单条目无效")
        blocked[address] = {
            "ip": address,
            "blocked_at": str(item.get("blocked_at") or ""),
            "actor": "vpsops",
        }
    return {
        "schema": SECURITY_SCHEMA,
        "blocked": blocked,
        "operations": [item for item in operations_raw[-100:] if isinstance(item, dict)],
    }


def save_security_state(state: dict[str, Any]) -> None:
    SECURITY_STATE.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chmod(SECURITY_STATE.parent, 0o750)
    payload = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    temporary = SECURITY_STATE.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(temporary, 0o600)
    os.replace(temporary, SECURITY_STATE)


def append_security_operation(state: dict[str, Any], address: str, action: str, success: bool) -> None:
    operations = list(state.get("operations") or [])[-99:]
    operations.append(
        {
            "time": utc_now(),
            "ip": address,
            "action": action,
            "success": bool(success),
            "actor": "vpsops",
        }
    )
    state["operations"] = operations


def local_and_active_ssh_ips() -> set[str]:
    protected: set[str] = set()
    addresses = run([IP, "-j", "address", "show"], timeout=10)
    if addresses.returncode == 0:
        try:
            for interface in json.loads(addresses.stdout):
                for item in interface.get("addr_info", []):
                    value = normalize_global_ip(item.get("local"))
                    if value:
                        protected.add(value)
        except (json.JSONDecodeError, TypeError, AttributeError):
            pass
    sockets = run([SS, "-Hntp"], timeout=10)
    if sockets.returncode == 0:
        for line in sockets.stdout.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0] != "ESTAB":
                continue
            local, remote = parts[3], parts[4]
            _, separator, port = local.rpartition(":")
            if separator and port == "22":
                value = endpoint_ip(remote)
                if value:
                    protected.add(value)
    return protected


def ufw_status() -> tuple[str, bool]:
    # `ufw status` 会通过 iptables/nftables 查询内核规则，需要 CAP_NET_ADMIN。
    # 管理台刻意不拥有该 capability；即便 sudo 切到 root，systemd bounding set
    # 也不会把它重新授予包装器。这里改读 root 所有的固定 UFW 配置，并通过
    # systemd 只读确认服务状态。读取异常时返回 inactive，让安全页其余来源
    # 数据继续显示；写操作会因 inactive 而 fail-closed。
    service = run([SYSTEMCTL, "is-active", "ufw.service"], timeout=10)
    try:
        ufw_conf = UFW_CONF.read_text(encoding="utf-8", errors="replace")
        defaults = UFW_DEFAULTS.read_text(encoding="utf-8", errors="replace")
        rules = (
            UFW_RULES.read_text(encoding="utf-8", errors="replace")
            + "\n"
            + UFW6_RULES.read_text(encoding="utf-8", errors="replace")
        )
    except OSError:
        return "Status: unknown\nDefault: unknown (incoming)\n", False
    enabled = bool(re.search(r"(?m)^\s*ENABLED\s*=\s*yes\s*$", ufw_conf))
    default_deny = bool(
        re.search(r'(?m)^\s*DEFAULT_INPUT_POLICY\s*=\s*"(?:DROP|REJECT)"\s*$', defaults)
    )
    active = service.returncode == 0 and service.stdout.strip() == "active" and enabled
    lines = [
        f"Status: {'active' if active else 'inactive'}",
        f"Default: {'deny' if default_deny else 'unknown'} (incoming)",
    ]
    for port in (22, 80, 443):
        if re.search(rf"(?m)^### tuple ### allow tcp {port}\s", rules):
            lines.append(f"{port}/tcp ALLOW IN Anywhere")
    return "\n".join(lines) + "\n", active


def jail_banned_ips(jail: str) -> set[str]:
    result = run([FAIL2BAN, "get", jail, "banip"], timeout=10)
    if result.returncode != 0:
        raise RuntimeError(f"fail2ban jail {jail} 不可用")
    values: set[str] = set()
    for raw in result.stdout.split():
        address = normalize_global_ip(raw)
        if address:
            values.add(address)
    return values


def add_source(
    rows: dict[str, dict[str, Any]],
    address: Any,
    channel: str,
    timestamp: float,
    *,
    host: str | None = None,
    program_id: str | None = None,
) -> None:
    normalized = normalize_global_ip(address)
    if not normalized or timestamp <= 0:
        return
    item = rows.setdefault(
        normalized,
        {
            "ip": normalized,
            "last_seen_epoch": 0.0,
            "web_hits": 0,
            "ssh_hits": 0,
            "firewall_hits": 0,
            "hosts": set(),
            "programs": set(),
        },
    )
    item["last_seen_epoch"] = max(float(item["last_seen_epoch"]), timestamp)
    key = {"web": "web_hits", "ssh": "ssh_hits", "firewall": "firewall_hits"}[channel]
    item[key] += 1
    if host:
        item["hosts"].add(host[:120])
    if program_id and PROGRAM_ID_RE.fullmatch(program_id):
        item["programs"].add(program_id)


def read_tail(path: Path, maximum: int) -> bytes:
    with path.open("rb") as handle:
        size = path.stat().st_size
        offset = max(0, size - maximum)
        handle.seek(offset)
        data = handle.read(maximum)
    if offset:
        _, _, data = data.partition(b"\n")
    return data


def collect_access_sources(
    rows: dict[str, dict[str, Any]],
    cutoff: float,
    programs: dict[str, dict[str, Any]] | None = None,
) -> None:
    paths: list[Path] = []
    try:
        candidates = sorted(
            ACCESS_LOG.parent.glob(f"{ACCESS_LOG.stem}*.log*"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        )
        paths = candidates[:3]
    except OSError:
        pass
    if ACCESS_LOG.exists() and ACCESS_LOG not in paths:
        paths.insert(0, ACCESS_LOG)
    for path in paths[:3]:
        try:
            if path.suffix == ".gz":
                with gzip.open(path, "rb") as handle:
                    data = handle.read(ACCESS_READ_LIMIT)
            else:
                data = read_tail(path, ACCESS_READ_LIMIT)
        except OSError:
            continue
        for raw in data.splitlines():
            try:
                item = json.loads(raw)
                timestamp = float(item.get("ts") or 0)
                request = item.get("request") or {}
            except (json.JSONDecodeError, TypeError, ValueError, AttributeError):
                continue
            if timestamp < cutoff or not isinstance(request, dict):
                continue
            address = normalize_global_ip(request.get("client_ip") or request.get("remote_ip"))
            raw_program_id = item.get("program_id")
            program_id = (
                raw_program_id
                if isinstance(raw_program_id, str) and PROGRAM_ID_RE.fullmatch(raw_program_id)
                else None
            )
            add_source(
                rows,
                address,
                "web",
                timestamp,
                host=str(request.get("host") or ""),
                program_id=program_id,
            )
            if not address or not program_id or programs is None:
                continue
            aggregate = programs.setdefault(
                program_id,
                {
                    "program_id": program_id,
                    "web_hits": 0,
                    "last_seen_epoch": 0.0,
                    "ips": set(),
                    "ip_hits": {},
                    "status_2xx": 0,
                    "status_3xx": 0,
                    "status_4xx": 0,
                    "status_5xx": 0,
                    "status_other": 0,
                },
            )
            aggregate["web_hits"] += 1
            aggregate["last_seen_epoch"] = max(float(aggregate["last_seen_epoch"]), timestamp)
            aggregate["ips"].add(address)
            aggregate["ip_hits"][address] = int(aggregate["ip_hits"].get(address, 0)) + 1
            try:
                status = int(item.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            bucket = f"status_{status // 100}xx" if 200 <= status <= 599 else "status_other"
            aggregate[bucket] += 1


def parse_log_timestamp(line: str) -> float:
    raw, separator, _ = line.partition(" ")
    if not separator:
        return 0.0
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def collect_system_log_sources(rows: dict[str, dict[str, Any]], cutoff: float) -> None:
    logs = (
        (AUTH_LOG, "ssh"),
        (UFW_LOG, "firewall"),
    )
    for base, channel in logs:
        for path in (base, base.with_name(base.name + ".1")):
            try:
                data = read_tail(path, SYSTEM_LOG_READ_LIMIT)
            except OSError:
                continue
            for raw in data.decode("utf-8", errors="replace").splitlines():
                timestamp = parse_log_timestamp(raw)
                if timestamp < cutoff:
                    continue
                if channel == "firewall":
                    match = re.search(r"\[UFW (?:BLOCK|LIMIT)\].*?\bSRC=([0-9A-Fa-f:.]+)", raw)
                else:
                    match = re.search(r"\b(?:from|by) ([0-9A-Fa-f:.]+)(?:\s|$)", raw)
                if match:
                    add_source(rows, match.group(1), channel, timestamp)


def fail2ban_status() -> dict[str, Any]:
    result = run([FAIL2BAN, "status", "sshd"], timeout=10)
    if result.returncode != 0:
        return {"active": False, "current_banned": 0, "total_banned": 0, "banned_ips": []}
    current = re.search(r"Currently banned:\s*(\d+)", result.stdout)
    total = re.search(r"Total banned:\s*(\d+)", result.stdout)
    listed = re.search(r"Banned IP list:\s*(.*)", result.stdout)
    banned = []
    if listed:
        for value in listed.group(1).split():
            normalized = normalize_global_ip(value)
            if normalized:
                banned.append(normalized)
    return {
        "active": True,
        "current_banned": int(current.group(1)) if current else len(banned),
        "total_banned": int(total.group(1)) if total else 0,
        "banned_ips": banned,
    }


def network_security() -> dict[str, Any]:
    state = load_security_state()
    status_text, active = ufw_status()
    fail2ban = fail2ban_status()
    try:
        manual_jail_ips = jail_banned_ips(MANUAL_JAIL)
        manual_jail_active = True
    except RuntimeError:
        manual_jail_ips = set()
        manual_jail_active = False
    now = time.time()
    rows: dict[str, dict[str, Any]] = {}
    programs: dict[str, dict[str, Any]] = {}
    collect_access_sources(rows, now - 86400, programs)
    collect_system_log_sources(rows, now - 86400)
    manually_blocked = set(state["blocked"])
    automatically_blocked = set(fail2ban["banned_ips"])
    for address in manually_blocked | automatically_blocked:
        rows.setdefault(
            address,
            {
                "ip": address,
                "last_seen_epoch": 0.0,
                "web_hits": 0,
                "ssh_hits": 0,
                "firewall_hits": 0,
                "hosts": set(),
                "programs": set(),
            },
        )
    sources = []
    for item in rows.values():
        epoch = float(item.pop("last_seen_epoch"))
        hosts = sorted(item.pop("hosts"))
        program_ids = sorted(item.pop("programs"))
        item["last_seen"] = (
            datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            if epoch
            else None
        )
        item["hosts"] = hosts[:8]
        item["programs"] = program_ids[:20]
        item["manual_blocked"] = item["ip"] in manually_blocked
        item["fail2ban_blocked"] = item["ip"] in automatically_blocked
        sources.append(item)
    sources.sort(key=lambda item: item.get("last_seen") or "", reverse=True)
    program_stats = []
    for item in programs.values():
        epoch = float(item.pop("last_seen_epoch"))
        unique_ips = len(item.pop("ips"))
        ip_hits = item.pop("ip_hits")
        item["unique_ips"] = unique_ips
        item["last_seen"] = (
            datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            if epoch
            else None
        )
        item["top_ips"] = [
            {"ip": address, "hits": hits}
            for address, hits in sorted(ip_hits.items(), key=lambda pair: (-pair[1], pair[0]))[:5]
        ]
        program_stats.append(item)
    program_stats.sort(
        key=lambda item: (-int(item["web_hits"]), item["program_id"])
    )
    blacklist = []
    for address, item in sorted(state["blocked"].items()):
        blacklist.append(
            {
                **item,
                "rule_active": address in manual_jail_ips,
            }
        )
    exposed_ports = []
    for port in (22, 80, 443):
        if re.search(rf"^{port}/tcp\s+ALLOW IN\s+Anywhere", status_text, re.MULTILINE):
            exposed_ports.append(port)
    return response(
        {
            "mode": "blacklist",
            "generated_at": utc_now(),
            "coverage_hours": 24,
            "access_log_sampling": True,
            "firewall": {
                "active": active,
                "default_incoming_deny": "Default: deny (incoming)" in status_text,
                "exposed_tcp_ports": exposed_ports,
            },
            "fail2ban": fail2ban,
            "manual_jail_active": manual_jail_active,
            "manual_blacklist": blacklist,
            "programs": program_stats,
            "sources": sources[:SOURCE_LIMIT],
            "operations": list(reversed(state["operations"][-30:])),
        }
    )


def change_ip_block(address: str, block: bool) -> tuple[dict[str, Any], int]:
    address = safe_public_ip(address)
    SECURITY_LOCK.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with SECURITY_LOCK.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = load_security_state()
        _, active = ufw_status()
        if not active:
            return fail("UFW_INACTIVE", "UFW 未启用，拒绝修改 IP 黑名单"), 5
        try:
            jail_ips = jail_banned_ips(MANUAL_JAIL)
        except RuntimeError:
            return fail("MANUAL_JAIL_INACTIVE", "整机黑名单 jail 未启用"), 5
        managed = address in state["blocked"]
        if block and managed:
            return response({"ip": address, "action": "block", "changed": False}), 0
        if not block and not managed:
            return fail("NOT_MANAGER_BLOCKED", "该 IP 不在管理台维护的黑名单中"), 3
        if block:
            if address in local_and_active_ssh_ips():
                return fail("PROTECTED_IP", "不能封锁服务器自身或当前 SSH 连接来源"), 3
            if address in jail_ips:
                return fail("RULE_ALREADY_EXISTS", "该 IP 已在专用全端口 jail 中，管理台不会重复接管"), 3
            result = run([FAIL2BAN, "set", MANUAL_JAIL, "banip", address], timeout=20)
            if result.returncode != 0:
                return fail("FIREWALL_UPDATE_FAILED", result.stderr or "整机 IP 封锁失败"), 5
            state["blocked"][address] = {"ip": address, "blocked_at": utc_now(), "actor": "vpsops"}
            append_security_operation(state, address, "block", True)
            try:
                save_security_state(state)
            except OSError:
                run([FAIL2BAN, "set", MANUAL_JAIL, "unbanip", address], timeout=20)
                raise
            return response({"ip": address, "action": "block", "changed": True}), 0
        result = run([FAIL2BAN, "set", MANUAL_JAIL, "unbanip", address], timeout=20)
        if result.returncode != 0:
            return fail("FIREWALL_UPDATE_FAILED", result.stderr or "整机 IP 解封失败"), 5
        previous = state["blocked"].pop(address)
        append_security_operation(state, address, "unblock", True)
        try:
            save_security_state(state)
        except OSError:
            run([FAIL2BAN, "set", MANUAL_JAIL, "banip", address], timeout=20)
            state["blocked"][address] = previous
            raise
        return response({"ip": address, "action": "unblock", "changed": True}), 0


def load_services() -> dict[str, dict[str, Any]]:
    raw = json.loads(REGISTRY.read_text(encoding="utf-8"))
    if raw.get("schema") != "vpsops.services.v1" or not isinstance(raw.get("services"), list):
        raise ValueError("registry schema 无效")
    result: dict[str, dict[str, Any]] = {}
    for item in raw["services"]:
        service_id = item.get("id")
        if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
            raise ValueError("registry service ID 无效")
        expected_unit = f"aiapp-{service_id}.service"
        if item.get("unit", expected_unit) != expected_unit:
            raise ValueError("registry unit 无效")
        result[service_id] = item
    return result


def require_service(services: dict[str, dict[str, Any]], value: str) -> dict[str, Any]:
    if not SERVICE_ID_RE.fullmatch(value) or value.isdecimal() or value not in services:
        raise ValueError("服务不在 registry 白名单中")
    return services[value]


def load_autostart_candidate_ids() -> set[str]:
    file_stat = AUTOSTART_CANDIDATES.lstat()
    if not AUTOSTART_CANDIDATES.is_file() or AUTOSTART_CANDIDATES.is_symlink():
        raise ValueError("自启候选清单类型无效")
    if file_stat.st_uid != 0 or file_stat.st_mode & 0o022:
        raise ValueError("自启候选清单权限无效")
    raw = json.loads(AUTOSTART_CANDIDATES.read_text(encoding="utf-8"))
    if (
        not isinstance(raw, dict)
        or set(raw) != {"schema", "candidates"}
        or raw.get("schema") != "vpsops.autostart-candidates.v1"
        or not isinstance(raw.get("candidates"), list)
    ):
        raise ValueError("自启候选清单结构无效")
    result: set[str] = set()
    for item in raw["candidates"]:
        if not isinstance(item, dict):
            raise ValueError("自启候选项无效")
        candidate_id = item.get("id")
        if (
            not isinstance(candidate_id, str)
            or not CANDIDATE_ID_RE.fullmatch(candidate_id)
            or candidate_id == "hostops"
            or item.get("risk_class") not in {"readonly", "product_write", "trading_write"}
            or item.get("boot_safe") is not True
            or candidate_id in result
        ):
            raise ValueError("自启候选项未通过安全校验")
        result.add(candidate_id)
    return result


def ctl(args: Sequence[str], timeout: float = 75.0) -> tuple[dict[str, Any], int]:
    result = run([VPSOPSCTL, *args, "--json"], timeout=timeout)
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return fail("INVALID_VPSOPSCTL_OUTPUT", "vpsopsctl 输出无效"), 5
    return payload, result.returncode


def parse_properties(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in DETAIL_PROPERTIES:
            normalized = value.strip().lower()
            if normalized in {"yes", "true"}:
                result[key] = True
            elif normalized in {"no", "false"}:
                result[key] = False
            elif normalized.startswith("["):
                result[key] = None
            else:
                try:
                    result[key] = int(value)
                except ValueError:
                    result[key] = None
    return result


def property_counter(properties: dict[str, Any], key: str) -> int | None:
    value = properties.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return max(0, value)


def details(services: dict[str, dict[str, Any]]) -> dict[str, Any]:
    now_monotonic = time.monotonic()
    rows = []
    for service_id in sorted(services):
        unit = f"aiapp-{service_id}.service"
        result = run(
            [SYSTEMCTL, "show", unit, "--no-pager", "--property=" + ",".join(DETAIL_PROPERTIES)],
            timeout=10,
        )
        props = parse_properties(result.stdout)
        entered = (property_counter(props, "ActiveEnterTimestampMonotonic") or 0) / 1_000_000
        rows.append(
            {
                "id": service_id,
                "main_pid": property_counter(props, "MainPID") or 0,
                "memory_bytes": property_counter(props, "MemoryCurrent") or 0,
                "cpu_usage_ns": property_counter(props, "CPUUsageNSec") or 0,
                "restart_count": property_counter(props, "NRestarts") or 0,
                "ip_accounting": props.get("IPAccounting") is True,
                "ip_ingress_bytes": property_counter(props, "IPIngressBytes"),
                "ip_egress_bytes": property_counter(props, "IPEgressBytes"),
                "uptime_seconds": max(0, round(now_monotonic - entered)) if entered else 0,
            }
        )
    return response({"services": rows})


def vnstat_host() -> dict[str, Any]:
    result = run([VNSTAT, "--json", "-i", TRAFFIC_INTERFACE], timeout=15)
    if result.returncode != 0:
        raise RuntimeError("vnStat 读取失败")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("vnStat 输出无效") from exc
    interfaces = payload.get("interfaces") if isinstance(payload, dict) else None
    interface = interfaces[0] if isinstance(interfaces, list) and interfaces and isinstance(interfaces[0], dict) else None
    if interface is None:
        raise RuntimeError("vnStat 未返回目标网卡")
    traffic = interface.get("traffic") if isinstance(interface.get("traffic"), dict) else {}
    months = []
    for raw in traffic.get("month", []) if isinstance(traffic.get("month"), list) else []:
        if not isinstance(raw, dict):
            continue
        date = raw.get("date") if isinstance(raw.get("date"), dict) else {}
        try:
            year = int(date.get("year"))
            month = int(date.get("month"))
            rx = max(0, int(raw.get("rx") or 0))
            tx = max(0, int(raw.get("tx") or 0))
        except (TypeError, ValueError):
            continue
        if not 2000 <= year <= 2100 or not 1 <= month <= 12:
            continue
        months.append(
            {
                "period": f"{year:04d}-{month:02d}",
                "available": True,
                "rx_bytes": rx,
                "tx_bytes": tx,
                "total_bytes": rx + tx,
            }
        )
    updated = interface.get("updated") if isinstance(interface.get("updated"), dict) else {}
    updated_timestamp = updated.get("timestamp")
    try:
        updated_at = datetime.fromtimestamp(float(updated_timestamp), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        updated_at = utc_now()
    return {
        "available": bool(months),
        "interface": str(interface.get("name") or TRAFFIC_INTERFACE),
        "updated_at": updated_at,
        "months": months[-2:],
    }


def traffic_snapshot(services: dict[str, dict[str, Any]]) -> dict[str, Any]:
    details_data = details(services).get("data") or {}
    details_by_id = {
        str(item.get("id")): item
        for item in details_data.get("services", [])
        if isinstance(item, dict) and item.get("id")
    }
    rows = []
    for service_id, service in sorted(services.items()):
        item = details_by_id.get(service_id, {})
        rows.append(
            {
                "service_id": service_id,
                "name": str(service.get("name") or service_id)[:160],
                "ip_accounting": item.get("ip_accounting") is True,
                "ip_ingress_bytes": item.get("ip_ingress_bytes"),
                "ip_egress_bytes": item.get("ip_egress_bytes"),
            }
        )
    return response({"host": vnstat_host(), "services": rows})


def history(limit: int) -> dict[str, Any]:
    rows: deque[dict[str, Any]] = deque(maxlen=limit)
    try:
        with HISTORY.open("r", encoding="utf-8") as handle:
            for line in handle:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                result_raw = item.get("result")
                result = result_raw if isinstance(result_raw, dict) else {}
                verification_raw = item.get("verification")
                verification = verification_raw if isinstance(verification_raw, dict) else {}
                operator_raw = item.get("operator")
                operator = operator_raw if isinstance(operator_raw, dict) else {}
                target_raw = item.get("target")
                target = target_raw if isinstance(target_raw, dict) else {}
                legacy_result = str(result_raw or "")
                legacy_success = legacy_result.lower() in {"ok", "success", "verified", "passed"}
                rows.append(
                    {
                        "time": item.get("time") or item.get("timestamp"),
                        "operator": operator.get("sudo_user") or operator.get("user") or item.get("actor"),
                        "service": target.get("service") or item.get("domain"),
                        "operation": item.get("operation") or item.get("action"),
                        "intent": item.get("intent"),
                        "success": bool(result.get("ok")) if result else legacy_success,
                        "code": result.get("code") if result else (legacy_result or None),
                        "changed": bool(item.get("changed")),
                        "healthy": verification.get("healthy"),
                        "health_status": verification.get("health_status"),
                        "declared_state": verification.get("declared_state"),
                        "actual_state": verification.get("actual_state"),
                        "state_alignment": verification.get("state_alignment"),
                        "runtime_expected_state": verification.get("runtime_expected_state"),
                        "autostart": verification.get("autostart"),
                        "boot_alignment": verification.get("boot_alignment"),
                        "retired_reason": verification.get("retired_reason"),
                        "retired_at": verification.get("retired_at"),
                    }
                )
    except FileNotFoundError:
        pass
    return response({"operations": list(reversed(rows))})


def ports() -> dict[str, Any]:
    result = run([SS, "-H", "-lntup"], timeout=10)
    if result.returncode != 0:
        return fail("PORT_QUERY_FAILED", "监听端口查询失败")
    rows: list[dict[str, Any]] = []
    pattern = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        protocol, state = parts[0], parts[1]
        local = parts[4]
        address, separator, port = local.rpartition(":")
        if not separator or not port.isdecimal():
            continue
        process_match = pattern.search(line)
        rows.append(
            {
                "protocol": protocol,
                "state": state,
                "address": address.strip("[]") or "*",
                "port": int(port),
                "process": process_match.group(1)[:80] if process_match else None,
                "pid": int(process_match.group(2)) if process_match else None,
            }
        )
    rows.sort(key=lambda item: (item["port"], item["protocol"], item["address"]))
    return response({"ports": rows})


def network_wait_online_is_low_impact() -> bool:
    networkd = run([SYSTEMCTL, "is-active", "systemd-networkd.service"], timeout=5)
    if networkd.returncode != 0 or networkd.stdout.strip() != "active":
        return False
    status = run([NETWORKCTL, "status", NETWORK_INTERFACE, "--json=short"], timeout=5)
    if status.returncode != 0:
        return False
    try:
        payload = json.loads(status.stdout)
    except (json.JSONDecodeError, TypeError):
        return False
    return (
        payload.get("OnlineState") == "online"
        and payload.get("OperationalState") in {"degraded", "routable"}
    )


def failed_units(services: dict[str, dict[str, Any]]) -> dict[str, Any]:
    result = run([SYSTEMCTL, "--failed", "--no-legend", "--no-pager", "--plain"], timeout=10)
    registered_units = {f"aiapp-{service_id}.service" for service_id in services}
    names = [line.split()[0] for line in result.stdout.splitlines() if line.split()]
    low_impact_network_wait = (
        NETWORK_WAIT_ONLINE_UNIT in names and network_wait_online_is_low_impact()
    )
    units = []
    for name in names:
        actionable = not (
            name == NETWORK_WAIT_ONLINE_UNIT and low_impact_network_wait
        )
        units.append(
            {
                "unit": name,
                "scope": "registered" if name in registered_units else "system",
                "actionable": actionable,
                "reason": (
                    "当前网络已在线，不影响已登记服务"
                    if not actionable
                    else None
                ),
            }
        )
    return response(
        {
            "count": len(units),
            "actionable_count": sum(1 for item in units if item["actionable"]),
            "names": names,
            "units": units,
        }
    )


def dispatch(argv: Sequence[str]) -> tuple[dict[str, Any], int]:
    if not argv:
        return fail("INVALID_ARGUMENT", "缺少子命令"), 2
    command = argv[0]
    if command == "network-security" and len(argv) == 1:
        return network_security(), 0
    if command == "ip-block" and len(argv) == 2:
        return change_ip_block(argv[1], True)
    if command == "ip-unblock" and len(argv) == 2:
        return change_ip_block(argv[1], False)
    if command == "candidates" and len(argv) == 1:
        return ctl(["candidates"])
    if command == "adopt" and len(argv) == 2:
        candidate_id = argv[1]
        try:
            allowed_candidates = load_autostart_candidate_ids()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return fail("INVALID_AUTOSTART_CATALOG", str(exc)), 5
        if not CANDIDATE_ID_RE.fullmatch(candidate_id) or candidate_id not in allowed_candidates:
            return fail("INVALID_AUTOSTART_CANDIDATE", "程序不在已审核的自启候选清单中"), 2
        return ctl(["adopt", candidate_id], timeout=120.0)
    services = load_services()
    if command in {"list", "status", "doctor", "overview-context"} and len(argv) == 1:
        return ctl([command])
    if command == "details" and len(argv) == 1:
        return details(services), 0
    if command == "traffic-snapshot" and len(argv) == 1:
        return traffic_snapshot(services), 0
    if command == "ports" and len(argv) == 1:
        return ports(), 0
    if command == "failed" and len(argv) == 1:
        return failed_units(services), 0
    if command == "history" and len(argv) == 2 and argv[1].isdecimal():
        limit = int(argv[1])
        if not 1 <= limit <= 200:
            raise ValueError("history limit 无效")
        return history(limit), 0
    if command == "logs" and len(argv) == 3 and argv[2] in ALLOWED_LINES:
        try:
            require_service(services, argv[1])
        except ValueError as exc:
            return fail("INVALID_SERVICE", str(exc)), 2
        return ctl(["logs", argv[1], "--lines", argv[2]])
    if command == "action" and len(argv) in {3, 4} and argv[1] in ALLOWED_ACTIONS:
        action, service_id = argv[1], argv[2]
        intent = None
        if len(argv) == 4:
            intent_spec = INTENT_FLAGS.get(argv[3])
            if intent_spec is None or intent_spec[0] != action:
                return fail("INVALID_ARGUMENT", "停用/恢复标志只能分别和 stop/start 一起使用"), 2
            intent = intent_spec[1]
        try:
            service = require_service(services, service_id)
        except ValueError as exc:
            return fail("INVALID_SERVICE", str(exc)), 2
        risk = service.get("risk_class")
        if service_id == "hostops":
            return fail("SELF_CONTROL_FORBIDDEN", "管理控制台自身不能经 Web 或 Bot 控制"), 3
        if risk not in {"readonly", "product_write", "trading_write"}:
            return fail("INVALID_RISK_CLASS", "风险等级无效"), 3
        return ctl([action, service_id, argv[3]]) if intent else ctl([action, service_id])
    return fail("INVALID_ARGUMENT", "参数不在固定白名单内"), 2


def main(argv: Sequence[str] | None = None) -> int:
    try:
        payload, exit_code = dispatch(list(sys.argv[1:] if argv is None else argv))
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        payload, exit_code = fail("CONTROL_ERROR", str(exc)), 5
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
