"""Local, observational disk monitoring. Never mounts, repairs or writes a disk."""
from __future__ import annotations

import atexit
from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import threading
import time

from disk_notifications import DiskNotifications
from project_storage import ProjectStorage


def now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class DiskMonitor:
    def __init__(self, app_dir: Path):
        self.app_dir = Path(app_dir)
        config_path = self.app_dir / "磁盘监控配置.json"
        self.config = json.loads(config_path.read_text()) if config_path.exists() else {
            "display_name": "尚未登记外置盘", "volume_uuid": ""
        }
        self.state_dir = self.app_dir / "runtime" / "disk-monitor"
        self.storage = ProjectStorage(self.app_dir)
        self.notifications = DiskNotifications(self.state_dir)
        self.events = deque(maxlen=100)
        self.lock = threading.RLock()
        self.changed = threading.Event()
        self.stopped = threading.Event()
        self.helper = None
        self.probe = None
        self.last_probe = 0.0
        self.last_unmount = 0.0
        self.last_sleep = None
        self.last_good = None
        self.outage_start = None
        self.count = 0
        self.started = False
        self.state = {"status": "starting", "checked_at": None, "event_listener": "starting",
                      "read_status": "not_checked", "temperature": None}

    def start(self):
        if self.started:
            return
        self.started = True
        if sys.platform != "darwin":
            self.state.update(status="unsupported", event_listener="unsupported")
            return
        if not self.config.get("volume_uuid"):
            self.state.update(status="未配置", event_listener="未配置")
            return
        self.storage.start()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        for f in [self.state_dir / "events.previous.jsonl", self.state_dir / "events.jsonl"]:
            if f.exists():
                for line in f.read_text(errors="replace").splitlines()[-100:]:
                    try:
                        self.events.append(json.loads(line))
                    except ValueError:
                        pass
        self._event("monitor_started", "监控启动；未覆盖停机期间的事件")
        threading.Thread(target=self._watch, daemon=True, name="disk-events").start()
        threading.Thread(target=self._loop, daemon=True, name="disk-sampler").start()
        atexit.register(self.close)

    def close(self):
        self.storage.stop.set()
        self.stopped.set()
        self.changed.set()
        for child in [self.helper, self.probe]:
            if child and child.poll() is None:
                child.terminate()

    def _event(self, kind, message, **extra):
        row = {"at": now(), "kind": kind, "message": message, **extra}
        with self.lock:
            self.events.append(row)
            if self.state_dir.exists():
                log = self.state_dir / "events.jsonl"
                if log.exists() and log.stat().st_size > 1024 * 1024:
                    log.replace(self.state_dir / "events.previous.jsonl")
                with log.open("a") as f:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def observe(self, event):
        kind = event.get("kind")
        if kind in {"sleep", "wake"}:
            self.last_sleep = {"kind": kind, "at": event.get("at", now())}
            self._event(kind, "系统即将睡眠" if kind == "sleep" else "系统已唤醒")
        elif kind == "watcher_ready":
            with self.lock:
                self.state["event_listener"] = "running"
        elif event.get("uuid", "").upper() != self.config["volume_uuid"]:
            return
        elif kind == "unmount_requested":
            self.last_unmount = time.monotonic()
            self._event(kind, "观察到卸载请求；不等于已确认人为安全弹出")
        elif kind in {"appeared", "disappeared", "description_changed"}:
            if kind == "disappeared":
                requested = time.monotonic() - self.last_unmount < 30
                self._event(kind, "卸载请求后卷消失" if requested else "卷消失，原因待确认",
                            severity="info" if requested else "warning", sleep_context=self.last_sleep)
                self.notifications.disconnected(requested=requested)
                # Preserve a transient detach even if reconnect happens between samples.
                with self.lock:
                    self._transition(self.state.get("status"), "missing")
                    self.state.update(status="missing", mount=None, read_status="offline",
                                      offline_since=self.outage_start, disconnect_count=self.count)
            elif kind == "appeared":
                self._event(kind, "发现目标卷", mounted=event.get("mounted"))
        self.changed.set()

    def _watch(self):
        binary = Path(os.environ.get("HOSTOPS_DISK_WATCHER", self.app_dir / "disk_event_watcher"))
        if not binary.is_file():
            with self.lock:
                self.state["event_listener"] = "unavailable"
            self._event("watcher_unavailable", "事件组件未安装，降级为每60秒检查，可能漏掉短暂掉盘")
            return
        while not self.stopped.is_set():
            try:
                self.helper = subprocess.Popen([str(binary), self.config["volume_uuid"]],
                                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                for line in self.helper.stdout:
                    try:
                        self.observe(json.loads(line))
                    except ValueError:
                        continue
            except OSError:
                pass
            if not self.stopped.is_set():
                with self.lock:
                    self.state["event_listener"] = "unavailable"
                self._event("watcher_unavailable", "事件组件退出，10秒后重试；定期检查仍继续")
                self.stopped.wait(10)

    def _read_probe(self, mount):
        # A separate process bounds hung stat/open calls; never spawn a second
        # probe if a previous kernel I/O has not exited after termination.
        if self.probe and self.probe.poll() is None:
            return {"read_status": "timeout", "read_detail": "上次读取尚未退出，停止追加探测"}
        relative = Path(self.config["read_probe_relative"])
        if relative.is_absolute() or ".." in relative.parts:
            return {"read_status": "error", "read_detail": "探测路径配置无效"}
        code = """import os,sys,json,fcntl,time
p=sys.argv[1]; root=sys.argv[2]; t=time.monotonic()
print(json.dumps(dict(phase='capacity')),flush=True)
try:
 s=os.statvfs(root)
 print(json.dumps(dict(phase='open',free_bytes=s.f_bavail*s.f_frsize,total_bytes=s.f_blocks*s.f_frsize)),flush=True)
 if sys.argv[3] != 'enabled':
  print(json.dumps(dict(read_status='permission_required',read_detail='文件读取探测等待可移动宗卷授权，暂不重复请求；连接与容量观察继续',free_bytes=s.f_bavail*s.f_frsize,total_bytes=s.f_blocks*s.f_frsize)))
  sys.exit(0)
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  print(json.dumps(dict(phase='read')),flush=True)
  fcntl.fcntl(fd,48,1); data=os.read(fd,4096)
 finally: os.close(fd)
 print(json.dumps(dict(read_status='ok' if data else 'empty',read_ms=round((time.monotonic()-t)*1000,2),free_bytes=s.f_bavail*s.f_frsize,total_bytes=s.f_blocks*s.f_frsize)))
except OSError as e:
 print(json.dumps(dict(read_status='error',read_detail=str(e))))
"""
        self.probe = subprocess.Popen([sys.executable, "-c", code, str(Path(mount) / relative), mount,
                                       "enabled" if self.config.get("read_probe_enabled", True) else "disabled"],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        deadline = time.monotonic() + 5
        while self.probe.poll() is None and time.monotonic() < deadline:
            time.sleep(.05)
        if self.probe.poll() is None:
            self.probe.kill()
            os.set_blocking(self.probe.stdout.fileno(), False)
            try:
                partial = self.probe.stdout.read() or ""
                stages = [json.loads(line) for line in partial.splitlines()]
            except (OSError, ValueError, TypeError):
                stages = []
            finally:
                self.probe.stdout.close()
            phase = stages[-1].get("phase", "interpreter_start") if stages else "interpreter_start"
            capacity = {k: v for stage in stages for k, v in stage.items() if k in {"free_bytes", "total_bytes"}}
            return {"read_status": "timeout", "read_detail": "只读探测超过5秒，阶段：" + phase, **capacity}
        try:
            return json.loads(self.probe.stdout.read().splitlines()[-1])
        except (ValueError, IndexError):
            return {"read_status": "error", "read_detail": "读取探测未返回有效结果"}
        finally:
            self.probe.stdout.close()

    def sample(self):
        previous = self.state.get("status")
        try:
            enabled = json.loads((self.app_dir / "磁盘监控配置.json").read_text()).get("read_probe_enabled", True)
            if enabled != self.config.get("read_probe_enabled", True):
                self.last_probe = 0.0
            self.config["read_probe_enabled"] = enabled
            p = subprocess.run(["/usr/sbin/diskutil", "info", "-plist", self.config["volume_uuid"]],
                               capture_output=True, timeout=8)
            if p.returncode:
                detail = (p.stdout + p.stderr).decode(errors="replace")
                if "Could not find disk" in detail or "Unable to find disk" in detail:
                    result = {"status": "missing", "mount": None, "read_status": "offline"}
                else:
                    result = {"status": "unknown", "error": "磁盘查询失败，不能据此断言掉盘"}
            else:
                data = plistlib.loads(p.stdout)
                if data.get("VolumeUUID", "").upper() != self.config["volume_uuid"]:
                    raise ValueError("卷身份不匹配")
                mount = data.get("MountPoint")
                result = {"status": "online" if mount else "unmounted", "mount": mount,
                          "device": data.get("DeviceIdentifier"), "protocol": data.get("BusProtocol"),
                          "read_status": self.state.get("read_status", "not_checked") if mount else "offline"}
                probe_interval = 300 if self.state.get("read_status") in {"ok", "permission_required"} else 60
                if mount and (time.monotonic() - self.last_probe >= probe_interval or previous != "online"):
                    self.last_probe = time.monotonic()
                    result.update(self._read_probe(mount))
                    result["read_checked_at"] = now()
                    if result["read_status"] == "ok":
                        result["read_detail"] = None
                        if self.state.get("read_status") in {"error", "timeout", "empty"}:
                            self._event("read_recovered", "只读探测恢复；不代表已确认先前异常的根因")
                    if result["read_status"] not in {"ok", "permission_required"} and result["read_status"] != self.state.get("read_status"):
                        self._event("read_failed", "卷仍挂载但读取异常；原因待确认", severity="warning")
        except (OSError, ValueError, subprocess.TimeoutExpired, plistlib.InvalidFileException) as e:
            result = {"status": "unknown", "error": "查询超时或不可用：" + str(e)[:160]}
        self._transition(previous, result["status"])
        with self.lock:
            self.state.update(result, checked_at=now(), last_good=self.last_good,
                              offline_since=self.outage_start, disconnect_count=self.count)
            if result["status"] == "online":
                self.last_good = now()
                self.state["last_good"] = self.last_good
            if self.started:
                self.notifications.sample(self.state, requested=time.monotonic() - self.last_unmount < 30)
            if self.state_dir.exists():
                tmp = self.state_dir / "latest.next"
                tmp.write_text(json.dumps(self.snapshot(), ensure_ascii=False))
                tmp.replace(self.state_dir / "latest.json")

    def _transition(self, previous, current):
        if previous == current:
            return
        if current in {"missing", "unmounted"} and self.last_good and not self.outage_start:
            self.count += 1
            self.outage_start = now()
            self._event("offline", "目标卷离线；请结合卸载请求与睡眠事件判断原因",
                        severity="info" if time.monotonic() - self.last_unmount < 30 else "warning")
        elif current == "online" and self.outage_start:
            self._event("recovered", "目标卷重新挂载", offline_since=self.outage_start)
            self.outage_start = None
        elif current == "unknown":
            self._event("query_failed", "磁盘状态暂时无法确认", severity="warning")

    def _event_history(self):
        # Derive presentation from later evidence; never rewrite original event logs.
        recovery = {}
        if self.state.get("status") == "online":
            recovery.update(offline=self.state.get("checked_at"), disappeared=self.state.get("checked_at"))
            if self.state.get("read_status") == "ok":
                recovery["read_failed"] = self.state.get("read_checked_at")
        if self.state.get("status") in {"online", "missing", "unmounted"}:
            recovery["query_failed"] = self.state.get("checked_at")
        if self.state.get("event_listener") == "running":
            recovery["watcher_unavailable"] = self.state.get("checked_at")
        rows = []
        for event in reversed(self.events):
            row = dict(event)
            kind = row["kind"]
            if kind in {"read_failed", "offline", "disappeared", "query_failed", "watcher_unavailable"}:
                end = recovery.get(kind)
                # Require strictly later evidence, including across monitor restarts.
                resolved = bool(end and row.get("at") and datetime.fromisoformat(end) > datetime.fromisoformat(row["at"]))
                row.update(resolution="recovered" if resolved else "unconfirmed",
                           recovered_at=end if resolved else None)
            rows.append(row)
            if kind == "read_recovered":
                recovery["read_failed"] = row["at"]
            elif kind == "recovered":
                recovery.update(offline=row["at"], disappeared=row["at"])
        return rows

    def snapshot(self):
        with self.lock:
            return {**self.state, "name": self.config["display_name"], "uuid": self.config["volume_uuid"],
                    "project_storage": self.storage.snapshot(), "events": self._event_history(), "history_limit": 100,
                    "sample_seconds": 60, "probe_seconds": 300, "started": self.started,
                    "temperature_detail": "当前USB接口未提供可读取的温度，不能判断温度是否正常",
                    "coverage": "仅覆盖控制台运行期间；事件用于取证，不自动归因或修复"}

    def _loop(self):
        while not self.stopped.is_set():
            self.changed.clear()
            try:
                self.sample()
            except Exception as e:
                with self.lock:
                    self.state.update(status="unknown", error=str(e)[:160])
            self.changed.wait(60)
