"""Local macOS notifications, one alert/recovery per persisted incident."""
import json
from pathlib import Path
import subprocess
import threading
import time


class DiskNotifications:
    def __init__(self, state_dir, sender=None, clock=time.monotonic):
        self.path = Path(state_dir) / 'notification-state.json'
        self.sender = sender or self._send
        self.clock = clock
        self.lock = threading.RLock()
        self.incident = None
        self.expected_offline = False
        self.first_failure = None
        self.failure_count = 0
        self.last_failed_probe = None
        self.last_attempt = None
        try:
            data = json.loads(self.path.read_text())
            self.expected_offline = bool(data.get('expected_offline', False))
            if data.get('incident') in {'offline', 'read'}:
                self.incident = data['incident']
        except (OSError, ValueError):
            pass

    @staticmethod
    def _send(title, body):
        # argv avoids interpolating notification text into AppleScript source.
        script = 'on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run'
        subprocess.run(['/usr/bin/osascript', '-e', script, title, body],
                       capture_output=True, timeout=5, check=True)

    def _deliver(self, incident, body):
        t = self.clock()
        if self.last_attempt is not None and t - self.last_attempt < 120:
            return False
        self.last_attempt = t
        try:
            self.sender('Mac扩展盘 · ' + ('已恢复' if incident is None else '需要检查'), body)
        except (OSError, subprocess.SubprocessError):
            return False
        self.incident = incident
        self._save()
        self.last_attempt = None
        return True

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix('.next')
        tmp.write_text(json.dumps({'incident': self.incident, 'expected_offline': self.expected_offline}, ensure_ascii=False))
        tmp.replace(self.path)

    def disconnected(self, requested=False):
        with self.lock:
            if requested and not self.expected_offline:
                self.expected_offline = True
                self._save()
            if not requested and not self.expected_offline and self.incident is None:
                self._deliver('offline', '检测到目标外置卷消失。原因未确认，请检查连接、供电及磁盘页面；不会自动修复。')

    def sample(self, state, requested=False):
        with self.lock:
            status, read = state.get('status'), state.get('read_status')
            if status in {'missing', 'unmounted'}:
                self.disconnected(requested)
                self.last_failed_probe = None
                self.first_failure, self.failure_count = None, 0
            elif status == 'online' and read == 'ok':
                if self.expected_offline:
                    self.expected_offline = False
                    self._save()
                self.last_failed_probe = None
                self.first_failure, self.failure_count = None, 0
                if self.incident:
                    self._deliver(None, '目标外置盘已重新通过挂载及实际只读探测。先前异常已恢复，原因仍需结合历史事件判断。')
            elif status == 'online' and read in {'timeout', 'error', 'empty'}:
                # Event-triggered samples may carry the same cached probe result.
                stamp = state.get("read_checked_at")
                if stamp and stamp == self.last_failed_probe:
                    return
                self.last_failed_probe = stamp
                self.failure_count += 1
                if self.first_failure is None:
                    self.first_failure = self.clock()
                if self.incident is None and self.failure_count >= 2 and self.clock() - self.first_failure >= 55:
                    self._deliver('read', '外置盘仍挂载，但连续只读探测异常已持续至少约1分钟。请查看磁盘页面；不能据此确认硬盘损坏。')
            else:
                self.last_failed_probe = None
                self.first_failure, self.failure_count = None, 0
