"""本机控制台的私有口令和按管理端口隔离的登录会话。"""

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time


INITIAL_PASSWORD = re.compile(rb"setup_[A-Za-z0-9_-]{43}")
LOCAL_PASSWORD = re.compile(rb"[!-~]{5,42}")


class ConsoleAuth:
    lifetime = 12 * 60 * 60

    def session_lifetime(self, *, setup: bool) -> int:
        # 仅 Mac 回环实例的正式登录延长，首次改密会话保持原期限。
        return 7 * 24 * 60 * 60 if self.allow_local_password and not setup else self.lifetime

    def __init__(self, directory: Path, *, allow_local_password: bool = False, port: int = 8765):
        self.directory = directory
        self.password_path = directory / "login-password"
        self.allow_local_password = allow_local_password
        self.session_path = directory / f"sessions-v1-{int(port)}.json"
        self.sessions: dict[str, float] = {}
        self.lock = threading.Lock()

    def _check_directory(self):
        info = self.directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise PermissionError("控制台口令目录必须由当前用户持有，权限为 0700")

    def _read_credential(self) -> tuple[bytes, bytes]:
        self._check_directory()
        fd = os.open(self.password_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError("控制台口令必须是当前用户的 0600 普通文件")
            value = os.read(fd, 50)
        finally:
            os.close(fd)
        if not (re.fullmatch(rb"[A-Za-z0-9_-]{43}", value)
                or (self.allow_local_password and (LOCAL_PASSWORD.fullmatch(value) or INITIAL_PASSWORD.fullmatch(value)))):
            raise ValueError("本机控制台口令文件格式无效")
        # 自选口令可能再次使用同一值，每次替换文件都须撤销先前的会话。
        version = f"{info.st_ino}:{info.st_ctime_ns}:".encode("ascii")
        return value, hashlib.sha256(version + value).digest()

    @contextmanager
    def _credential_lock(self):
        self._check_directory()
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def provision(self, *, rotate: bool = False, password: str | None = None,
                  first_login: bool = False):
        value = None
        if password is not None:
            value = password.encode("utf-8")
            if not rotate or not self.allow_local_password:
                raise ValueError("自选口令仅支持本机回环模式下的显式重置")
            if not LOCAL_PASSWORD.fullmatch(value):
                raise ValueError("自选口令需要 5 至 42 位可打印 ASCII 字符，不含空格")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        with self._credential_lock():
            if not rotate:
                try:
                    self._read_credential()
                    return
                except FileNotFoundError:
                    pass
            if value is None:
                value = secrets.token_urlsafe(32).encode("ascii")
                if first_login and self.allow_local_password:
                    value = b"setup_" + value
            self._store(value, rotate=rotate)

    def _store(self, value: bytes, *, rotate: bool):
        fd, name = tempfile.mkstemp(dir=self.directory, prefix=".new-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            if rotate:
                os.replace(name, self.password_path)
            else:
                try:
                    os.link(name, self.password_path)
                except FileExistsError:
                    pass  # 并发初始化只接受同一份已经完整发布的口令。
            self._read_credential()
        finally:
            Path(name).unlink(missing_ok=True)

    def _read_sessions(self) -> dict[str, float]:
        """写入由目录锁和原子替换保护。每次读取有界快照，跨进程撤销立即生效。"""
        try:
            fd = os.open(self.session_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return {}
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 16384):
                raise PermissionError("会话文件必须是当前用户私有的普通文件")
            data = json.loads(stream.read(16385))
        if not isinstance(data, dict) or len(data) > 64 or not all(
                re.fullmatch(r"[a-f0-9]{64}", key) and isinstance(expiry, (int, float))
                and math.isfinite(expiry) for key, expiry in data.items()):
            raise ValueError("会话文件格式无效")
        return data

    def _save_sessions(self, data):
        fd, name = tempfile.mkstemp(dir=self.directory, prefix=".session-")
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(data, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.session_path)
        finally:
            Path(name).unlink(missing_ok=True)

    def _digest(self, token, generation):
        # 仅存放与端口、口令版本绑定的摘要，重设为相同密码也会更换版本。
        return hmac.digest(generation, (self.session_path.name + ":" + token).encode(), "sha256").hex()

    def login(self, password: str, previous: str | None) -> str | None:
        with self._credential_lock(), self.lock:
            expected, generation = self._read_credential()
            if not hmac.compare_digest(password.encode("utf-8"), expected):
                return None
            setup = bool(INITIAL_PASSWORD.fullmatch(expected))
            persistent = self.allow_local_password and not setup
            now = time.time() if persistent else time.monotonic()
            records = self._read_sessions() if persistent else self.sessions
            if previous:
                records.pop(self._digest(previous, generation), None)
            records = {k: expiry for k, expiry in records.items() if expiry > now}
            if len(records) >= 64:
                records.pop(min(records, key=records.get))
            token = secrets.token_urlsafe(32)
            records[self._digest(token, generation)] = now + self.session_lifetime(setup=setup)
            if persistent:
                self._save_sessions(records)
            else:
                self.sessions = records
            return token

    def _session_state_locked(self, token):
        if not token or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", token):
            return None
        value, generation = self._read_credential()
        setup = bool(INITIAL_PASSWORD.fullmatch(value))
        persistent = self.allow_local_password and not setup
        records = self._read_sessions() if persistent else self.sessions
        now = time.time() if persistent else time.monotonic()
        expiry = records.get(self._digest(token, generation), 0)
        if now < expiry <= now + self.session_lifetime(setup=setup):
            return "setup" if setup else "active"
        return None

    def session_state(self, token):
        if not token:
            return None
        try:
            with self.lock:
                return self._session_state_locked(token)
        except (OSError, ValueError, OverflowError, RecursionError):
            return None

    def authenticated(self, token: str | None) -> bool:
        return self.session_state(token) == "active"

    def finish_first_login(self, token, password):
        # Serialize the generation check and replacement against other sessions
        # and separate CLI password resets. The file carries both state and value.
        with self._credential_lock(), self.lock:
            if self._session_state_locked(token) != "setup":
                raise PermissionError("请重新登录")
            if not isinstance(password, str) or not re.fullmatch(r"[!-~]{12,42}", password):
                raise ValueError("新密码需要 12 至 42 位可打印 ASCII 字符，不含空格")
            self._store(password.encode("ascii"), rotate=True)
            self.sessions.clear()

    def logout(self, token: str | None):
        with self._credential_lock(), self.lock:
            value, generation = self._read_credential()
            key = self._digest(token, generation)
            if self.allow_local_password and not INITIAL_PASSWORD.fullmatch(value):
                records = self._read_sessions()
                if records.pop(key, None) is not None:
                    self._save_sessions(records)
            else:
                self.sessions.pop(key, None)
