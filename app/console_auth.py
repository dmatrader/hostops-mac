"""本机控制台的私有口令和仅本进程有效的登录会话。"""

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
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

    def __init__(self, directory: Path, *, allow_local_password: bool = False):
        self.directory = directory
        self.password_path = directory / "login-password"
        self.allow_local_password = allow_local_password
        self.sessions: dict[str, tuple[float, bytes]] = {}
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

    def login(self, password: str, previous: str | None) -> str | None:
        expected, generation = self._read_credential()
        if not hmac.compare_digest(password.encode("utf-8"), expected):
            return None
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions.pop(previous, None)
            self.sessions = {key: item for key, item in self.sessions.items()
                             if item[0] > now and item[1] == generation}
            if len(self.sessions) >= 64:
                self.sessions.pop(next(iter(self.sessions)))
            ttl = self.session_lifetime(setup=bool(INITIAL_PASSWORD.fullmatch(expected)))
            self.sessions[token] = (now + ttl, generation)
        return token

    def _session_state_locked(self, token):
        item = self.sessions.get(token)
        if item is None:
            return None
        try:
            value, generation = self._read_credential()
            if item[0] > time.monotonic() and hmac.compare_digest(item[1], generation):
                return "setup" if INITIAL_PASSWORD.fullmatch(value) else "active"
        except (OSError, ValueError):
            pass
        self.sessions.pop(token, None)
        return None

    def session_state(self, token):
        with self.lock:
            return self._session_state_locked(token)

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
        with self.lock:
            self.sessions.pop(token, None)
