#!/usr/bin/python3 -I
"""Complete the first password change for a fresh HostOps installation."""
import fcntl
import grp
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import tomllib

DIRECTORY = Path("/etc/hostops")
HASH = re.compile(r"scrypt\$32768\$8\$1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}")


def main():
    if os.geteuid() != 0 or len(sys.argv) != 1:
        raise ValueError("需要固定的无参数安装入口")
    body = json.loads(sys.stdin.buffer.read(1025))
    value = body["password_hash"]
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ValueError("密码散列格式无效")
    path = DIRECTORY / "private.toml"
    lock = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        source = path.read_text()
        auth = tomllib.loads(source)["auth"]
        if auth.get("password_change_required") is not True:
            raise ValueError("首次改密已完成")
        # Change only the two auth values and verify every other parsed field.
        updated = re.sub(r'(?m)^password_hash = "[^"\n]*"$', f'password_hash = "{value}"', source, count=1)
        updated = re.sub(r"(?m)^password_change_required = true$", "password_change_required = false", updated, count=1)
        expected = tomllib.loads(source)
        expected["auth"].update(password_hash=value, password_change_required=False)
        if tomllib.loads(updated) != expected:
            raise ValueError("请核对本机认证配置格式")
        fd, name = tempfile.mkstemp(dir=DIRECTORY)
        try:
            with os.fdopen(fd, "w") as stream:
                os.fchown(stream.fileno(), 0, grp.getgrnam("hostops").gr_gid)
                os.fchmod(stream.fileno(), 0o640)
                stream.write(updated)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, path)
        finally:
            Path(name).unlink(missing_ok=True)
    finally:
        os.close(lock)


if __name__ == "__main__":
    main()
