"""Opt-in HostOps discovery in the current user's Codex instructions."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat


def registration_block(root):
    key = hashlib.sha256(os.fsencode(root)).hexdigest()[:16]
    marker = f"HostOps Mac {key}"
    location = json.dumps(str(root), ensure_ascii=False)
    text = f"""

<!-- {marker} begin -->
## HostOps Mac 本机维护

仅当用户要求安装、升级、维护或回滚 HostOps 时，读取本机约束和安装目录 {location} 下的 install.json、current/单机管理台_Mac版AI接手说明.md。
官方仓库为 https://github.com/dmatrader/hostops-mac 。用户说「升级 HostOps」时，读取该仓库 main 的 AGENTS.md 和《单机管理台_Mac版AI接手说明.md》，按升级与验收流程核验正式包、原地升级并报告结果。保留原解释器、本机扩展、项目登记、持续运行设置及运行中的业务。
<!-- {marker} end -->
"""
    return marker.encode(), text.encode()


def read_rules(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return b"", 0o600
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise ValueError(f"全局规则文件类型、所有者或权限异常，保留原文件：{path}")
    data = path.read_bytes()
    data.decode("utf-8")
    return data, stat.S_IMODE(info.st_mode)


def sync_registration(root, atomic, *, opt_in=False, remove=False):
    record = root / ".codex-registration.json"
    if not opt_in and not record.exists():
        return
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().resolve()
    if record.exists():
        saved = json.loads(record.read_text())
        previous = Path(saved["home"])
        if opt_in and previous != home:
            raise ValueError(f"已登记到另一 Codex 目录：{previous}，请核对 CODEX_HOME")
        home = previous
    if remove and not home.exists():
        record.unlink(missing_ok=True)
        return
    if not home.is_absolute():
        raise ValueError("Codex 目录必须使用绝对路径")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker, block = registration_block(root)
    # Different installations can share one global file. Lock the directory
    # because replacing an instruction file changes its inode.
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if os.fstat(fd).st_uid != os.getuid():
            raise ValueError("Codex 目录不属于当前用户")
        override = home / "AGENTS.override.md"
        standard = home / "AGENTS.md"
        rules = {p: read_rules(p) for p in (override, standard)}
        target = override if rules[override][0].strip() else standard
        changes = {}
        for path, (data, mode) in rules.items():
            if data.count(marker) != 2 * data.count(block):
                raise ValueError(f"HostOps 登记段已被手动编辑，请先核对：{path}")
            if path == target and not remove and data.count(block) == 1:
                continue
            updated = data.replace(block, b"")
            if path == target and not remove:
                updated += block
            if updated != data:
                changes[path] = updated
        # Remember the selected Codex home before writing so retries and
        # uninstall can recover after an interrupted registration.
        if not remove and not record.exists():
            atomic(record, json.dumps({"home": str(home)}).encode(), 0o600)
        for path, updated in changes.items():
            if read_rules(path) != rules[path]:
                raise ValueError(f"全局规则在登记期间发生变化，请重试：{path}")
            atomic(path, updated, rules[path][1])
        if remove:
            record.unlink(missing_ok=True)
            print("已移除本实例的 HostOps 登记")
        else:
            print("Codex 已登记", target)
    finally:
        os.close(fd)
