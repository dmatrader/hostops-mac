"""Build distributable, self-installing Python archives from explicit source lists."""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
MAC = HERE / "app"
VERSION = "1.2.1"


def mac_watcher():
    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        parts = []
        for arch in ("arm64","x86_64"):
            part = temp / arch / "disk_event_watcher"
            part.parent.mkdir()
            subprocess.run(["swiftc","-O","-target",arch+"-apple-macosx12.0", "-o",part,
                            MAC / "DiskEventWatcher.swift","-framework","DiskArbitration",
                            "-framework","AppKit"],check=True)
            parts.append(part)
        dest = temp / "disk_event_watcher"
        subprocess.run(["lipo","-create",*parts,"-output",dest],check=True)
        subprocess.run(["codesign","--force","--sign","-","--timestamp=none",dest],check=True)
        subprocess.run(["codesign","--verify","--all-architectures",dest],check=True)
        return dest.read_bytes()


def build(out):
    members = {"__main__.py": (HERE / "hostops.py").read_bytes(),
               "version": VERSION.encode(), "platform": b"mac",
               "codex_registration.py": (HERE / "codex_registration.py").read_bytes(),
               "migrate.py": (HERE / "migrate.py").read_bytes(),
               "app/disk_event_watcher": mac_watcher()}
    for name in ("agent_process_console.py", "console_auth.py", "disk_monitor.py",
                 "disk_notifications.py", "project_storage.py", "DiskEventWatcher.swift",
                 "hostops_shared.py"):
        members["app/" + name] = (MAC / name).read_bytes()
    guide = "单机管理台_Mac版AI接手说明.md"
    members["app/" + guide] = (HERE / guide).read_bytes()
    marker = b"(globalThis.hostopsPoll || setInterval)(()=>refreshActiveTab()"
    console = members["app/agent_process_console.py"]
    if console.count(marker) != 1:
        raise ValueError("页面轮询入口已变化")
    members["app/agent_process_console.py"] = console.replace(marker, (MAC / "hostops_poll.js").read_bytes() + b"\n" + marker)
    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"hostops-{VERSION}-mac.pyz"
    with ZipFile(archive, "w") as bundle:
        for name, data in sorted(members.items()):
            info = ZipInfo(name)
            info.compress_type = ZIP_DEFLATED
            bundle.writestr(info, data)
    (out / "SHA256SUMS").write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=HERE / "dist")
    print(build(parser.parse_args().out))
