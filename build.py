"""Build distributable, self-installing Python archives from explicit source lists."""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
MAC = HERE / "app"
VERSION = "2.0.0"
LINUX = HERE / "linux"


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


def mac_members():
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
    return members


def linux_members():
    members = {"__main__.py": (HERE / "hostops.py").read_bytes(),
               "migrate.py": (HERE / "migrate.py").read_bytes(),
               "version": VERSION.encode(), "platform": b"linux",
               "app/hostops_shared.py": (MAC / "hostops_shared.py").read_bytes()}
    for dest, name in (("vpsops.py", "vpsops.py"), ("launcher", "launcher.py"),
                       ("wrapper", "wrapper.py"), ("control", "control.py"), ("password", "password.py")):
        members["app/" + dest] = (LINUX / name).read_bytes()
    launcher = hashlib.sha256(members["app/launcher"]).hexdigest()
    control = members["app/control"]
    if control.count(b"__HOSTOPS_LAUNCHER__") != 1:
        raise ValueError("控制器的常驻启动器路径已变化")
    members["app/control"] = control.replace(b"__HOSTOPS_LAUNCHER__",
        f"/srv/hostops/ops/launchers/{launcher}.py".encode())
    for asset in ("vpsops_app.js", "vpsops_index.html", "vpsops_login.html",
                  "vpsops_password.html", "vpsops_styles.css"):
        members["app/web/" + asset] = (LINUX / "web" / asset).read_bytes()
    js = "app/web/vpsops_app.js"
    members[js] = (MAC / "hostops_poll.js").read_bytes() + b"\n" + members[js]
    guide = "单机管理台_Linux版AI接手说明.md"
    members["app/" + guide] = (HERE / guide).read_bytes()
    return members


def build(out, platform="mac"):
    if platform not in ("linux", "mac"):
        raise ValueError("未知制品平台")
    members = mac_members() if platform == "mac" else linux_members()
    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"hostops-{VERSION}-{platform}.pyz"
    with ZipFile(archive, "w") as bundle:
        for name, data in sorted(members.items()):
            info = ZipInfo(name)
            info.compress_type = ZIP_DEFLATED
            bundle.writestr(info, data)
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=HERE / "dist")
    parser.add_argument("--platform", choices=("mac", "linux", "all"), default="all")
    args = parser.parse_args()
    platforms = ("mac", "linux") if args.platform == "all" else (args.platform,)
    archives = [build(args.out, target) for target in platforms]
    sums = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                   for path in archives)
    (args.out / "SHA256SUMS").write_text(sums)
    print(sums, end="")
