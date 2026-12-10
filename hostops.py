"""HostOps installer and single-host service entry point (Python 3.11+)."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import secrets
import shlex
import shutil
import socket
import subprocess
import migrate
import sys
import tempfile
import time
import urllib.request
from zipfile import ZipFile

MAC = sys.platform == "darwin"
UNIT = "aiapp-hostops.service"
LINUX_ROOT = Path("/opt/hostops")
DEFAULT_ROOT = Path.home() / "Library/Application Support/HostOps" if MAC else LINUX_ROOT


def atomic(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def config(root):
    return json.loads((root / "install.json").read_text())


def current(root):
    path = root / "current"
    return path.resolve(strict=True) if path.is_symlink() else None


def point(root, release):
    temp = root / ".switch"
    temp.unlink(missing_ok=True)
    temp.symlink_to(release.relative_to(root))
    os.replace(temp, root / "current")


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def service_args(root):
    return [sys.executable, str(root / "current/hostops.pyz"), "--root", str(root)]


def serve(root):
    if os.geteuid() == 0:
        raise ValueError("管理台 Web 服务必须使用非 root 账户")
    cfg = config(root)
    app = current(root)
    env = dict(os.environ, HOSTOPS_RELEASE=app.name, PYTHONDONTWRITEBYTECODE="1")
    if MAC:
        for key in ("HOSTOPS_LOCAL_PROFILE", "HOSTOPS_PROFILE_SHA256"):
            env.pop(key, None)
        if "local_profile" in cfg:
            profile = cfg["local_profile"]
            env.update(HOSTOPS_LOCAL_PROFILE=profile["path"], HOSTOPS_PROFILE_SHA256=profile["sha256"])
        env.update(HOSTOPS_WORKSPACE=cfg["workspace"], HOSTOPS_PORT=str(cfg["port"]),
                   HOSTOPS_MANAGED_VENV=str(root / "python"),
                   HOSTOPS_MAC_STATE=cfg["state"], HOSTOPS_MAC_LOG_DIR=str(cfg.get("logs", Path.home() / "Library/Logs")), HOSTOPS_AUTH_DIR=cfg["auth"],
                   HOSTOPS_DISK_WATCHER=str(app / "disk_event_watcher"),
                   HOSTOPS_LAUNCH_SCRIPTS=str(root / "scripts"), HOSTOPS_LAUNCH_LABEL=cfg["label"],
                   AGENT_PROCESS_CONSOLE_HOST="127.0.0.1", AGENT_PROCESS_CONSOLE_PYTHON=cfg.get("project_python",cfg["python"]))
        os.chdir(cfg["workspace"])
        args = [cfg["python"], "-B", "-u", str(app / "agent_process_console.py")]
    else:
        env["HOSTOPS_WEB_DIR"] = str(app / "web")
        args = [cfg["python"], "-B", str(app / "vpsops.py"), "--config", cfg["public"],
                "--private-config", cfg["private"]]
    os.execve(args[0], args, env)


def ready(root, timeout=15):
    cfg = config(root)
    expected = current(root).name
    until = time.monotonic() + timeout
    error = ""
    while time.monotonic() < until:
        try:
            with urllib.request.urlopen(cfg["probe"], timeout=1) as response:
                if json.load(response).get("release") == expected:
                    return
            error = "响应来自其他版本"
        except (OSError, ValueError) as exc:
            error = str(exc)
        time.sleep(.25)
    raise RuntimeError(f"管理台未就绪 {cfg['probe']} ({error})")


def mac_targets(root):
    cfg = config(root)
    folder = Path.home() / "Library/LaunchAgents"
    return [(label, folder / (label + ".plist")) for label in
            (cfg["label"], cfg["label"] + "-watchdog")]


def mac_jobs(root):
    cfg = config(root)
    cli = [cfg["python"], *service_args(root)[1:]]
    logs = Path(cfg.get("logs", Path.home() / "Library/Logs"))
    logs.mkdir(exist_ok=True)
    main, watchdog = mac_targets(root)
    common = {"WorkingDirectory": cfg["workspace"], "RunAtLoad": True}
    jobs = [(main, dict(common, Label=main[0], ProgramArguments=cli + ["serve"],
                        KeepAlive=True, AbandonProcessGroup=True,
                        StandardOutPath=str(logs / "agent-process-console.stdout.log"),
                        StandardErrorPath=str(logs / "agent-process-console.stderr.log"))),
            (watchdog, dict(common, Label=watchdog[0], ProgramArguments=cli + ["watchdog"],
                            StartInterval=300, StandardErrorPath=str(logs / "agent-process-console-ensure.log")))]
    if cfg.get("legacy"):
        for (_, path), job in jobs:
            old = plistlib.loads((root / "legacy-jobs" / path.name).read_bytes())
            old.update(ProgramArguments=job["ProgramArguments"])
            job.clear()
            job.update(old)
    return jobs


def domain():
    return f"gui/{os.getuid()}"


def bootstrap(path):
    # launchctl can return EIO briefly while a previously booted-out job exits.
    for attempt in range(20):
        result = subprocess.run(["launchctl","bootstrap",domain(),str(path)],capture_output=True,text=True)
        if result.returncode == 0:
            return
        if "5: Input/output error" not in result.stderr or attempt == 19:
            raise RuntimeError(result.stderr.strip())
        time.sleep(.25)


def enable(root):
    if MAC:
        for (label, path), job in mac_jobs(root):
            if path.exists() and plistlib.loads(path.read_bytes()) != job:
                raise ValueError(f"已有其他 LaunchAgent: {path}")
            atomic(path, plistlib.dumps(job))
            target = domain() + "/" + label
            if subprocess.run(["launchctl", "print", target], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode:
                bootstrap(path)
    else:
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", config(root).get("unit", UNIT))


def disable(root):
    if MAC:
        for (label, path), job in reversed(mac_jobs(root)):
            if path.exists():
                if plistlib.loads(path.read_bytes()) != job:
                    raise ValueError(f"LaunchAgent 已被其他程序修改: {path}")
                target = domain() + "/" + label
                if subprocess.run(["launchctl", "print", target], capture_output=True).returncode == 0:
                    run("launchctl", "bootout", target)
                path.unlink()
    else:
        run("systemctl", "disable", "--now", config(root).get("unit", UNIT))


def active(root):
    if MAC:
        cmd = ["launchctl", "print", domain() + "/" + config(root)["label"]]
    else:
        cmd = ["systemctl", "is-active", "--quiet", config(root).get("unit", UNIT)]
    return subprocess.run(cmd, capture_output=True).returncode == 0


def restart(root):
    if MAC:
        run("launchctl", "kickstart", "-k", domain() + "/" + config(root)["label"])
    else:
        unit = config(root).get("unit", UNIT)
        result = subprocess.check_output(["systemctl","show",unit,"-p","Result","--value"], text=True)
        if result.strip() == "start-limit-hit":
            run("systemctl","reset-failed",unit)
        run("systemctl", "restart", unit)
    ready(root)


def verify_release(release):
    archive = release / "hostops.pyz"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()[:16]
    with ZipFile(archive) as bundle:
        expected = bundle.read("version").decode() + "-" + digest
        if release.name != expected:
            raise ValueError("版本指纹校验失败")
        for name in bundle.namelist():
            if name.startswith("app/"):
                dest = release / name[4:]
                if dest.is_symlink() or dest.read_bytes() != bundle.read(name):
                    raise ValueError("版本文件校验失败: " + name)


def unpack(root):
    archive = Path(sys.argv[0])
    data = archive.read_bytes()
    with ZipFile(archive) as z:
        if z.read("platform").decode() != ("mac" if MAC else "linux"):
            raise ValueError("制品与平台不符")
        version = z.read("version").decode()
        release = root / "releases" / (version + "-" + hashlib.sha256(data).hexdigest()[:16])
        release.parent.mkdir(exist_ok=True)
        if release.is_dir():
            if (release / "hostops.pyz").read_bytes() != data:
                raise ValueError("已安装制品内容冲突")
            for member in z.namelist():
                if member.startswith("app/") and (release / member[4:]).read_bytes() != z.read(member):
                    raise ValueError("已安装文件完整性校验失败: " + member)
            return release
        stage = Path(tempfile.mkdtemp(dir=release.parent))
        try:
            stage.chmod(0o755)
            for name in z.namelist():
                if name.startswith("app/"):
                    dest = stage / name[4:]
                    if not dest.resolve().is_relative_to(stage):
                        raise ValueError("制品路径无效")
                    atomic(dest, z.read(name), 0o755 if dest.name in ("wrapper","launcher","control","password","disk_event_watcher") else 0o644)
            atomic(stage / "hostops.pyz", data)
            stage.rename(release)
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    return release


def install_launcher(app):
    # A managed business Unit may start long after HostOps itself is uninstalled.
    source = (app / "launcher").read_bytes()
    dest = Path("/srv/hostops/ops/launchers") / (hashlib.sha256(source).hexdigest() + ".py")
    if not dest.exists():
        atomic(dest, source, 0o755)
    elif dest.read_bytes() != source:
        raise ValueError("登记服务启动器的内容不匹配")


def linux_unit(root):
    return f"""[Unit]
Description=HostOps local management console
After=network.target
[Service]
User=hostops
Group=hostops
ExecStart=/usr/bin/python3 -I {root}/current/hostops.pyz serve
Restart=on-failure
UMask=0027
[Install]
WantedBy=multi-user.target
""".encode()


def install_linux_service(root):
    unit = Path("/etc/systemd/system") / UNIT
    if unit.exists() and unit.read_bytes() != linux_unit(root):
        raise ValueError("已有不同的 HostOps Unit")
    atomic(unit, linux_unit(root))
    old_rule = f"hostops ALL=(root) NOPASSWD: {root}/current/wrapper\n".encode()
    rule = old_rule + f'hostops ALL=(root) NOPASSWD: {root}/current/password ""\n'.encode()
    with tempfile.NamedTemporaryFile() as test:
        test.write(rule)
        test.flush()
        run("visudo", "-cf", test.name)
    path = Path("/etc/sudoers.d/hostops")
    if path.exists() and path.read_bytes() not in (old_rule, rule):
        raise ValueError("已有不同的 HostOps sudoers 文件")
    atomic(path, rule, 0o440)


def linux_setup(root, app, port):
    etc = Path("/etc/hostops")
    state = Path("/var/lib/hostops")
    binding = Path("/srv/hostops")
    unit = Path("/etc/systemd/system") / UNIT
    sudoers = Path("/etc/sudoers.d/hostops")
    plan = root / ".linux-setup.json"
    if not plan.exists():
        for tool in ("useradd", "visudo", "sudo", "systemctl"):
            if shutil.which(tool) is None:
                raise ValueError(f"缺少 Linux 依赖 {tool}")
        run("systemctl", "show", "--property=Version", stdout=subprocess.DEVNULL)
        for path in (etc, state, binding, unit, sudoers):
            if path.exists() or path.is_symlink():
                raise ValueError(f"已有宿主文件，请核对原安装: {path}")
        try:
            pwd.getpwnam("hostops")
        except KeyError:
            pass
        else:
            raise ValueError("hostops 账户已经存在，请核对原安装")
        atomic(plan, json.dumps({"port":port}).encode(), 0o600)
    if json.loads(plan.read_text()) != {"port":port}:
        raise ValueError("请使用首次安装选择的端口重试")
    try:
        account = pwd.getpwnam("hostops")
    except KeyError:
        run("useradd", "--system", "--user-group", "--home-dir", state, "--no-create-home",
            "--shell", "/usr/sbin/nologin", "hostops")
    else:
        if account.pw_dir != str(state) or account.pw_shell != "/usr/sbin/nologin" or account.pw_uid == 0:
            raise ValueError("hostops 服务账号与初始化记录不符")
    etc.mkdir(mode=0o750, exist_ok=True)
    shutil.chown(etc, group="hostops")
    state.mkdir(mode=0o750, exist_ok=True)
    shutil.chown(state, "hostops", "hostops")
    for folder in ("ops/registry", "ops/history", "ops/managed-services", "apps", "backups"):
        (binding / folder).mkdir(parents=True, exist_ok=True)
    install_launcher(app)
    registry = binding / "ops/registry"
    if not (registry/"services.json").exists():
        atomic(registry/"services.json", b'{"schema":"vpsops.services.v1","services":[]}')
    if not (registry/"autostart_candidates.json").exists():
        atomic(registry/"autostart_candidates.json", b'{"schema":"vpsops.autostart-candidates.v1","candidates":[]}')
    origin = f"http://127.0.0.1:{port}"
    public = etc / "hostops.toml"
    private = etc / "private.toml"
    atomic(public, f"""[identity]
program_id="hostops"
management_service_id="hostops"
server_id="local"
display_name="HostOps"
private_group="hostops"
[server]
local_only=true
bind="127.0.0.1"
port={port}
public_origin="{origin}"
base_path="/hostops/"
data_dir="{state}"
[control]
wrapper_path="{root}/current/wrapper"
password_helper_path="{root}/current/password"
""".encode())
    sys.path.insert(0, str(app))
    import vpsops
    credential = etc / "login-password"
    if not credential.exists():
        atomic(credential, (secrets.token_urlsafe(30) + "\n").encode(), 0o600)
    if not private.exists():
        secret = vpsops.SecretConfig(password_hash=vpsops.make_password_hash(credential.read_text().strip()),
                                     session_secret=secrets.token_urlsafe(48), password_change_required=True)
        vpsops.write_private(private, secret, "hostops")
    install_linux_service(root)
    return {"python": "/usr/bin/python3", "public": str(public), "private": str(private),
            "port": port, "probe": origin + "/hostops/api/hostops/ready"}


def mac_setup(root, args):
    workspace = (args.workspace or root / "workspace").resolve()
    state = (args.mac_state or root / "state").resolve()
    for folder in (workspace, state):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    python = sys.executable
    if subprocess.run([python, "-c", "import psutil,flask"], capture_output=True).returncode:
        run(python, "-m", "venv", root / "python")
        python = str(root / "python/bin/python")
        run(python, "-m", "pip", "install", "Flask>=3,<4", "psutil>=6,<8")
    auth = (args.mac_auth or (Path.home() / ".agent-process-console" if args.command == "migrate" else root / "auth")).resolve()
    label = "local.hostops." + hashlib.sha256(os.fsencode(root)).hexdigest()[:12]
    cfg = {"python": python, "port": args.port, "workspace": str(workspace), "state": str(state),
           "auth": str(auth), "label": label, "probe": f"http://127.0.0.1:{args.port}/api/meta"}
    if args.command != "migrate":
        cfg["logs"] = str(root / "logs")
    if (workspace / "venv/bin/python").is_file():
        cfg["project_python"] = str(workspace / "venv/bin/python")
    for name, action in [("install", "enable"), ("uninstall", "disable")]:
        cli = [python, *service_args(root)[1:], action]
        atomic(root / "scripts" / (name + "-agent-process-console-launchd.sh"),
               ("#!/bin/sh\nexec " + shlex.join(cli) + "\n").encode(), 0o700)
    return cfg


def switch(root, target):
    old = current(root)
    verify_release(target)
    if old == target:
        if active(root):
            ready(root)
        return
    if not MAC and not config(root).get("legacy"):
        install_launcher(target)
    running = active(root)
    prior = root / "previous"
    atomic(root / "pending.json", json.dumps({"old":old.name, "new":target.name,
                                               "previous":prior.read_text() if prior.exists() else None,
                                               "active":running}).encode())
    point(root, target)
    try:
        if running:
            restart(root)
        atomic(root / "previous", old.name.encode())
    except BaseException:
        point(root, old)
        if running:
            restart(root)
        (root / "pending.json").unlink()
        raise
    (root / "pending.json").unlink()


def legacy_binding(root, restore=False):
    cfg = config(root)
    if MAC:
        for (label,path), job in reversed(mac_jobs(root)):
            original = (root / "legacy-jobs" / path.name).read_bytes()
            updated = plistlib.dumps(job)
            if path.read_bytes() not in (original, updated):
                raise ValueError(f"原启动项已有其他改动: {path}")
            target = domain() + "/" + label
            if subprocess.run(["launchctl","print",target],capture_output=True).returncode == 0:
                run("launchctl","bootout",target)
            atomic(path, original if restore else updated)
        for _, path in mac_targets(root):
            bootstrap(path)
    else:
        path = Path(cfg["dropin"])
        expected = ("[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I "
                    "/opt/hostops/current/hostops.pyz serve\n").encode()
        if path.exists() and path.read_bytes() != expected:
            raise ValueError(f"Unit 覆盖文件已有其他改动: {path}")
        if restore:
            path.unlink(missing_ok=True)
        else:
            atomic(path, expected)
        run("systemctl","daemon-reload")
        run("systemctl","try-restart" if restore else "restart",cfg["unit"])
    if not restore:
        ready(root)
    elif active(root):
        end = time.monotonic() + 15
        url = cfg["probe"] if MAC else cfg["probe"].replace("/api/hostops/ready", "/api/session")
        while time.monotonic() < end:
            try:
                with urllib.request.urlopen(url, timeout=1) as response:
                    payload = json.load(response)
                if payload.get("ok") and not payload.get("release"):
                    return
            except (OSError, ValueError):
                pass
            time.sleep(.25)
        raise RuntimeError("原版管理台尚未恢复就绪")



def main():
    parser = argparse.ArgumentParser(description="HostOps 单机管理台")
    with ZipFile(sys.argv[0]) as archive:
        version = archive.read("version").decode()
        if archive.read("platform").decode() != ("mac" if MAC else sys.platform):
            raise ValueError("安装包与本机平台不符")
    parser.add_argument("--version", action="version", version="HostOps " + version)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("command", choices=("install","upgrade","rollback","serve","enable",
                                           "disable","status","watchdog","uninstall","migrate","restore-legacy")
                        + ("ai-guide",))
    parser.add_argument("--port", type=int, default=8765 if MAC else 9010)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--mac-state", type=Path)
    parser.add_argument("--mac-auth", type=Path)
    parser.add_argument("--unit")
    parser.add_argument("--legacy-label")
    if MAC:
        parser.add_argument("--register-codex", action="store_true",
                            help="为本机 Codex 登记 HostOps 维护入口（install、upgrade、migrate）")
    args = parser.parse_args()
    if MAC and args.register_codex and args.command not in ("install", "upgrade", "migrate"):
        parser.error("--register-codex 仅用于 install、upgrade 或 migrate")
    if args.command == "ai-guide":
        with ZipFile(sys.argv[0]) as archive:
            guide = "单机管理台_Mac版AI接手说明.md" if MAC else "单机管理台_Linux版AI接手说明.md"
            print(archive.read("app/" + guide).decode(), end="")
        return
    root = args.root.expanduser().resolve()
    if not MAC and (sys.platform != "linux" or root != LINUX_ROOT):
        raise ValueError("Linux 使用受保护的 /opt/hostops")
    action = args.command
    if action == "serve":
        serve(root)
    if action == "status":
        ready(root, 2)
        print("ready", current(root).name, config(root)["probe"])
        return
    if action == "watchdog":
        with (root / ".install.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            try:
                ready(root, 3)
            except RuntimeError:
                if MAC and not active(root):
                    bootstrap(mac_targets(root)[0][1])
                    ready(root)
                else:
                    restart(root)
        return
    if not MAC and os.geteuid() != 0:
        raise ValueError("Linux 安装和生命周期管理需要 root")
    if MAC and os.geteuid() == 0:
        raise ValueError("Mac 安装使用当前登录用户")
    if not MAC:
        # Service accounts must be able to traverse program directories.
        # Private settings, backups and credentials have explicit modes.
        os.umask(0o022)
    if action in ("install","migrate") and not root.exists():
        root.mkdir(parents=True, mode=0o700 if MAC else 0o755)
    if not root.is_dir() or (not MAC and (root.stat().st_uid or root.stat().st_mode & 0o022)):
        raise ValueError("安装目录无效")
    if (not (root / "install.json").exists() and not (root / ".initializing").is_file()
            and any(p.name not in ("releases", ".install.lock") for p in root.iterdir())):
        raise ValueError("目标目录非空且不是 HostOps 安装")
    with open(root / ".install.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pending = root / "pending.json"
        if pending.exists():
            tx = json.loads(pending.read_text())
            point(root, root / "releases" / tx["old"])
            if tx["active"]:
                restart(root)
            if tx.get("previous"):
                atomic(root / "previous", tx["previous"].encode())
            else:
                (root / "previous").unlink(missing_ok=True)
            pending.unlink()
        if action == "migrate" and (root / ".legacy-restored").is_file():
            legacy_binding(root)
            (root / ".legacy-restored").unlink()
        elif action == "migrate":
            if (root / "install.json").exists():
                raise ValueError("目标已安装，请使用 upgrade")
            atomic(root / ".initializing", b"legacy")
            cfg = (migrate.mac_plan(root,args,mac_setup(root,args),domain()) if MAC
                   else migrate.linux_plan(args))
            release = unpack(root)
            atomic(root / "install.json",json.dumps(cfg).encode())
            point(root,release)
            try:
                legacy_binding(root)
                (root / ".initializing").unlink(missing_ok=True)
            except BaseException:
                legacy_binding(root,restore=True)
                atomic(root / ".legacy-restored",b"restored")
                raise
        elif action == "restore-legacy":
            if not config(root).get("legacy"):
                raise ValueError("只有迁移安装有原服务可恢复")
            legacy_binding(root,restore=True)
            atomic(root / ".legacy-restored",b"restored")
            print("已恢复原管理台启动入口")
        elif action == "install" and not (root / "install.json").exists():
            if not 1024 <= args.port <= 65535:
                raise ValueError("端口超出范围")
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", args.port))
            release = unpack(root)
            atomic(root / ".initializing", b"hostops")
            cfg = mac_setup(root, args) if MAC else linux_setup(root, release, args.port)
            atomic(root / "install.json", json.dumps(cfg).encode())
            point(root, release)
            enable(root)
            ready(root)
            (root / ".initializing").unlink(missing_ok=True)
        elif action in ("install","upgrade"):
            if (root / ".legacy-restored").is_file():
                raise ValueError("已恢复旧入口，请先用 migrate 重新接入")
            if (root / ".initializing").is_file() and current(root):
                enable(root)
                ready(root)
                (root / ".initializing").unlink()
            if current(root) is None:
                if action != "install" or config(root).get("legacy"):
                    raise ValueError("请使用 install 重新安装或重新迁移旧入口")
                release = unpack(root)
                if not MAC:
                    install_launcher(release)
                    install_linux_service(root)
                point(root,release)
                enable(root)
                ready(root)
                print("已使用原登记和配置重新安装", release.name)
            else:
                if MAC and config(root).get("legacy") and not config(root).get("local_profile"):
                    with ZipFile(current(root) / "hostops.pyz") as installed:
                        if b"HOSTOPS_LOCAL_PROFILE" not in installed.read("__main__.py"):
                            raise ValueError("迁入的旧实例需要先核对并绑定本机扩展")
                switch(root, unpack(root))
        elif action == "rollback":
            target = root / "releases" / (root / "previous").read_text()
            if not target.is_dir():
                raise ValueError("找不到上一版本")
            switch(root, target)
        elif action == "enable":
            enable(root)
            ready(root)
        elif action in ("disable","uninstall"):
            if config(root).get("legacy") and action == "uninstall":
                legacy_binding(root,restore=True)
            else:
                disable(root)
            if action == "uninstall":
                if MAC:
                    from codex_registration import sync_registration
                    sync_registration(root, atomic, remove=True)
                if not MAC and not config(root).get("legacy"):
                    (Path("/etc/systemd/system") / UNIT).unlink()
                    Path("/etc/sudoers.d/hostops").unlink()
                    run("systemctl", "daemon-reload")
                (root / "current").unlink(missing_ok=True)
                (root / "previous").unlink(missing_ok=True)
                shutil.rmtree(root / "releases")
                print("已移除程序，自有配置和历史数据已保留")
        if MAC and action in ("install", "upgrade", "migrate"):
            from codex_registration import sync_registration
            try:
                sync_registration(root, atomic, opt_in=args.register_codex)
            except (OSError, ValueError) as error:
                raise RuntimeError(f"HostOps 已切换至 {current(root).name}，Codex 登记未完成：{error}") from error
        print(action, current(root).name if current(root) else "ok")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
