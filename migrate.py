import tomllib
import plistlib
import re
import subprocess
from pathlib import Path


def mac_plan(root, args, cfg, domain):
    import psutil
    label = args.legacy_label
    if not label or not re.fullmatch(r"[A-Za-z0-9.-]+",label):
        raise ValueError("请指定原管理台的 LaunchAgent 标签")
    if not args.workspace or not args.mac_state:
        raise ValueError("迁移需指定原工作区和状态目录")
    selected = Path(cfg["state"]) / "agent_process_console.py"
    detail = subprocess.check_output(["launchctl","print",domain + "/" + label],text=True)
    pid = re.search(r"^\s*pid = (\d+)$",detail,re.M)
    if not pid or not any(Path(arg).is_absolute() and Path(arg).resolve() == selected.resolve()
                          for arg in psutil.Process(int(pid[1])).cmdline()):
        raise ValueError("所选 LaunchAgent 的实际进程与原入口不符")
    proc = psutil.Process(int(pid[1]))
    if Path(proc.cwd()).resolve() != Path(cfg["workspace"]):
        raise ValueError("原管理台的实际工作目录与 --workspace 不符")
    subprocess.run(["/usr/sbin/lsof", "-a", "-p", str(proc.pid), "-iTCP:"+str(cfg["port"]),
                    "-sTCP:LISTEN"],check=True,stdout=subprocess.DEVNULL)
    backup = root / "legacy-jobs"
    backup.mkdir(mode=0o700, exist_ok=True)
    for name in (label,label+"-watchdog"):
        path = Path.home() / "Library/LaunchAgents" / (name+".plist")
        raw = path.read_bytes()
        if plistlib.loads(raw).get("Label") != name:
            raise ValueError("原 LaunchAgent 身份不符")
        if (backup / path.name).exists() and (backup / path.name).read_bytes() != raw:
            raise ValueError("已有不同的原始启动项备份")
        (backup / path.name).write_bytes(raw)
    cfg.update(legacy=True,label=label)
    return cfg


def linux_plan(args):
    unit = args.unit
    if not unit or not re.fullmatch(r"[a-zA-Z0-9_.-]+\.service", unit):
        raise ValueError("请指定原有管理台的 systemd Unit")
    def prop(name):
        return subprocess.check_output(["systemctl","show","--value","-p", name, unit], text=True).strip()
    user = prop("User")
    if not user or user == "root":
        raise ValueError("原管理台必须使用独立非 root 服务用户")
    pid = int(prop("MainPID"))
    argv = (Path("/proc") / str(pid) / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
    entry = next((value for value in argv[1:] if not value.startswith("-")), "")
    if len(argv) < 6 or Path(entry).name not in ("vpsops.py", user.replace("-", "_") + ".py"):
        raise ValueError("所选 Unit 当前未运行原 vpsops 管理台")
    public = Path(argv[argv.index("--config")+1])
    private = Path(argv[argv.index("--private-config")+1])
    if not public.is_absolute() or not private.is_absolute() or not Path(argv[0]).is_absolute():
        raise ValueError("需要旧 Unit 的绝对配置及解释器路径")
    server = tomllib.loads(public.read_text())["server"]
    port = server["port"]
    base = server["base_path"]
    if type(port) is not int or not 1024 <= port <= 65535 or not re.fullmatch(r"/[A-Za-z0-9_/-]+/",base):
        raise ValueError("旧配置的端口或管理路径无效")
    drop = Path("/etc/systemd/system") / (unit + ".d") / "99-hostops-entry.conf"
    if drop.exists():
        raise ValueError("已有同名 Unit 覆盖文件")
    probe = "http://127.0.0.1:" + str(server["port"]) + server["base_path"].rstrip("/") + "/api/hostops/ready"
    return {"legacy":True,"unit":unit,"dropin":str(drop),"python":argv[0],"public":str(public),
            "private":str(private),"port":server["port"],"probe":probe}
