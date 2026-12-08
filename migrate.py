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
