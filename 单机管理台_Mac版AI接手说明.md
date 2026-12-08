# HostOps Mac 单机管理台

HostOps 在当前 macOS 登录用户下管理项目登记、进程、端口、Web 入口、持续运行和已配置的外置盘。管理页面默认位于 http://127.0.0.1:8765/ 。每台电脑有自己的项目、状态和密码。

## 用 Codex 安装

可以把下面一段话交给新 Mac 上的 Codex。

> 请从 https://github.com/dmatrader/hostops-mac 安装 HostOps Mac 正式版。先读该仓库的 AGENTS.md 和《单机管理台_Mac版AI接手说明.md》，使用公开 Release。检查当前登录用户、Python、端口和现有安装，下载同一标签的包和 SHA256SUMS，核验后安装或升级，验证本机地址和版本。首次密码由我设置。

## 下载和核验

需要 macOS 12 或更高版本、当前图形登录用户、Python 3.11+ 和 HTTPS 网络。安装包内含 arm64、x86_64 两种架构的磁盘监听器。缺少 Flask 或 psutil 时，安装器会创建专用虚拟环境，从 Python 包索引下载依赖。下面的命令使用 macOS 自带的 curl 和 shasum。下载公开附件无需 GitHub 账号。

```sh
set -eu
repo=https://github.com/dmatrader/hostops-mac
tag=$(curl -q -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
tag=${tag##*/}
pkg="hostops-${tag#v}-mac.pyz"
stage=$(mktemp -d)
cd "$stage"
curl -q -fsSLO "$repo/releases/download/$tag/$pkg"
curl -q -fsSLO "$repo/releases/download/$tag/SHA256SUMS"
shasum -a 256 -c SHA256SUMS
python3 "$pkg" ai-guide
```

## 首次安装

先检查 Python 版本、端口和现有安装目录。若 8765 已有监听者，先核对其归属，保留正在运行的程序。可以为新安装显式指定空闲的 `--port`。下面示例假设 8765 空闲，安装目录为空。把工作区替换为本机实际的项目父目录。

```sh
python3 --version
lsof -nP -iTCP:8765 -sTCP:LISTEN || true
root="$HOME/Library/Application Support/HostOps"
python3 "$pkg" install --workspace "$HOME/Projects"
python3 "$pkg" status
```

在浏览器打开 http://127.0.0.1:8765/ 。初装使用本机随机临时口令。由用户按照登录页的 pbcopy 命令复制，登录后设置 12 至 42 位非空格可打印 ASCII 字符的新密码，再重新登录。改密前管理接口受限，改密会撤销临时口令及已有会话。Codex 只报告步骤和状态，不往聊天或日志输出密码。

从「快捷启动」登记项目，也可以从运行中的进程导入。普通项目开启「持续运行」会启动或接管，关闭开关会解除托管，点击「停止」会同时解除托管并停止项目。

进程列表的「类型」同时显示运行时和环境。HostOps 安装目录下的专属环境显示「HostOps 专用 venv」，工作区的 `venv` 显示「工作区 venv」，其他项目虚拟环境显示「项目 venv」，基础解释器显示「系统 Python」。管理台自身按实际运行的 Python 前缀识别，已有安装升级时沿用其解释器。

## 升级、切回和交接

- 安装位置默认为 `~/Library/Application Support/HostOps`。从 `install.json` 查工作区、端口、状态目录和 launchd 标签。自定义位置在命令前指定 `--root "/安装目录"`。
- 使用新包执行 `python3 "$pkg" upgrade`，然后运行 `python3 "$pkg" status`。更新沿用原登记、持续运行策略和登录口令。维护前后核对项目 ID、开关、运行 PID 和进程创建时间。
- 已升级的机器用 `python3 "$root/current/hostops.pyz" rollback` 切回前一安装版本，再执行 `status`。自旧启动项迁入的机器还可执行 `restore-legacy` 恢复原启动入口，用 `migrate` 重新接回。
- 特殊项目的生命周期规则可以通过该机受信任的 Python 扩展提供。扩展具有当前用户的权限。只在已核实来源的机器配置 `install.json` 中的 `local_profile`，包含本地绝对路径 `path` 与审核后文件的 `sha256`。有本地定制的旧安装应先备份配置并验证扩展。全新安装无需此项。
- 构建正式包使用 `python3 build.py`，需要可用的 Swift 编译器和 macOS SDK。构建仅收录源码白名单，输出到 dist。保持机器配置、扩展、登录文件、运行数据和日志在仓库之外。
