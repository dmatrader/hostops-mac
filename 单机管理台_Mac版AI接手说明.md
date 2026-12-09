# HostOps Mac 单机管理台

HostOps 在当前 macOS 登录用户下管理项目登记、进程、端口、Web 入口、持续运行和已配置的外置盘。管理页面默认位于 http://127.0.0.1:8765/ 。每台电脑有自己的项目、状态和密码。

## 用 Codex 安装

可以把下面一段话交给新 Mac 上的 Codex。

> 请从 https://github.com/dmatrader/hostops-mac 安装正式版。先读本机和工作区的 Python 环境约定，再读公开仓库当前的 AGENTS.md 和安装手册；有统一工作区 venv 就核对依赖并用它安装，没有共享 venv 才创建 HostOps 专用环境。核验同一标签的 SHA-256，保留已有安装配置，最后核对本机地址、版本和实际解释器。首次密码由我设置。

## 下载和核验

需要 macOS 12 或更高版本、当前图形登录用户、Python 3.11+ 和 HTTPS 网络。安装包内含 arm64、x86_64 两种架构的磁盘监听器。首次安装会检查执行安装包的解释器能否导入 Flask 和 psutil；两项均可导入就沿用该解释器，否则会另建专用环境。新装前先按下面的步骤选定解释器。下面的命令使用 macOS 自带的 curl 和 shasum。下载公开附件无需 GitHub 账号。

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
python3 "$pkg" --version
```

## 首次安装

先读本机适用的用户级、目标工作区的 `AGENTS.md` 及其引用的环境约定，确认实际工作区和共享 venv 的绝对路径。从本机和目标工作区读取这些规则。临时下载目录仅用于存放制品。环境路径以本机约定为准，不能只凭当前终端的 `python3` 或是否已激活 venv 作判断。

默认安装目录为 `~/Library/Application Support/HostOps`。先检查其 `install.json`，同时核对本机登记的自定义安装位置。已有安装转到下文「升级、切回和交接」。用 `lsof -nP -iTCP:8765 -sTCP:LISTEN` 检查端口，有监听者时先核对归属。以下示例适用于首次安装且 8765 空闲，使用前将工作区和解释器换成本机确认的绝对路径。

### 已有统一工作区 venv

用共享 venv 的 Python 核对版本、虚拟环境身份以及依赖可导入性。HostOps 使用 Python 3.11+、`Flask>=3,<4` 和 `psutil>=6,<8`。

```sh
workspace="/实际工作区"
py="/共享venv的实际路径/bin/python"
"$py" -c 'import sys; print(sys.executable, sys.prefix); assert sys.version_info >= (3, 11) and sys.prefix != sys.base_prefix'
"$py" -c 'import flask, psutil; from importlib.metadata import version; f, p = version("Flask"), version("psutil"); print(f, p); assert f.split(".")[0] == "3" and p.split(".")[0] in ("6", "7")'
```

若缺依赖，按本机的锁文件或依赖管理约定在**同一个共享 venv** 中补齐，再复查。使用 pip 管理且约束兼容时，可执行 `"$py" -m pip install "Flask>=3,<4" "psutil>=6,<8"`。如果约定的环境缺失、版本不兼容或与其他项目的依赖冲突，先定位并按本机规则解决，保留现有项目的依赖约束。通过检查后，在下载目录用刚核实的同一个解释器安装：

```sh
"$py" "$pkg" install --workspace "$workspace"
```

### 已确认没有共享 venv

选择本机可用的 Python 3.11+，让 HostOps 把专用 venv 建在安装目录的 `python/` 下。为避免基础 Python 恰好已装齐依赖而被直接沿用，下面用临时空 venv 启动安装器。安装器会在最终位置创建运行环境并安装依赖；临时目录只用于这次安装。

```sh
workspace="/实际工作区"
bootstrap=$(mktemp -d)
(
  unset PYTHONPATH PYTHONHOME
  python3 -c 'import sys; assert sys.version_info >= (3, 11)' &&
    python3 -m venv --without-pip "$bootstrap/venv" &&
    "$bootstrap/venv/bin/python" "$pkg" install --workspace "$workspace"
)
```

### 安装后核对

```sh
root="$HOME/Library/Application Support/HostOps"
installed_py=$(plutil -extract python raw "$root/install.json")
"$installed_py" -c 'import sys; print(sys.executable, sys.prefix)'
"$installed_py" "$root/current/hostops.pyz" status
```

核对 `sys.prefix`：共享安装应指向本机约定的 venv，专用安装应指向 `$root/python`。若工作区通过符号链接引用同一环境，以环境目录的实际路径为准。两种方式都核对 8765 的就绪版本，登录后再查看管理台自身的进程标签。自定义安装根时，上述路径和命令的 `--root` 都应对应同一位置。确认专用环境就绪后可移除本次新建的 `$bootstrap` 临时目录。

在浏览器打开 http://127.0.0.1:8765/ 。初装使用本机随机临时口令。由用户按照登录页的 pbcopy 命令复制，登录后设置 12 至 42 位非空格可打印 ASCII 字符的新密码，再重新登录。改密前管理接口受限，改密会撤销临时口令及已有会话。Codex 只报告步骤和状态，不往聊天或日志输出密码。

从「快捷启动」登记项目，也可以从运行中的进程导入。普通项目开启「持续运行」会启动或接管，关闭开关会解除托管，点击「停止」会同时解除托管并停止项目。

「进程」页默认显示管理台自身和工作区内的 Python、Node 项目。已确认属于 Codex 的临时 Node REPL 辅助进程可在「显示全部」中查看。未登记的程序也可从进程列表导入；出现在列表中不会自动开启持续运行。

进程列表的「类型」同时显示运行时和环境。HostOps 安装目录下的专属环境显示「HostOps 专用 venv」，工作区的 `venv` 显示「工作区 venv」，其他项目虚拟环境显示「项目 venv」，基础解释器显示「系统 Python」。管理台自身按实际运行的 Python 前缀识别，已有安装升级时沿用其解释器。

## 升级、切回和交接

- 安装位置默认为 `~/Library/Application Support/HostOps`。从 `install.json` 查工作区、端口、状态目录和 launchd 标签。自定义位置在命令前指定 `--root "/安装目录"`。
- 使用新包执行 `python3 "$pkg" upgrade`，然后运行 `python3 "$pkg" status`。更新沿用原登记、持续运行策略和登录口令。维护前后核对项目 ID、开关、运行 PID 和进程创建时间。
- 已升级的机器用 `python3 "$root/current/hostops.pyz" rollback` 切回前一安装版本，再执行 `status`。自旧启动项迁入的机器还可执行 `restore-legacy` 恢复原启动入口，用 `migrate` 重新接回。
- 特殊项目的生命周期规则可以通过该机受信任的 Python 扩展提供。扩展具有当前用户的权限。只在已核实来源的机器配置 `install.json` 中的 `local_profile`，包含本地绝对路径 `path` 与审核后文件的 `sha256`。有本地定制的旧安装应先备份配置并验证扩展。全新安装无需此项。
- 构建正式包使用 `python3 build.py`，需要可用的 Swift 编译器和 macOS SDK。构建仅收录源码白名单，输出到 dist。保持机器配置、扩展、登录文件、运行数据和日志在仓库之外。
