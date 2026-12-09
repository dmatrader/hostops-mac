# HostOps Mac 单机管理台

HostOps 在当前 macOS 登录用户下管理项目登记、进程、端口、Web 入口、持续运行和已配置的外置盘。管理页面默认位于 http://127.0.0.1:8765/ 。每台电脑有自己的项目、状态和密码。

## 升级 HostOps

已安装的 Mac 上，用户说「升级 HostOps」即按本节完成本机原地升级、验收和结果回报。默认仓库为 [dmatrader/hostops-mac](https://github.com/dmatrader/hostops-mac)，默认目标为最新正式版。用户指定版本时以指定标签为准。包内 `ai-guide` 反映打包时的说明，执行前先读[仓库当前入口](https://github.com/dmatrader/hostops-mac/blob/main/AGENTS.md)和本机适用的用户级、工作区约束。

### 1. 确认实例，记录升级前状态

使用当前图形登录用户。默认安装根目录如下。若本机约定使用其他目录，先从登记或 LaunchAgent 的 `ProgramArguments` 核实实际 `--root`。找不到安装、多个实例归属不清或已切回旧入口时，先查明情况，避免误装第二套。

```sh
set -eu
root="$HOME/Library/Application Support/HostOps"
installed_py=$(plutil -extract python raw "$root/install.json")
port=$(plutil -extract port raw "$root/install.json")
"$installed_py" "$root/current/hostops.pyz" --root "$root" status
"$installed_py" -c 'import sys, flask, psutil; print(sys.executable, sys.prefix)'
lsof -nP -iTCP:"$port" -sTCP:LISTEN
```

- 核对监听者、LaunchAgent、当前版本指纹和原访问地址（默认 `http://127.0.0.1:8765/`）。沿用 `install.json` 中的解释器、工作区、端口、状态和认证目录。共享 venv 与专用 venv 均可直接升级。
- 在本机留存对照信息。核对 `state` 目录下的 `.agent_process_console.json`、登录文件和配置是否有变化。若存在 `local_profile`，检查文件与登记的 SHA-256 相符，保留本机扩展及其绑定。口令、凭据摘要、Cookie 和完整命令行只在本机处理，不写入聊天或交接报告。
- 通过已授权的本机登录会话核对「快捷启动」或 `/api/programs`。按项目 ID 记录登记、持续运行开关、运行状态和正在运行的业务 PID、进程创建时间。同步记录需要保持运行的未登记业务。管理台自身会随升级重启，单独记录。
- 切换前完成[登录保持与端口隔离验收](#登录保持与端口隔离验收)的准备步骤。先建立可对照的会话，再运行升级命令。

### 2. 核验正式包并切换

在同一终端执行下方[下载和核验](#下载和核验)的命令。核对包版本与标签一致，将安装包 SHA-256 的前 16 位与版本号组合为目标指纹 `版本号-摘要前16位`。已是同一指纹且登记完整时直接验收。若只需补齐登记，可用同一制品再次执行带登记选项的 upgrade，当前版本及回滚指针保持原值。若本机版本更新、同版本摘要不同或校验失败，先查明来源。以下示例按用户选择使用 Codex 全局登记（v1.2.0 起），详见[Codex 全局登记](#codex-全局登记)。

```sh
"$installed_py" "$pkg" --root "$root" upgrade --register-codex
"$installed_py" "$root/current/hostops.pyz" --root "$root" status
```

通过安装器只切换管理台。保留原有项目和运行环境，避免重装、重设密码、切换解释器或启停业务。从 v1.3.0 或更早版本首次切换到 v1.4.0 及以上版本需要重新登录一次。后续兼容版本沿用原会话的剩余期限。

### 3. 在原地址验收

1. 确认 `status` 返回 `ready` 和目标指纹，按[登录保持与端口隔离验收](#登录保持与端口隔离验收)先复验原会话，再确认原端口的管理页面和受保护接口可用。核对管理台 PID 对应的「类型」与实际 Python 前缀一致，具体标签见[进程显示与托管](#进程显示与托管)。
2. 逐项对比登记、持续运行状态、原有业务 PID 与创建时间，并复核配置、登录文件及本机扩展。遇到差异先排查，保留正在运行的业务现场。
3. 在「进程」页检查正常工作区项目仍可见。若有已确认的 Codex 辅助进程，核对默认隐藏、勾选「显示全部」后可见，再恢复原显示选项。没有样本时注明未实测。对未登记业务只检查可见性和「加入快捷启动」入口，实际导入测试使用隔离实例。
4. 实际发生切换时，核对 `$root/previous` 指向升级前的版本目录名，确认 `$root/releases/<原版本目录名>/hostops.pyz` 的版本、SHA-256 前缀和解包文件与包内 `app/` 对应。正常验收只读检查回滚目标。
5. 对启用 Codex 登记的机器，按 [Codex 全局登记](#codex-全局登记)核验全局规则和安装目录。
6. 回报升级前后版本、原地址、解释器类型、登记数、持续运行数、业务进程是否保持、本机扩展状态、回滚目标及未验证项。单列七天期限、登录保持、端口隔离和撤销结果。注明实际测试环境、未实测项及原因，区分无需重登和重新输入密码后登录成功。

### 登录保持与端口隔离验收

每次「升级 HostOps」都执行本节。适用于 Mac 回环实例，认证机制和接口用法见[七天登录与端口隔离](#七天登录与端口隔离)。

**切换前准备**

1. 记录当前版本、目标版本、原访问地址和管理台 PID。浏览器全程使用同一配置、协议、主机名和端口，不能在 `localhost` 与 `127.0.0.1` 间切换。使用已授权的有效会话，或为本次检查建立独立的临时浏览器配置和测试会话。不要复制用户的浏览器资料、导出凭据或清理用户站点数据。
2. 在升级前打开「快捷启动」，确认同源 `GET /api/programs` 返回 200 和项目列表，空列表也有效。未认证的 `/api/meta` 和登录页也会返回 200，不能证明已经登录。若使用独立测试会话，核对新正式登录的 `expires_in` 为 604800 秒。仅在本机比较该会话的绝对到期时间，避免把其他会话的增减当作续期。

**按版本核对登录保持**

| 本次情况 | 验收动作与判定 |
| --- | --- |
| v1.4.0 起的兼容升级 | 用本次升级带来的管理台重启做验证。确认新版本和新 PID 生效，再用原会话刷新页面、重新打开原地址，核对受保护接口仍返回项目列表，期间没有重新提交密码，到期时间没有延后。 |
| 从 v1.3.0 或更早版本首次升级到 v1.4.0 及以上 | 旧版会话仅在内存中。提示用户需要用原密码登录一次。用新版独立测试会话验证浏览器关闭重开后的恢复，跨版本保持记为不适用。 |
| 已是目标指纹或只补登记 | 不强制切换。核对当前会话和端口隔离，报告本次没有发生版本切换。 |

关闭重开浏览器只操作独立测试配置。没有浏览器条件时可在内存中复用升级前的令牌验证接口，单独注明浏览器恢复未实测。不要为验收重启整台 Mac、关闭用户浏览器或额外重启正式管理台。未经历真实整机重启时不得报告该项实测通过。

**核对端口隔离与撤销**

- 用同一浏览器配置访问同一回环主机上的另一个端口。使用临时空闲端口上的只读测试服务，关闭请求日志，只记录是否收到管理台认证 Cookie 或 `Authorization`，两者都应为否。验证另一端口无法读取管理台的登录存储。不得将真实令牌主动发往其他端口，不能用已有业务服务收集请求头。
- 从测试端口向管理台发起不带凭据的跨来源请求，确认无法读到受保护数据。在原端口用无认证请求访问 `/api/programs` 应返回 401，再用原会话复验仍可用。只看到跨域报错不能证明另一端口没有收到凭据。
- 只退出本次独立创建的测试会话，随后在原管理台端口复用其旧令牌，确认受保护接口返回 401。改密撤销全部会话、重启后仍拒绝旧令牌、七天到期边界及首次改密限制仅用隔离实例或自动化测试验证。不得修改用户口令、系统时间或业务托管设置。
- 结束后关闭临时监听、清理临时配置。若发现凭据泄漏或未授权访问，立即停止相关测试并报告影响范围，不输出凭据。若会话意外丢失，先核对地址、浏览器配置、原到期时间和认证目录，保留现场，不用反复登录掩盖失败。

### 4. 失败恢复

切换或就绪检查失败时，先查 `current` 和 `status`。安装器会尝试恢复原版本，已恢复时直接复验。若新版已切入且确认管理台出现回归，仅在 `previous` 已核实指向升级前版本时执行一次：

```sh
"$installed_py" "$root/current/hostops.pyz" --root "$root" rollback
"$installed_py" "$root/current/hostops.pyz" --root "$root" status
```

复核原地址、原版本和业务状态，记录失败原因。回滚会交换当前和上一版本，再次执行会切回另一版。仅从旧启动项迁入的机器另有 `restore-legacy`，用于恢复原启动入口。

## Codex 全局登记

v1.2.0 起，`install`、`upgrade` 和 `migrate` 支持 `--register-codex`。请先说明写入位置及用途。用 Codex 代办且希望以后直接说「升级 HostOps」时，按下方示例加此选项。仅安装管理台时省略该选项。已启用的实例会在后续升级时复查并补齐登记。

- 安装器在当前用户的 `CODEX_HOME`（默认 `~/.codex`）中优先选择非空的 `AGENTS.override.md`，否则选择 `AGENTS.md`。仅追加带有本实例标记的维护说明，包含安装根目录、官方仓库和手册位置。既有规则与项目文件保留。
- 验收时核对安装器输出的文件路径、该实例唯一的一对 `HostOps Mac` 起止标记、实际安装根目录和官方仓库。确认去除新增段后原文逐字节一致。新开 Codex 对话后可询问「本机 HostOps 从哪个仓库升级？只读核对」。全局规则的加载受 Codex 实际用户、指令长度限制和工作区规则影响。
- 安装根目录的 `.codex-registration.json` 记录所用 Codex 目录。若登记报错，先运行 `status` 判断管理台是否已切换。遇到手动改过的标记段、符号链接或权限异常，请先核对原文件，保留用户内容。修复后使用相同版本的安装包重试 `upgrade --register-codex`。
- 用户明确要求卸载时，用支持登记的安装器执行 `uninstall`，只清理该安装实例的登记段。若已回滚到 v1.2.0 以前，卸载时使用经核验的支持登记的新版安装包并传入原 `--root`。

## 用 Codex 安装

可以把下面一段话交给新 Mac 上的 Codex。

> 请从 https://github.com/dmatrader/hostops-mac 安装正式版。先读本机和工作区的 Python 环境约定，再读公开仓库当前的 AGENTS.md 和安装手册；有统一工作区 venv 就核对依赖并用它安装，没有共享 venv 才创建 HostOps 专用环境。核验同一标签的 SHA-256，保留已有安装配置，用 --register-codex 补齐本机全局维护入口并核对原规则，最后核对本机地址、版本和实际解释器。首次密码由我设置。

## 下载和核验

需要 macOS 12 或更高版本、当前图形登录用户、Python 3.11+ 和 HTTPS 网络。安装包内含 arm64、x86_64 两种架构的磁盘监听器。首次安装会检查执行安装包的解释器能否导入 Flask 和 psutil；两项均可导入就沿用该解释器，否则会另建专用环境。新装前先按下面的步骤选定解释器。下面的命令使用 macOS 自带的 curl 和 shasum。下载公开附件无需 GitHub 账号。

```sh
set -eu
repo=https://github.com/dmatrader/hostops-mac
# 指定版本时用 tag=vX.Y.Z 代替下面两行。
tag=$(curl -q -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
tag=${tag##*/}
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+[.][0-9]+[.][0-9]+$' || exit 1
pkg="hostops-${tag#v}-mac.pyz"
stage=$(mktemp -d)
cd "$stage"
curl -q -fsSLO "$repo/releases/download/$tag/$pkg"
curl -q -fsSLO "$repo/releases/download/$tag/SHA256SUMS"
shasum -a 256 "$pkg" > downloaded.sha256
grep -Fx -f downloaded.sha256 SHA256SUMS || exit 1
test "$("${installed_py:-python3}" "$pkg" --version)" = "HostOps ${tag#v}" || exit 1
```

## 首次安装

先读本机适用的用户级、目标工作区的 `AGENTS.md` 及其引用的环境约定，确认实际工作区和共享 venv 的绝对路径。从本机和目标工作区读取这些规则。临时下载目录仅用于存放制品。环境路径以本机约定为准，不能只凭当前终端的 `python3` 或是否已激活 venv 作判断。

默认安装目录为 `~/Library/Application Support/HostOps`。先检查其 `install.json`，同时核对本机登记的自定义安装位置。已有安装按[升级 HostOps](#升级-hostops)执行。用 `lsof -nP -iTCP:8765 -sTCP:LISTEN` 检查端口，有监听者时先核对归属。以下示例适用于首次安装且 8765 空闲，使用前将工作区和解释器换成本机确认的绝对路径。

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
"$py" "$pkg" install --workspace "$workspace" --register-codex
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
    "$bootstrap/venv/bin/python" "$pkg" install --workspace "$workspace" --register-codex
)
```

### 安装后核对

```sh
root="$HOME/Library/Application Support/HostOps"
installed_py=$(plutil -extract python raw "$root/install.json")
"$installed_py" -c 'import sys; print(sys.executable, sys.prefix)'
"$installed_py" "$root/current/hostops.pyz" status
```

核对 `sys.prefix`：共享安装应指向本机约定的 venv，专用安装应指向 `$root/python`。若工作区通过符号链接引用同一环境，以环境目录的实际路径为准。两种方式都核对 8765 的就绪版本，登录后再查看管理台自身的进程标签。自定义安装根时，上述路径和命令的 `--root` 都应对应同一位置。使用登记选项时，按[Codex 全局登记](#codex-全局登记)检查全局文件。确认专用环境就绪后可移除本次新建的 `$bootstrap` 临时目录。

在浏览器打开 http://127.0.0.1:8765/ 。初装使用本机随机临时口令。由用户按照登录页的 pbcopy 命令复制，登录后设置 12 至 42 位非空格可打印 ASCII 字符的新密码，再重新登录。改密前管理接口受限，改密会撤销临时口令及已有会话。Codex 只报告步骤和状态，不往聊天或日志输出密码。

从「快捷启动」登记项目，也可以从运行中的进程导入。普通项目开启「持续运行」会启动或接管，关闭开关会解除托管，点击「停止」会同时解除托管并停止项目。

### 七天登录与端口隔离

从 v1.4.0 起，Mac 回环实例的正式会话从登录时起最长有效 7 天。固定使用同一浏览器配置和完整地址（包括端口），在管理台重启、兼容升级或 Mac 重启后打开原地址即可。刷新或升级不会延长到期时间。v1.3.0 及更早版本没有保存可迁移的会话，首次升级后需要输入一次原密码。回滚到旧版时也需要重新登录。

使用支持 IndexedDB 和 Web Crypto 的常规浏览器窗口。浏览器按来源保存不可导出的密钥和加密的随机令牌，只在同源请求头中传递凭据。清除站点数据、使用临时浏览窗口、切换地址或浏览器配置可能需要重新登录。主动退出立即撤销当前会话，重置口令撤销全部已有会话。临时口令会话仅供首次改密，最长 12 小时且服务端不跨重启保留。共用电脑离开前请退出。不要允许不受信任的服务接管原管理端口，也不要将管理台转发到公网。

服务端的 `sessions-v1-<端口>.json` 位于 install.json 指定的 auth 私有目录，仅保存绑定口令版本和端口的令牌摘要、绝对到期时间，文件权限 0600。不要上传、跨机复制或随程序版本回滚认证目录。验收跨版本登录时使用同一个浏览器配置，确认升级前后仍可查看项目，避免为测试重启用户电脑、修改其密码或退出用户已有会话。

AI 通过接口验收时，v1.4.0 起在内存中读取同源 `POST /api/login` 结果的 `token`，对该管理台后续请求使用 `Authorization: Bearer <token>`，禁用跨地址重定向。旧版仅使用其原有 Cookie 流程。不要把令牌、密码或认证响应写入 URL、命令行、日志或报告。只退出为本次验收独立创建的会话。

## 进程显示与托管

「进程」页默认显示管理台自身，以及工作目录或实际入口脚本位于工作区内的 Python、Node 进程。由 launchd 启动、工作目录是 / 的程序也可按入口脚本识别。仅在参数中提到工作区路径不会被纳入。列表可见不改变原有托管方式。已确认属于 Codex 的临时 Node REPL 辅助进程可在「显示全部」中查看。用户启动的未登记程序可以从进程列表导入。只有明确开启「持续运行」的项目才由管理台持续托管。

v1.3.0 起，日常启停用「快捷启动」，访问本机站点用「Web 服务」。进程页按当前可见范围内的父子关系默认折叠，点击子进程数量逐级展开，自动刷新保留同一 PID 和创建时间的展开状态。父进程不在列表时子进程独立显示。标签页角标为当前可见行数，悬停可看总数，CPU 和内存按单个进程显示。折叠只影响列表，不改变操作对象或托管方式。

程序列显示脚本文件名，入口脚本紧跟独立的 `collect` 子命令时显示「采集器」。以 Python `-m` 启动的进程显示模块短名或 Uvicorn 应用名。悬停可查看完整命令。升级验收时，若有子进程，展开后等待至少一次自动刷新，确认仍然展开，再收起。若有同名采集器和 Web 程序，核对采集器标签及 Web 访问链接，核对原 PID、创建时间与原托管归属。

「显示全部」用于排查 CPU、内存及端口占用。Codex 自行管理临时辅助进程的生命周期。验收时只观察这些进程，避免将其登记、重启或加入持续运行。识别依据包括临时脚本位置、Node 运行时来源和父进程链。同名业务脚本和归属不确定的工作区程序仍应可见。

进程列表的「类型」同时显示运行时和环境。HostOps 安装目录下的专属环境显示「HostOps 专用 venv」，工作区的 `venv` 显示「工作区 venv」，其他项目虚拟环境显示「项目 venv」，基础解释器显示「系统 Python」。管理台自身按实际运行的 Python 前缀识别，已有安装升级时沿用其解释器。

## 本机扩展与制品构建

- 特殊项目的生命周期规则可以通过该机受信任的 Python 扩展提供。扩展具有当前用户的权限。只在已核实来源的机器配置 `install.json` 中的 `local_profile`，包含本地绝对路径 `path` 与审核后文件的 `sha256`。有本地定制的旧安装应先备份配置并验证扩展。全新安装无需此项。
- 构建正式包使用 `python3 build.py`，需要可用的 Swift 编译器和 macOS SDK。构建仅收录源码白名单，输出到 dist。保持机器配置、扩展、登录文件、运行数据和日志在仓库之外。
