# HostOps Linux 单机管理台

正式仓库沿用 [dmatrader/hostops-mac](https://github.com/dmatrader/hostops-mac)，同一正式标签分别提供 Linux 和 Mac 程序。Linux 使用本机 systemd、回环 Web 服务和 registry 白名单，写操作经过本机固定 wrapper。跨节点中心独立安装及维护。

## 下载与选择实例

收到「升级 HostOps」时先读本机运维规则、仓库 main 的 AGENTS.md 和本页。核对目标节点、服务身份、监听地址与原安装来源。用公开 Release 的同一标签下载 Linux 包和 SHA256SUMS，只校验与平台对应的一项。以下命令以已发布的 v2.0.2 为例，在新建的临时目录中执行。

```sh
set -eu
tag=v2.0.2
pkg="hostops-${tag#v}-linux.pyz"
base="https://github.com/dmatrader/hostops-mac/releases/download/$tag"
curl -q -fLSs "$base/$pkg" -o "$pkg"
curl -q -fLSs "$base/SHA256SUMS" -o SHA256SUMS
awk -v p="$pkg" '$2==p {print; found++} END {exit found!=1}' SHA256SUMS > selected.sha256
sha256sum -c selected.sha256
/usr/bin/python3 -I "$pkg" --version
```

使用 Python 3.11+、systemd、sudo、visudo、useradd。已有 /opt/hostops/install.json 时先核对原 Unit，再用该包执行 `sudo /usr/bin/python3 -I "$pkg" upgrade` 和 `status`。升级前记下 current、业务 Unit 的 MainPID 和 InvocationID、启用状态、registry 和配置文件的本地摘要。切换后在原入口对照并核对 previous。需要退回已验证的上一制品时用同一入口执行 rollback。正式实例仅切换管理台。

## 新机安装和现有服务迁入

新机用 `sudo /usr/bin/python3 -I "$pkg" install`，默认入口为 http://127.0.0.1:9010/hostops/ 。通过既有安全通道访问，首次口令保存于 /etc/hostops/login-password，首次登录后按页面改密。原生管理入口包括启停和自启、服务登记与候选接管、操作记录、日志、故障诊断、资源与流量、防护及可选 Telegram、本地摘要接口。启用外部集成时使用本机配置和凭据。/etc/hostops/network-interface 可指定网卡，control-policy.toml 可按本机服务 ID 设置 start_dependencies 表和 legacy_stopped_services 数组。

已有 vpsops 单机服务按节点权限和发布契约迁移。核实运行中的非 root 管理 Unit、解释器、vpsops.py 入口、带显式 identity 的配置、私密配置、registry、wrapper 和原入口，先保留恢复点。用 `sudo /usr/bin/python3 -I "$pkg" migrate --unit "$原管理台Unit"` 对指定服务执行切换。安装器将 ExecStart 写入该 Unit 专属 drop-in，复用原用户与控制链。在同一台机器验证 HTTPS 登录、服务列表、兼容 URL、就绪与实际业务进程。恢复原入口用 `sudo /usr/bin/python3 -I "$pkg" restore-legacy`，再核对原 Unit 和业务身份。跨节点中心的 Unit、配置和密钥独立于本流程。

主机登记、私密配置、访问日志、备份和节点身份仅保存在本机。源码构建用 python3 build.py --platform linux，Mac 上完整发布用 python3 build.py --platform all。

总览与服务列表复用一次服务状态采集，主机诊断随后补齐。新机的固定控制器支持只读 overview-context。既有节点如维护自己的 wrapper 和控制器，应按节点发布约定支持该无参数命令；旧 wrapper 继续使用完整 doctor。升级验收同时核对默认总览与服务页的列表出现时间、诊断结果、原业务进程身份及开机设置。
