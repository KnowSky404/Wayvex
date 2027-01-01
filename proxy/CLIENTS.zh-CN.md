# 在 Linux 上使用 Wayvex 的 HTTPS 和 SOCKS5 TCP 入口

在仓库根目录构建实验版。默认 Rust 工具仍可离线使用，已发布的
[Alpha 预览版](ALPHA.md)只适用于自有回环环境。以下操作不会修改系统代理或系统证书。
先按用途选择路径。

| 想做什么 | 需要准备什么 |
| --- | --- |
| 在本机验证两种入口 | 按第一节构建和运行隔离测试。无需 VPS、Tailscale、SSH 或真实账号。 |
| 检查网页、下载文件或读取 Git 仓库 | 在受信任的单用户机器上使用 `pilot 4`。需要已授权的 HTTPS 上游和明确的网站列表。 |
| 先验证两机 HTTPS 下载 | 按[两机指南](TWO_HOST.zh-CN.md)分别一键准备 VPS 和[测试机](TWO_HOST.zh-CN.md#测试机一键准备)，实机启动另需核验许可。 |
| 验证固定地址或自有 VPS 的实际出口 | 参照[固定地址模式](README.md#experimental-tcp-pilot)和[两机试验要求](../docs/specs/network-pilot.md#p5--evidence-go-decision-and-rollback)，分别核实两端计数和权限。 |

## 本机自测

### 一键检查测试机

在可信、独占的 Linux x86-64 GNU 源码目录下运行。先确认本机已安装下文列出的工具。
使用有安全更新的 Python 3.11+，把 cryptography 安装在当前虚拟环境或系统目录。
不要以 root 或容器 PID 1 运行。预留 Rust 编译和临时文件所需空间。
请预先安装仓库固定的 Rust 版本。脚本会避开标准 rustup 代理，查找已经安装的
`x86_64-unknown-linux-gnu` 工具链。缺失时按[构建准备](../README.md#build-and-verify)
单独安装，也可以在 PATH 最前面放入已核验的工具链 `bin` 目录。它会使用该编译器，
忽略 `RUSTC` 覆盖并禁用 Rust 编译包装器。请勿使用自定义下载代理程序代替 rustc 或 cargo。

以下命令任选一个。

| 想做什么 | 在仓库根目录运行 |
| --- | --- |
| 只检查工具、证书能力与子进程权限 | `python3 -B proxy/quickstart.py --check` |
| 首次从已配好的 Cargo 软件源取得锁定依赖，再构建自测 | `python3 -B proxy/quickstart.py --fetch` |
| 使用本地缓存，构建并运行完整自测 | `python3 -B proxy/quickstart.py` |
| 暂时不测 Git，先验证 HTTPS 与 SOCKS5 TCP | `python3 -B proxy/quickstart.py --tcp-only` |
| 完整自测后再做约 12 分钟的持续使用测试 | `python3 -B proxy/quickstart.py --repeat` |

只有显式的 `--fetch` 步骤需要访问软件源，可与 `--tcp-only` 或 `--repeat` 搭配。
请使用可信的编译工具、Cargo 配置、环境和专用依赖缓存。不会安装系统软件、启动常驻服务、
修改路由或运行公网检查。自测会检查子进程跟踪能力，遇到沙箱拒绝时请换用可跟踪自有进程的隔离测试机。

`--tcp-only` 运行 10 项测试，含 HTTPS 文件校验、SOCKS5 认证、并发、撤权和恢复。
完整自测共 83 项，加入真实 curl 和 Git、配置、下载和浅克隆。加 `--repeat` 共 85 项。
测试只用临时回环服务。成功时显示 `Loopback OK` 和实验版程序的 SHA-256。
使用下面的配置示例时，在同一终端设置 `pilot="$PWD/proxy/target/pilot/debug/wayvex"`。

- `Missing or unsupported` 会列出缺少的能力。核对 `rust-toolchain.toml` 和
  `/usr/local/bin:/usr/bin:/bin` 下实际客户端的版本。如 Git 缺少 `http.maxRetries`，
  可先用 `--tcp-only`，完整验证仍需要受支持的 Git。
- `Stopped: build` 时检查依赖缓存、编译器和磁盘。确认可以访问软件源后再使用 `--fetch`。
  其他阶段失败时用下方分步命令在本机排查，保留原始错误在本机。失败后不要使用旧程序冒充本次构建。
- Ctrl-C 结束自测时会停止本次启动的进程并清理临时目录。断电或强制终止后先核对进程和
  `/tmp/wv-local-*` 的归属，再处理本次遗留目录。编译缓存保留，之后可重新自测。

### 分步构建与排查

使用可信的 Linux x86-64 GNU 环境、仓库固定的 Rust 工具链和[原生构建依赖](DEPENDENCIES.md)。
还需要 Python 3.11+、cryptography、OpenSSL、curl、Git 和
[隔离验收工具](ACCEPTANCE.md#reproduce)。使用有安全更新的版本，验收环境用过
curl 8.14.1、Git 2.56.1 和 strace 6.13。Git 需要支持 HTTPS 代理、SOCKS5h、
`--no-lazy-fetch` 和 `http.maxRetries`。单次任务使用 Linux pidfd 和子进程收养机制。

只有依赖未缓存时才需要从软件源获取锁定的依赖。

```sh
cargo fetch --locked --manifest-path proxy/Cargo.toml
```

在同一个终端运行下面的命令。每组测试都应显示 `OK`，任何步骤失败都先停止。

```sh
set -eu
cargo build --manifest-path proxy/Cargo.toml --target-dir proxy/target/pilot \
  --features network-pilot --frozen
pilot="$PWD/proxy/target/pilot/debug/wayvex"
python3 -B proxy/check_prerequisites.py
python3 -B -W error proxy/pilot_clients.py "$pilot" -f
python3 -B -W error proxy/pilot_site_clients.py "$pilot" -f
python3 -B -W error proxy/test_prepare_client.py "$pilot" -f
python3 -B -W error proxy/test_use_client.py "$pilot" -f
```

测试会启动临时回环服务，生成独立证书和合成仓库，实际调用 curl 和 Git，
再核对传输内容、连接目的地和清理结果。它不会验证你的远端网络。

如需验证持续使用，在同一终端运行可选命令
`python3 -B -W error proxy/pilot_repeat.py "$pilot" -f`。
预计约 12 分钟，应有两项测试通过。每种入口各保持一个 `pilot 4` 进程运行，
通过隔离的 HTTPS 上游完成 100 次 curl 下载和 100 次 Git 引用查询。
测试还会检查空闲后恢复、五轮撤权、错误配置被拒绝和重新授权。
拒绝期间不得连接上游。结果只覆盖本机多次短请求，无法证明单次长连接或远端网络的稳定性。

[受管公网检查记录](https://github.com/KnowSky404/Wayvex/pull/167)中的基线、
HTTPS 入口和 SOCKS5h 入口各执行了一次 HTTPS HEAD，三次都返回 200。
这只能证明当时的指定受管路径可用，无法证明自有 VPS 出口或长期稳定性。
不要把这项手动检查加入日常命令或 CI。

## 选择入口和上游

| 本机入口 | 应用使用的代理类型 | 注意事项 |
| --- | --- | --- |
| HTTPS | `https://127.0.0.1:18443` | 先验证本机代理的 TLS 证书，再使用独立的 Basic 凭据。 |
| SOCKS5 TCP | `socks5h://127.0.0.1:11080` | 必须把域名交给代理。RFC 1929 的用户名和密码为明文，且无法验证服务端，只能在可信单用户本机使用。 |

每个配置只能选一个入口。不要开放给局域网或公网。两种入口都只接受获准的 TCP 连接，
应用仍需验证原站的 HTTPS 证书。不要用 `-k`、`--proxy-insecure` 或关闭 Git 的 TLS 校验。

`pilot 4` 会检查域名授权和策略，只连接一个固定数字地址的 HTTPS 上游。
Wayvex 在核实上游身份、TLS 1.3、HTTP/1.1 ALPN 和叶证书后才发送上游凭据。
上游会看到域名，必须独立检查所有 A 和 AAAA 结果与实际连接，
拒绝私网、回环、链路本地、元数据服务以及其他未获准的地址。
本机无法替上游证明最终出口。仅在隔离测试中，自己控制的模拟网关可以将 `.test` 映射到回环。
详细边界见[日常客户端规范](../docs/specs/daily-client.md)。

普通 VPS 默认没有上述服务。仅安装 Tailscale 也不会自动建立开发环境到 VPS 的访问权限。
其常用的 `100.64.0.0/10` 共享地址不属于这里的 `private` 或 `public` 范围。
无需为此开放 SSH 或提交密码、私钥和登录令牌。

## 准备私有输入

在仓库外新建私有目录。路径只用英文字母、数字、点、下划线和短横线。
避免链接、共享可写父目录和其他写入者。保留同一终端中的 `work` 与 `pilot` 变量。

```sh
umask 077
work=$(mktemp -d "$HOME/.wayvex-XXXXXXXX") &&
mkdir -m 700 "$work/input" "$work/home"
```

用私密编辑器或安全文件传输将以下五个文件放在 `$work/input`。
目录权限为 0700，文件属于当前用户、无其他链接，权限为 0400 或 0600。
真实服务配置和凭据不应进入终端历史、日志或仓库。

| 文件 | 需要提供的内容 |
| --- | --- |
| `settings` | ASCII 文本，使用 LF 换行。入口和上游各一行，随后是 1–32 个精确站点。 |
| `gateway.auth` | 专用 `username:password`。两部分各 1–255 个可打印 ASCII 字节，首个冒号用于分隔。见[凭据要求](README.md#hop-authentication)。 |
| `gateway.der` | 上游的 DER 格式公开叶证书，用于固定身份。 |
| `root.der` | 上游专用 DER 根证书，不包含私钥。通过独立可信渠道核对这两张证书的指纹。 |
| `origins.pem` | 独立核准的原站 CA 证书包，最大 4 MiB，仅含标准 `CERTIFICATE` 块及分隔空白。排除上游根和叶证书及使用相同公钥的证书。 |

用以下离线命令查看公开证书的 SHA-256 指纹，与上游管理员通过独立渠道提供的值逐一比对。
不匹配时请停止，不能用未验证的在线证书替换它们。

```sh
openssl x509 -inform DER -in "$work/input/gateway.der" -noout -fingerprint -sha256
openssl x509 -inform DER -in "$work/input/root.der" -noout -fingerprint -sha256
```

下面的 `settings` 示例只适用于配有匹配证书、凭据和服务的自建回环测试环境。
自测脚本结束后，临时服务已经停止。

```text
listen https 127.0.0.1:18443
upstream https loopback 127.0.0.1:20443 gateway.test
site origin.test:443
site second.test:443
```

要用 SOCKS5 TCP，第一行改为 `listen socks5 127.0.0.1:11080`。
连接远端时，替换第二行的范围、固定 IPv4 地址、端口和证书身份。
选择获准的 `private` 或 `public`，端口为 443 或 1024–65535。
每个站点写获准访问的完整域名，目标端口为 443。
在主机上另行限制应用只能连接本机入口，Wayvex 只能连接指定上游。

## 用一条命令执行日常任务

从仓库根目录执行，保留之前定义的 `pilot` 和 `work`。使用上面的五个输入文件。
先停掉同端口的常驻进程，下面每条命令会单独启动和关闭代理。选择实际任务运行即可。
示例地址需配套自有测试服务，真实使用时换成 `settings` 已允许的站点。

```sh
python3 -B proxy/use_client.py "$pilot" "$work/input" head https://origin.test/file
python3 -B proxy/use_client.py "$pilot" "$work/input" download https://origin.test/file "$work/download"
python3 -B proxy/use_client.py "$pilot" "$work/input" ref https://origin.test/repo.git
python3 -B proxy/use_client.py "$pilot" "$work/input" clone https://origin.test/repo.git "$work/clone"
```

- `head` 成功时只显示最终 2xx 状态。不会自动跟随跳转。
- `download` 只接受完整的 200 响应，要求唯一明确的长度。成功时文件在 `$work/download/file.bin`。命令给出字节数和 SHA-256，应和独立可信来源核对。
- `ref` 查询远端 HEAD，显示对象 ID。只使用无需登录的仓库。
- `clone` 通过智能 HTTPS 获取默认分支最近一次提交，结果在 `$work/clone/repo`。只有 Git 对象和元数据，不签出工作区文件，也不保留上游地址或代理配置。验收会执行离线 `git fsck` 和对象连通性检查。可用 `git -C "$work/clone/repo" rev-parse --verify HEAD` 核对结果。使用提交内容前请独立确认来源。

若发布方另有可信 SHA-256，可在 `download` 的新目录后加 `--sha256` 和 64 位十六进制值。
从独立渠道取得期望值，不要把本次下载的计算结果作为期望值。
下例假设 `expected` 已设置为该值。校验值在进程参数中可见，只用于公开文件摘要。

```sh
python3 -B proxy/use_client.py "$pilot" "$work/input" download https://origin.test/file "$work/checked" --sha256 "$expected"
```

- `digest` 表示期望值格式错误或摘要不匹配。前者在启动应用前停止，后者不交付文件。
- `output` 表示文件、目录或发布条件不符合要求。测试机须支持 Linux procfs 以及禁止覆盖的
  `renameat2`。文件须在私有本地目录内。不要让其他程序并发写入。
- 客户端在入口关闭前后、文件改名后分别核对文件身份、大小和内容。只有命令正常退出且
  打印成功摘要后才可使用文件。未提供期望值时仍应在使用前独立核对输出摘要。
- 目录位置不能单独写 `--sha256`。确需同名目录时写 `./--sha256`。
  失败时工具只清理本次创建的下载文件。发现冲突文件时保留现场，核实来源后再处理。

使用小写 ASCII 域名和简单公开路径，避免查询参数、片段、编码字符和私密链接。输出目录必须是新目录。单次任务最长 270 秒，单文件与最终输出合计各限 64 MiB，最多 4096 项。
传输过程中会抽查目录大小。峰值磁盘占用和解压内存仍需另设系统配额。
Ctrl-C 会先停止客户端再停止监听。断电或强制关闭后，应确认没有遗留进程，
再清理本次操作创建的 `wv-*` 临时目录及输出目录中的半成品。

每次操作只允许一个域名。常驻进程的策略不会同步到临时任务，撤权时也要从 `settings` 删除对应站点。完整参数见[单次任务说明](CLIENTS.md#run-one-read-only-task)。

### 命令失败时

| 现象 | 先检查 |
| --- | --- |
| 退出码 2 | 命令、参数个数和实验版路径。下载与克隆需要一个新的输出目录。 |
| 退出码 3，阶段为 `url` 或 `site` | 使用 HTTPS、小写完整域名和 443，核对 `settings`。不要放宽站点列表来跳过检查。 |
| 阶段为 `listener` 或 `settings` | 本机端口占用、配置权限及本次启动确认。 |
| 阶段为 `client`、`status` 或 `length` | 分别核对入口、上游、原站的信任与服务状态。检查是否发生跳转、缺失长度或超过大小上限。 |
| 阶段为 `repository`、`head` 或 `connectivity` | 确认仓库支持智能 HTTPS 且默认分支存在。保留对象完整性校验。 |

## 需要持续监听时

与单次任务分开使用。输出目录必须是新的，生成或检查失败时停止，不要沿用旧配置。

```sh
profile="$work/profile"
python3 -B proxy/prepare_client.py "$pilot" "$work/input" "$profile" &&
"$pilot" pilot-check "$profile/pilot.conf" &&
"$pilot" pilot-inspect "$profile/pilot.conf"
```

核对 `sites=N allowed=N`、入口类型、`decision=https dns=delegated runtime=unknown`。
这些检查不联网。确认授权无误后单独启动前台进程。

```sh
"$pilot" pilot-serve "$profile/pilot.conf"
```

等待本次进程的 `proxy ready`。在另一个终端按[逐条设置 curl 与 Git](CLIENTS.md#generate-inspect-and-start)
使用新生成的私有配置。配置丢失或为空时停止，避免客户端直连。HTTPS 入口证书约七天有效。
变更站点、信任材料或监听参数时，先停客户端，再停代理并重新生成配置。

每个入口最多 8 条并发会话，建立时限 5 秒、空闲时限 30 秒、单条会话总长 5 分钟。
大型下载和长连接可能中断。收到重载拒绝时旧权限仍可能有效。紧急撤权时先在主机上
独立切断出口，禁用自动重启，再停止代理、检查进程并轮换受影响的凭据。
只恢复保留撤权记录且经过核对的版本和配置。参照[故障恢复](CLIENTS.md#diagnose-and-recover)。
