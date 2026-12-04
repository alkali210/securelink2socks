# 使用与排障

Windows 可直接双击 `securelink2socks.exe`，或在终端运行：

```powershell
./bin/securelink2socks.exe
```

Linux/macOS:

```sh
./bin/securelink2socks
```

无参数启动会先复用或刷新会话，必要时打开浏览器进行 SSO 并等待粘贴回调 URL，成功后自动进入服务。无需设置环境变量。若以前使用自定义会话目录，仍可设置 `SECURELINK2SOCKS_HOME` 沿用它。

进入服务后监听 `127.0.0.1:1080`；出现 `VPN state: Ready` 后允许授权连接。连接中/重连时监听保留，新请求立即失败；不会通过主机网络直连回退。保持终端窗口打开，Ctrl-C 会关闭监听、连接、用户态栈和 VPN；关闭终端窗口也会终止程序，程序不在后台继续运行。

无参数运行时，如果会话过期且刷新被拒绝，或 VPN 要求重新登录，程序会打开浏览器并在当前终端提示粘贴新的回调 URL。登录成功后会自动重连，期间 SOCKS 不转发请求；如果登录失败或新会话仍被拒绝，程序会报错退出。按 Ctrl-C 可取消。

用 `export-mihomo` 生成配置，详见 [Mihomo 规则导出](mihomo-export.md)。使用**规则模式**，应用代理地址为 `127.0.0.1:7890`。[mihomo.yaml](../mihomo.yaml) 是手工示例。校内请求由网关检查授权，失败不回退直连；公网和必要的认证入口保持直连。

SOCKS 支持 IPv4 和域名 TCP CONNECT。域名仅经当前 VPN 下发的 DNS 解析为 IPv4，再按域名+端口 ACL 或目标 IPv4+端口 ACL 授权；不存在系统 DNS／公网 DNS 回退。精确域名和 `*.example.edu` 子域名授权均支持，域名授权不会变成可供任意请求使用的 IP 授权。DNS 仅为内部查询，不开放 DNS 监听或 SOCKS UDP。

示例将检测页的 `ip4.xmu.edu.cn` 设置为 `ip.xmu.edu.cn` 的域名别名，两者为同一检测服务；这样使用服务器下发的主页域名授权，HTTPS 仍验证原始主机名。其他校园域名无需手工填写 IP，但必须通过上述 ACL 检查。不要把只有域名授权的目标用静态 `hosts` 转成 IP 请求。

SOCKS 回复 `0x03` 表示 VPN 未就绪，`0x02` 表示未授权。IPv6 返回 `0x08`，BIND/UDP 返回 `0x07`。

访问 HTTPS 站点时请显式使用 `https://`。连接失败时，确认服务已到 `Ready`、FlClash 已选中包含 `XMU` 节点的配置，且节点指向实际 SOCKS 监听端口。

`login` 仅登录，`login --force` 强制重新登录；`check` 和 `probe IPv4:port` 用于诊断。显式执行 `serve` 不会打开浏览器：如果出现 `NeedsLogin`，在同一会话目录的另一终端执行 `login --force`，服务检测到会话文件更新后会重试。可用 `SECURELINK2SOCKS_LISTEN=127.0.0.1:其他端口` 更改监听端口。


## 本地域名例外

启动服务或导出 Mihomo 规则时，如果会话目录（默认 `~/.securelink2socks/`）中没有 `extra-domains.txt`，程序会创建它并写入 `*.xmu.edu.cn`。这条规则允许所有层级的厦大子域通过本机 SOCKS 使用校园出口，仅限 TCP 80/443，不包含 `xmu.edu.cn` 本身。

已有文件不会被覆盖；如需启用通配许可，请添加 `*.xmu.edu.cn`。要关闭通配许可，请保留文件并清空内容或注释掉通配规则。还可逐行添加 `域名:端口`，授权一个精确的厦大子域和非零 TCP 端口。文件使用 UTF-8，支持空行和 `#` 注释；无效条目会阻止服务启动和规则导出。

本地例外仍要求有效 VPN 会话，只通过 VPN DNS 解析，不授权裸 IP，也不替代站点登录。修改后停止服务，重新导出并应用 Mihomo 配置，再启动服务。

## 诊断与会话管理

在本人有权使用的 XMU 账号和资源上运行诊断：

```powershell
./bin/securelink2socks.exe login
./bin/securelink2socks.exe check
# 保留此前诊断命令；现在与 check 使用相同的已验证策略：
./bin/securelink2socks.exe check --aead-probe
# 将下面的文档示例地址替换为本人有权访问的真实地址：
./bin/securelink2socks.exe probe 192.0.2.10:443
```

`login` 会复用或刷新缓存；没有有效会话时打开浏览器，等待手动粘贴完整回调 URL。登录、隧道握手和目标资源连接是不同阶段，可分别用上述命令诊断。`check` 输出握手阶段、实验标记、传输协议、remote、cipher、分配的 IPv4 和 ACL 条数；不会输出 profile、token、原始 PUSH_REPLY 或服务端错误正文。VPN 认证拒绝时最多刷新会话并重试一次。

`check` 和 `probe` 按 XMU profile 的内嵌 CA 和 `remote-cert-tls server` 验证服务器，要求明确的 serverAuth EKU；允许没有 tls-auth/tls-crypt 的外层报文，内部仍使用已验证的 TLS。它们只声明已实现的 AEAD 算法，不支持或回退到 CBC，不修改原始 profile。密钥派生按服务端 PUSH 选择 TLS-EKM 或 OpenVPN PRF。`check` 还要求在限时内收到已验证的 AEAD 数据包，输出 `data_channel_verified`；只完成 TLS 握手不算通过。

在 WSL 2 中，如果登录后一直停在 `VPN state: Connecting`，请升级 Linux 构建。新版本自动限制 VPN TCP 连接的 MSS，不需要关闭 FlClash TUN 或修改系统 MTU。若仍未连上，用 `check` 查看失败阶段；等待服务端握手响应超时后不再无限阻塞。

状态目录默认为 `~/.securelink2socks/`，可用 `SECURELINK2SOCKS_HOME` 覆盖。会话使用临时文件 + 同目录替换保存。Unix 文件模式为 0600；Windows 使用目录继承的访问控制，应保存在自己的用户目录中。

当前日志仅输出状态，不支持原始 ACL dump。`SL_CALLBACK_URL` 可在启动时跳过手动输入；回调通常短时有效且只能使用一次，运行中需要重新登录时请粘贴新回调。

`SECURELINK2SOCKS_E2E` 仅用于开发时显式启用实机测试，CLI 不再检查此变量。
无参数启动的会话选择、重新登录、恢复和取消路径已通过离线测试；双击窗口和真实 SSO 仍待实机验收。
