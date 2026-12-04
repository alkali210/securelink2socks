# securelink2socks

将厦门大学 SecureLink 接入转换为本地 SOCKS5 代理，方便配合 Mihomo 等客户端访问获授权的校内资源。

## 功能

- 浏览器 SSO 登录、会话缓存与自动刷新。
- SOCKS5 TCP 代理，支持 IPv4 地址和域名目标。
- 按服务器 ACL 和[本地域名例外](docs/usage.md#本地域名例外)授权，默认允许厦大子域的 HTTP/HTTPS 使用校园出口。校园域名经 VPN 内 DNS 解析。
- 根据当前账号 ACL 自动生成 Mihomo 配置或合并片段。
- 自动重连；断线或权限更新时撤销旧连接，校园请求失败不回退直连。
- 纯用户态网络栈，本程序不创建 TUN/TAP，也不修改系统路由或 DNS。

当前不支持 SOCKS UDP、IPv6 或 BIND。

## 使用

从 [Releases](https://github.com/alkali210/securelink2socks/releases) 下载对应平台的可执行文件，无需解压。Windows 可直接双击下载的 `.exe`；下方命令以重命名为 `securelink2socks.exe`（Windows）或 `securelink2socks`（Linux/macOS）后的文件为例：

```powershell
./securelink2socks.exe
```

Linux/macOS 先运行 `chmod +x ./securelink2socks`，再运行 `./securelink2socks`。无需设置环境变量或指定子命令：程序自动复用或刷新会话；需要登录时打开浏览器，按提示粘贴回调 URL，随后进入服务。

出现 `VPN state: Ready` 后，可使用本地 SOCKS5 地址 `127.0.0.1:1080`。运行期间保持终端窗口打开，按 Ctrl-C 或关闭窗口即可退出。

原有 `login`、`login --force`、`serve`、`check`、`probe IPv4:port` 仍可单独使用，帮助见 `--help`。源码构建步骤见 [开发指南](docs/development.md)。

配合 Mihomo 时，先单独运行导出命令（会临时连接 VPN，完成后退出）：

```powershell
./securelink2socks.exe export-mihomo
```

导入命令提示的 `mihomo.generated.yaml`，再无参数启动本程序。已有公网代理配置可用 `--fragment` 导出合并片段，详见 [规则生成与更新](docs/mihomo-export.md)。使用**规则模式**，应用代理地址为 `127.0.0.1:7890`。配置将校园 TCP 请求交给网关检查授权，普通互联网和必要的认证入口直连。升级程序后需重启旧进程；更新 YAML 后需重新导入或更新客户端保存的副本。

会话默认保存在 `~/.securelink2socks/`，可用 `SECURELINK2SOCKS_HOME` 指定目录。无参数运行时，如果会话失效，程序会在当前终端提示重新登录并自动恢复服务。

详细配置、诊断命令和常见问题见 [使用与排障](docs/usage.md)；完整构建目标和命令见 [开发指南](docs/development.md)。

## 文档与计划

- [开发指南](docs/development.md)：构建、测试与协议资料。
- [实机验证记录](docs/live-validation.md)：验证结果及边界。
- [阶段计划](docs/roadmap.md)

## 致谢

- [go-openvpn](https://github.com/n0madic/go-openvpn)：OpenVPN 协议与用户态网络栈集成。
- [xmu_secure_link](https://github.com/XMU-MoYu-Club/xmu_secure_link)：XMU SecureLink 控制面参考实现。

其他参考和依赖归属见 [NOTICE](NOTICE)。

## 许可证

[AGPL-3.0-or-later](LICENSE)。第三方许可证保留在 [LICENSES](LICENSES/) 中。
