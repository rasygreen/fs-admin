# fs-admin — FreeSWITCH 内网管理台

零外部依赖的 Go 单二进制 Web 管理面板，静态前端通过 `//go:embed` 内嵌，默认**仅监听内网私有 IPv4（`tcp4`）**，拒绝公网 IP 与 IPv6 连接。

## 功能

- **总览与状态**：FreeSWITCH 运行时长/版本、系统服务健康（`freeswitch` / `cf-ddns` / `natmap-sip4`）、TLS 证书剩余天数、SIP Profiles（含 `rescan`）、在线注册终端（含 `p2pmux` 端口、Ping 延迟、一键踢下线）、活跃通话（一键挂断）。
- **现代 SIP-TLS 认证桥接（`v0.2.0`）**：分机改存 **`a1-hash`**（不落明文密码）；内置 **Argon2id** 登录密码 + 可选 **TOTP 2FA** 存储（`/var/lib/fs-admin/portal-users.json`，`0600`），通过 Unix Socket `/run/fs-admin/auth.sock` 与 FreeSWITCH `0004` 补丁联动，直接复用现有 SIP-TLS / SRV 双栈信道完成登录自动换发 256-bit 随机 SIP 密钥、自助改密、轮换密钥踢旧设备与 2FA 绑定。
- **跨服互通（Gateway + 联邦）**：表单化管理 `sip_profiles/internal/*.xml` 与 `internal-ipv6/*.xml` TLS 网关（支持自动联动出入站拨号路由与跨服 `P2PMux`），以及 **Federation（联邦）** 对端域名出站/入站白名单；保存后自动维护托管 XML（`dialplan/fs_admin_outbound/00_fs_admin_cross_server.xml`、`dialplan/from_peer_trunk.xml`、`dialplan/public/00_fs_admin_federation.xml`）并热执行 `reloadxml` / `rescan`。
- **XML 配置编辑**：安全白名单内编辑 `vars.xml`、`autoload_configs/acl.conf.xml`、`dialplan/`、`sip_profiles/`；保存前自动校验 XML 语法，自动备份并支持一键回滚。
- **日志与控制台**：读取 `freeswitch.log` 尾部并高亮/过滤、开关 `siptrace`、安全执行 `fs_cli` 诊断命令（拦截 `shutdown`/`crash`）。

## 安装 Debian 包（推荐）

从 [GitHub Releases](../../releases) 下载最新 `fs-admin_<version>_arm64.deb` 后执行：

```bash
sudo apt install ./fs-admin_0.2.0-1_arm64.deb
```

安装后默认自动注册并启动 `fs-admin.service`，内网浏览器访问 `http://<服务器内网IPv4>:8132`（例如 `http://192.168.1.10:8132`）。

首次安装若未设置 `FS_ADMIN_TOKEN`，会自动生成 24 位随机强密码写入 `/etc/default/fs-admin`（权限 `0600`，仅 `root` 可读），可通过以下命令查看或修改：

```bash
sudo grep ^FS_ADMIN_TOKEN= /etc/default/fs-admin
sudo nano /etc/default/fs-admin
sudo systemctl restart fs-admin
```

启用密码后，连续输错密码 5 次（5 分钟窗口内）会自动冷却 60 秒以防爆破。

## 启动参数 / 环境变量

| 参数 / 环境变量 | 默认值 | 说明 |
|---|---|---|
| `-listen` / `FS_ADMIN_LISTEN` | 自动探测 | 显式监听地址（如 `192.168.1.10:8132`），留空则自动探测 `-iface` 上的私有 IPv4，绝不绑定 `0.0.0.0` 或 IPv6 |
| `-iface` / `FS_ADMIN_IFACE` | `eth0` | 自动探测私有 IPv4 的网卡 |
| `-port` / `FS_ADMIN_PORT` | `8132` | 自动探测模式下的端口 |
| `-fs-conf` / `FS_ADMIN_CONF` | `/usr/local/freeswitch/etc/freeswitch` | FreeSWITCH 配置目录 |
| `-fs-cli` / `FS_ADMIN_CLI` | `/usr/local/freeswitch/bin/fs_cli` | `fs_cli` 路径 |
| `-fs-log` / `FS_ADMIN_LOG` | `/usr/local/freeswitch/var/log/freeswitch/freeswitch.log` | 日志路径 |
| `-token` / `FS_ADMIN_TOKEN` | 空 | 可选访问令牌（启用后 `/api/*` 校验 `X-Admin-Token` 或 `Bearer`） |
| `-allow-any-ip` | `false` | 默认拒绝非 RFC1918/回环 IPv4 来源请求 |

## 本地编译与打包

```bash
# 仅编译二进制 (arm64 + amd64)
bash build.sh

# 打包 Debian .deb（默认 0.2.0-1 arm64）
bash scripts/build-deb.sh 0.2.0-1 arm64
```
