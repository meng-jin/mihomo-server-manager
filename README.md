# Mihomo Server Manager

Debian 12/13 上的 Mihomo 服务端一键交互管理脚本。

支持协议：

- SOCKS5（可选 TLS）
- Shadowsocks（2022 / AEAD）
- AnyTLS（必须 TLS）
- Mieru（TCP / UDP）
- Snell（v1 - v6）

TLS 支持：

- `acme.sh` + Let's Encrypt 申请证书（standalone / webroot，自动续期）
- 自签证书（ECDSA P-256，10 年有效期）

## 安装使用

以 `root` 身份在 Debian 12/13 VPS 上执行：

```bash
curl -fsSL https://raw.githubusercontent.com/meng-jin/mihomo-server-manager/main/install.sh | bash
```

首次运行会自动安装基础依赖和 Mihomo 最新版。

也可以下载后运行：

```bash
curl -fsSL https://raw.githubusercontent.com/meng-jin/mihomo-server-manager/main/mihomo-manager.sh \
  -o /usr/local/sbin/mihomo-manager

chmod +x /usr/local/sbin/mihomo-manager
mihomo-manager
```

如果 GitHub 下载较慢，可以设置镜像前缀：

```bash
MIHOMO_MIRROR=https://你的镜像前缀/ mihomo-manager
```

也可以指定版本或架构：

```bash
MIHOMO_VERSION=v1.19.35 mihomo-manager
MIHOMO_ARCH=amd64-compatible mihomo-manager
```

## 功能

- 一键安装 / 更新 Mihomo
- 自动创建 `mihomo` 系统用户和 systemd 服务
- 交互式添加、查看、修改、删除协议配置
- 查看服务状态、日志、实时日志
- 启动、停止、重启服务
- ACME / 自签证书管理
- 导出协议链接和 Mihomo `proxies` 配置
- 完整卸载

## 文件位置

- 主配置：`/etc/mihomo/config.yaml`
- 管理状态：`/etc/mihomo/manager.json`
- 证书目录：`/etc/mihomo/certs`
- 导出目录：`/etc/mihomo/export`
- 二进制：`/usr/local/bin/mihomo`
- systemd 服务：`/etc/systemd/system/mihomo.service`

## 导出说明

导出目录 `/etc/mihomo/export` 包含：

- `links.txt`：明文协议链接
- `subscription.b64`：Base64 订阅内容
- `mihomo-proxies.yaml`：Mihomo/Clash 格式的 `proxies` 片段
- `README.txt`：导出说明

Base64 订阅支持 SOCKS、Shadowsocks、AnyTLS、Mieru（Mihomo 使用 `mierus://`）。

Snell 没有通用 URI 分享格式；SOCKS TLS 也无法用普通 `socks://` 链接完整表达，请使用 `mihomo-proxies.yaml`。

## 注意事项

- 需要 root 权限。
- 目标系统为 Debian 12/13，使用 systemd。
- ACME 申请需要域名已解析到 VPS，并放行 80 端口。
- 脚本不会自动修改防火墙规则。
- 自签证书客户端需要开启 `skip-cert-verify` / `insecure`。
- 导出的链接和配置文件包含明文凭据，请勿公开分享。

## 参考

- Mihomo 文档：https://wiki.metacubex.one
- Mihomo Listeners：https://wiki.metacubex.one/config/inbound/listeners/
