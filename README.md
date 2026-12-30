<p align="center"><img src="assets/tidal-256.png" width="128" alt="Tidal"></p>

# Tidal

私有代理协议：anytls 思路（认证 + 可下发的 padding scheme）+ QUIC 主通道（TCP 走流，UDP 走 DATAGRAM + 随机线性码 FEC）+ TCP/TLS/smux 备用通道（自动切换、自动切回）。

- QUIC 被封或 UDP 不通 → 自动退到 TCP + TLS 1.3（uTLS 模拟 Chrome 指纹），之后每 5 分钟后台探测 QUIC，通了自动切回
- UDP 转发带 RLNC 前向纠错，可按实测丢包率自适应冗余（10%–100%）
- 抗主动探测：认证失败的连接原样转给回落网站（`-fallback`）
- 内置 Let's Encrypt 自动证书（`-acme 域名`），无域名时用自签证书 + 证书指纹锁定（`pin`）

规范见 [DESIGN.md](DESIGN.md)，交接与后续工作见 [HANDOFF.md](HANDOFF.md)。

## 一键管理脚本（推荐）

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/qaz69s/bash/tidal/tidal.sh)
```

中文菜单：安装 / 卸载 / 启停 / 修改配置 / 分享链接 / 日志 / 更新内核，装好后输入 `tidal` 再次打开。

## 非交互安装（Linux + systemd）

```bash
# 有域名（域名先解析到服务器，TCP/UDP 443 放行）
bash <(curl -fsSL https://raw.githubusercontent.com/qaz69s/Tidal/main/scripts/install.sh) --domain vpn.example.com

# 没有域名：自签证书，客户端用 pin 校验
bash <(curl -fsSL https://raw.githubusercontent.com/qaz69s/Tidal/main/scripts/install.sh)

# 卸载
bash <(curl -fsSL https://raw.githubusercontent.com/qaz69s/Tidal/main/scripts/install.sh) --uninstall
```

脚本会下载最新 Release、生成密码、写 systemd 服务、调大 UDP 缓冲，最后打印客户端用的 `tidal://` 链接。可选：`--port`、`--password`、`--email`、`--fallback 127.0.0.1:80`、`--version v0.6.0`。

## 客户端

```bash
tidal-client -server 'tidal://密码@vpn.example.com:443' -socks 127.0.0.1:1080
tidal-client -server 'tidal://密码@1.2.3.4:443?sni=tidal.local&pin=<sha256>' -socks 127.0.0.1:1080
```

常用参数：`-mode auto|quic|tcp`、`-fingerprint chrome|firefox|safari|go`、`-fec-adaptive`、`-fec-k 10 -fec-repair 30`。

## 服务端手动运行

```bash
tidal-server -listen :443 -password-file /etc/tidal/password -acme vpn.example.com
tidal-server -listen :443 -password PW -cert fullchain.pem -key privkey.pem -fallback 127.0.0.1:80
tidal-server -listen :443 -password PW -selfsigned tidal.local      # 日志里打印 pin
```

## 构建

```bash
go build ./cmd/...      # Go 1.24+，无 cgo
go test ./...
```

推送 `v*` 标签后 GitHub Actions 会构建 Linux / macOS / Windows / FreeBSD / Android 的二进制并发布 Release。
