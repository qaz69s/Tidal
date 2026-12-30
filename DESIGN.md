# Tidal 私有协议开发书 (v0.6)

Tidal = anytls 思路 + QUIC 传输 + 随机线性码 FEC 的私有代理协议。Go 实现，依赖 quic-go。

## 1. 目标与非目标

目标
- TCP 代理：每个 TCP 连接 = 一条 QUIC 双向流，无队头阻塞。
- UDP 代理：走 QUIC DATAGRAM (RFC 9221)，丢包不阻塞后续包。
- UDP 丢包恢复：GF(2^8) 随机线性码 (RLNC) FEC，源包零延迟直发，修复包补发。
- 大 UDP 包分片重组（超过 datagram 上限）。
- 认证：HMAC + 时间戳 + nonce 防重放。
- 流量形态：沿用 anytls 的 padding scheme（前 N 次写入按区间填充）；datagram 按 64 字节桶填充。
- 入站：SOCKS5（CONNECT + UDP ASSOCIATE）。出站：直连。

非目标 (v0.1)
- 不做 Chrome HTTP/3 指纹伪装（quic-go 指纹≠浏览器，见 §9 后续工作）。
- 不做认证失败时回落真实网站（§9）。
- 不做路由、TUN。

## 2. 传输层

- QUIC v1, TLS 1.3, ALPN = `h3`（外观上像 HTTP/3）。
- `EnableDatagrams = true`，KeepAlive 15s，MaxIdleTimeout 60s。
- 客户端一条 QUIC 连接复用所有请求；断开后懒重连。

## 3. 认证（连接级，一次）

客户端连接建立后打开第 1 条双向流（认证流），发送：

```
AuthReq  = ts(8B, unix 秒, BE) | nonce(16B) | mac(32B) | padLen(2B) | pad(padLen)
mac      = HMAC-SHA256(key = SHA256(password), msg = "AQ-AUTH-v1" | ts | nonce)   # label 沿用原代号 AQ，保持兼容
```

服务端校验：|now-ts| ≤ 120s；nonce 不在重放缓存（缓存 TTL 300s）；mac 常量时间比较。
成功回 `0x00 | padLen(2B) | pad` 并关闭认证流，失败：随机延迟 0.5–1.5s 后以 QUIC 应用错误码 0x100 (H3_NO_ERROR) 关闭连接。
认证通过前服务端不接受其它流与 datagram（其它流挂起等待认证结果，超时 10s 关闭）。

## 4. TCP 代理流

客户端每个请求开一条新双向流：

```
StreamReq  = cmd(1B) | Addr | padLen(2B) | pad
cmd: 0x01 CONNECT, 0x02 UDP_ASSOC
Addr       = atyp(1B) | addr | port(2B BE)    // SOCKS5 格式: 0x01 IPv4(4B) / 0x03 域名(1B len+name) / 0x04 IPv6(16B)
StreamResp = status(1B) | padLen(2B) | pad     // 0x00 成功, 0x01 失败
```

v0.9.1 起客户端发完 StreamReq 不等 StreamResp，直接接着发数据帧（乐观连接，省一个 RTT）；服务端照旧先连目标、回 StreamResp，再读后面的帧，所以对任何版本服务端都成立。客户端在读第一个数据前消费 StreamResp，失败则整条流报错。UDP_ASSOC 仍等回复（需要关联 ID）。

之后双向数据都用帧封装（为了能插入填充）：

```
Frame = type(1B) | len(2B BE) | body(len)
type: 0x00 DATA, 0x01 PAD(接收方丢弃), 0x02 END(v0.2 新增：写方向结束 = 半关闭，len=0)
```

### 4.1 Padding scheme（与 anytls 同语法）

```
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000
```

第 i 次写（i < stop）按第 i 行处理：每个区间 `a-b` 产出一个目标长度在 [a,b] 的记录；用户数据不足则用 PAD 帧补足，数据多余则照发。`c` = check：若用户数据已写完，则后续区间不再产生。i ≥ stop 后直接 DATA 帧、不填充。v0.1：两端各自配置，必须相同（默认值见上）；服务端下发见 §9。

## 5. UDP 关联

客户端开一条流发：

```
cmd=0x02 | Addr(0.0.0.0:0) | padLen(2B) | pad | kMax(1B) | repairPct(1B) | flushMs(1B)
服务端回: status(1B) | padLen(2B) | pad | assocID(4B BE)
```
两个方向使用同一 FEC 参数（客户端决定）。

该流保持打开作为关联的生命周期，任一端关闭流即释放关联。服务端为每个关联开一个 UDP socket。

## 6. Datagram 格式与 FEC

### 6.1 内层 UDP 包与分片

```
Inner = Addr | payload                         // 客户端→服务端: 目标地址; 服务端→客户端: 来源地址
Symbol = len(2B) | fragID(2B) | fragIdx(1B) | fragCnt(1B) | data(len-4)
```
`len` 为 len 之后的字节数（含 4 字节分片头）。Inner 超过单个 symbol 容量时切成 fragCnt 片（≤ 8，最大约 8KB）。

### 6.2 外层 datagram

```
DG = type(1B) | assocID(4B) | blockID(4B) | idx(1B) | k(1B) | body
type 0x10 SOURCE: body = Symbol | 任意填充     (k=0，块尚未关闭)
type 0x11 REPAIR: body = 编码后的 symbol (长度 = 该块最长 symbol 长度 L)   k = 块内源符号数
```

### 6.3 RLNC 编码

- 发送端把连续源符号放进当前块，块满 kMax 或距块首个符号 flushMs 后关闭。
- 关闭时 k = 块内源符号数，r = ceil(k*repairPct/100)（repairPct=0 则不发修复包）。
- 源符号按 `2 + len` 截断后零填充到 L。修复符号 j (idx = k+j)：`R_j = Σ c_{j,i}·S_i`，GF(2^8)，本原多项式 0x11D。
- 系数：按 blockID 种子打乱 0..255 得排列 perm，`x_j = perm[128+j]`, `y_i = perm[i]`, `c_{j,i} = 1/(x_j ⊕ y_i)`（随机化 Cauchy 矩阵）。任意方子阵可逆 ⇒ MDS：收到任意 k 个符号必可解码。两端确定性一致，不上线传输。限制 k ≤ 128, r ≤ 128。
- 源包到达立刻交付（零延迟）；修复包到达后若 (收到源数 + 修复数) ≥ k，则高斯消元恢复缺失源并补交付。
- 接收端每关联保留最近 64 个块的状态，超窗/超时 2s 丢弃。按 (blockID, idx) 去重。

### 6.4 Datagram 填充

SOURCE 包在 body 末尾补随机字节，使整个 DG 长度对齐到 64 字节桶，不超过连接当前最大 datagram 长度。接收端以 Symbol.len 截断。

## 6.5 TCP 备用通道 (v0.2)

用于 UDP 被封/限速的网络。服务端默认在与 QUIC 相同的端口号上同时监听 TCP。

```
TCP → TLS 1.3 (服务端只选 http/1.1；客户端用 uTLS 模拟 Chrome/Firefox/Safari ClientHello) → AuthReq / AuthResp（与 §3 相同格式，直接写在 TLS 上）
    → smux v2 会话（KeepAlive 15s / 超时 60s）
    → 每个 smux 流 = 一个 StreamReq，与 §4/§5 格式完全相同
```
- TCP 代理：同 §4，数据阶段的半关闭用 END 帧表达（smux 没有原生半关闭）。QUIC 下也统一发送 END 帧。
- UDP 关联：同 §5 的请求/响应（FEC 参数照发但忽略），之后包在流内传输：`len(2B BE) | Inner`，双向。**无 FEC**（TCP 已可靠），会有队头阻塞。
- 客户端模式：`auto`（默认，先 QUIC，握手超时 4s 或失败后切 TCP；之后每 5 分钟在后台探测 QUIC，成功则新请求切回 QUIC，旧 TCP 会话在最后一个流结束后关闭；认证失败不回落）、`quic`、`tcp`。

## 6.6 抗主动探测与服务端限制 (v0.3)
- AuthReq 首字节恒为 0x00（大端时间戳）。TCP 通道收到的首字节不是 0x00 → 立即回落；HMAC/时间/重放校验失败 → 回落。回落 = 把已读字节原样转发给 `-fallback` 指定的 HTTP/1.1 站点，之后双向转发，探测者看到的是一个普通 HTTPS 网站。未配置 fallback 时保持旧行为（随机延迟后关闭）。
- VerifyAuth 先校验 56 字节定长部分，再读 padding，非 Tidal 客户端不会被多读字节。
- 服务端 ALPN 只提供 http/1.1，保证回落站点（普通 HTTP/1.1 服务）对浏览器的回应一致。
- 每连接 UDP 关联上限 `-max-assoc`（默认 64），超出返回 StatusFail。
- UDP 关联空闲超时 `-udp-idle`（默认 2 分钟，双向任何流量都会刷新）。
- FEC 参数已在 FECConfig.Normalize 中限制在 k≤128、repair≤100%、flush 1–255ms。
- QUIC 通道认证失败仍为延迟后关闭（回落到真实 HTTP/3 站点留待后续）。

## 6.7 自适应 FEC (v0.4)
- 协商：UDP_ASSOC 的 FEC 配置第 2 字节（RepairPct）最高位 0x80 = Adaptive，低 7 位为起始冗余百分比。v0.3 对端会把它当成 >100 夹到 100%（仍能工作，但带宽翻倍），所以客户端默认关闭，需 `-fec-adaptive` 且服务端 ≥ v0.4。
- 新 DATAGRAM 类型 REPORT 0x12：`type(1)|assocID(4)|bid,idx,k 占位(6)|rxTotal(4)`，填充到 64 字节。每一端前 5 次每 100 ms、之后每 500 ms（有新收包时）报告本关联累计收到的有效 SOURCE+REPAIR 数。
- 发送端：loss = 1 − ΔrxTotal/ΔtxTotal（区间内发送 ≥ 20 个才计算；第一个有效估计直接采用），EWMA 上升 α=0.5、下降 α=0.3。每块修复数 r = k·p + 2√(k·p·(1−p)) + 1，换算成百分比后夹在 [MinPct=10, MaxPct=100]。两个方向各自独立调整。
- 只影响 QUIC 通道；TCP 通道的 UDP 不走 FEC。

## 6.8 服务端下发 PaddingScheme (v0.5)
- 服务端认证成功的回复本来是 `status(1)|padLen(2)|随机填充`。v0.5 把填充体改为 `"TPS1"(4)|schemeLen(2)|scheme 文本|随机 16–128 字节`。
- 新客户端读到 TPS1 就解析并替换自己的 scheme（解析失败则忽略、保留旧的）；旧客户端照常当随机填充跳过，所以完全兼容。
- 每次认证（每条 QUIC/TCP 连接）都会下发，客户端的 `-padding` 只是首次连接前的初始值。scheme 文本上限 4096 字节、stop ≤ 256。
- 下行：服务端在每个 TCP 代理流上同样按 scheme 写 DATA/PAD 帧，所以上下行前若干包都有填充（anytls 只处理上行）。

## 6.9 证书与部署 (v0.6，不改线上格式)
- `-acme 域名`：golang.org/x/crypto/acme/autocert，TLS-ALPN-01 挑战走 TCP 监听（服务端 TCP 通道的 ALPN 在 http/1.1 之外额外接受 `acme-tls/1`），不需要 80 端口；证书缓存在 `-data-dir/acme`，自动续期。QUIC 与 TCP 通道共用同一证书。
- `-selfsigned 名称`：自签证书存放在 `-data-dir`，重启后不变；日志打印证书 SHA-256（pin）。
- 客户端 `-pin <sha256>`：只接受该证书（替代 CA 校验，QUIC、TCP/uTLS 两条路都生效）。
- 客户端链接：`tidal://密码@主机:端口?sni=名称&pin=十六进制`。
- `-password-file`：从文件读密码，避免出现在进程列表里。
- `scripts/install.sh`：一键安装（下载 Release、systemd、sysctl UDP 缓冲、打印 tidal:// 链接）。
- `.github/workflows/build.yml`：push/PR 跑 vet+test（proto/fec 再跑 -race），打 v* 标签发布 10 个平台的二进制和 SHA256SUMS。

## 6.10 拥塞控制 (v0.7)
- 每端只决定自己发送方向：服务端 `-cc`（下行），客户端 `-cc`（上行）。
- `bbr`（默认）：按测得的瓶颈带宽和最小 RTT 发送，随机丢包不降速。`cubic`：quic-go 原生。`brutal:Mbps`：固定速率，按 ACK 率补偿丢包，适合已知带宽、丢包严重的线路，设太高会挤占他人。
- 实现来自 Hysteria v2.6.0（MIT），需要可替换拥塞控制的 quic-go fork（olicesx/quic-go）。

## 6.11 包级 FEC (v0.8，pktfec)
- 位置：quic-go 的 UDP socket 之下（实现 net.PacketConn），所以 QUIC 的流、datagram、ACK 都受保护；丢的包在 QUIC 判定丢失前就被重建，不重传、不多等一个 RTT，BBR 也看不到丢包。
- 线上：QUIC 包一字节不改。控制包 = `0x40|rand6` + nonce(12) + tag(8, AES_k2(nonce)[:8]) + AES-GCM(k1, nonce, 明文)；k1/k2 由密码派生（"tidal-pktfec-v1"）。明文类型：1 修复 `blockID(4) k(1) j(1) crc32c×k 符号`；2 清单（同头无符号）；3 回报 `expected(4) missing(4)`。
- 符号 = 2 字节长度 + QUIC 包，按块内最长补零；Cauchy 系数沿用 fec 包（MDS）。
- 接收方记住最近 1024 个/600ms 内的包（按 CRC 索引）；修复包到达时找出缺失成员，够数即解出，CRC 校验后交给 QUIC。
- 自适应：接收方每 250ms 回报"块成员数 / 缺失数"，发送方 EWMA 后取 1.5×丢包+1%（0 丢包时 0，上限 50%）。
- 协商：客户端（Initiator）先发回报；服务端只对发过回报的对端回报、发修复。旧版两端都不会收到额外的包。
- 开启时 InitialPacketSize 1280、关闭 PMTUD：1280+2+7+128+37+28 < 1500。

## 6.12 版本握手与服务端下发客户端参数 (v0.9)
目标：调优只改服务端，客户端不用跟着升级。两个记录都放在已有的填充块里，不认识的一方当随机填充跳过，所以新旧两端任意组合都互通（已测 v0.8.1/v0.8.3 ↔ v0.9）。
- 客户端 → 服务端：AuthReq 的填充体改为 `"TCH1"(4)|len(2)|hello|随机 16–128 字节`，hello = `caps=params;v=0.9.0`。服务端在 HMAC 校验通过后才读填充，旧服务端直接 SkipPad。
- 服务端 → 客户端：认证成功回复的填充体改为 `"TPS1"|len|scheme|["TSP1"(4)|len(2)|params]|随机`。旧客户端只解析 TPS1，后面当填充。
- params / hello 都是 `key=value;...`，长度 ≤4096。**客户端忽略不认识的键**，所以服务端以后加键不需要客户端升级；服务端启动时严格校验（拼错直接报错）。
- 已定义的键（服务端 `-client-params`）：`cc=bbr|cubic|brutal:MBPS`（客户端上行拥塞控制，客户端自己显式设了 -cc/链接 cc 则以客户端为准）、`fec.k`(1–64)、`fec.flush`(ms, 1–100)、`fec.min`/`fec.max`(%)、`fec.floor`(丢包 %，不超过它就不发修复)。pktfec 的块头自带 k，改 k 不影响对端解码。
- 生效时机：每次认证后立即作用于当前 QUIC 连接（SetCongestionControl 有锁；pktfec.Tune 加锁并重算比例），并记住，重连时新建的 pktfec 先用上次的值。TCP 通道只记录。
- 服务端自身：`-fec-floor`（默认 0.1，即 v0.8 行为）。`Server.ClientVersions()` 按 hello 统计客户端版本，以后加需要两端配合的新特性时用 caps 判断，只对支持的客户端开启。
- 仍然需要升级客户端的：客户端本地的 CPU 优化（如 v0.8.3 的 SIMD 只在客户端编码/解码时生效）以及改变线上格式的新特性。

## 7. 代码结构

```
tidal/
  DESIGN.md
  fec/        gf256.go rlnc.go (Encoder/Decoder) *_test.go
  proto/      addr.go auth.go frame.go padding.go datagram.go *_test.go
  tunnel/     server.go client.go udp.go socks5.go
  cmd/tidal-server  cmd/tidal-client
  e2e_test.go  (自签证书, TCP echo / UDP echo / 注入丢包)
```

## 8. 测试计划

| 层 | 测试 |
|---|---|
| fec | GF 乘逆正确性；任意丢失 ≤ r 个符号可恢复；变长符号；随机丢包 10 万次统计 |
| proto | Addr 编解码；Auth 正确/过期/重放/错误密码；Frame + padding 往返；Symbol 分片重组 |
| e2e | SOCKS5 CONNECT 回显 1MB；UDP 回显小包；UDP 4000B 大包分片；20% 随机丢包下 UDP 交付率显著高于无 FEC；错误密码被拒 |

## 9. 后续工作（交给后续开发）

1. 认证失败回落：服务端内嵌真实 HTTP/3 站点（quic-go/http3），未认证连接交给它处理。
3. 指纹：考虑 uQUIC (refraction-networking/uquic) 模拟 Chrome QUIC Initial。
3. Padding scheme 由服务端在认证响应中下发并可热更新（anytls 的 md5 协商方式）。
4. 自适应 FEC：根据接收端回报的丢包率调整 repairPct（新增 type 0x12 FEEDBACK datagram）。
5. 拥塞控制：替换为 BBR / 可配置 brutal 发送（quic-go 需 fork）。
6. 连接池/多连接、0-RTT、连接迁移。
7. sing-box / mihomo 出入站适配。
