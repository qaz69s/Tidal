# Tidal 交接文档（给后续开发者 / AI）

当前版本：v0.9.2（协议正式命名 Tidal；原代号 AQ）
- v0.9.2：修服务端崩溃：pktfec 发送端在一个块中途 FEC 比例从 0 升起（丢包回报或 Tune）时按 len(crcs) 索引 srcBuf 越界 panic（v0.8.2 起），整个进程退出、所有连接断开。改按 len(src) 索引，该块发 manifest。回归测试 TestPctRisesMidBlock。
- v0.9.1：客户端乐观 CONNECT：DialTCP 发出 StreamReq 后不等 StreamResp 就返回，首包数据紧跟请求发出，新连接少一个 RTT（本机 UDP 加 100ms RTT 中继实测首字节 206→104 ms）；目标拒绝时由第一次 Read 报错（SOCKS 侧表现为连接成功后立刻断开）。只改客户端，线上格式不变，旧服务端照常工作（实测 v0.8.1/v0.8.3 服务端）。ClientConfig.WaitConnect 恢复旧行为。UDP 关联仍等回复。
- v0.9.0：版本握手 + 服务端下发客户端参数（DESIGN 6.12）。客户端在认证填充里带 TCH1 hello（版本、能力），服务端在回复填充里带 TSP1 params；新旧任意组合互通（本机实测 v0.8.1/v0.8.3 客户端 ↔ v0.9 服务端、v0.9 客户端 ↔ v0.8.1/v0.8.3 服务端，QUIC/TCP 均 200）。服务端新参数 -client-params "cc=brutal:100;fec.floor=0.5" 与 -fec-floor（默认 0.1）。默认什么都不下发，行为与 v0.8.3 相同。pktfec 加 Options.LossFloor、Conn.Tune/Options。v0.9 客户端（含 dae）以后的调优只需改服务端。
- v0.8.3：fec 的 GF(2^8) 乘加改 SIMD（amd64 AVX2/SSSE3 PSHUFB，arm64 NEON TBL，x/sys/cpu 检测，noasm/其他架构纯 Go），结果逐字节一致。CI 测试在 x86 与 arm 两种 runner 上跑，并跑 noasm 与 386。
- v0.8.1：模块路径改为 github.com/qaz69s/Tidal（可被引用）；ClientConfig 增加 ListenPacket / DialTCPConn 钩子（嵌入方提供带 mark 的 socket）；tunnel.ParseLink / Link.ClientConfig；TCPStream 有读写超时。
- dae 原生支持：qaz69s/dae 分支 `tidal`（基于 `tsubasa` 分支，Go 1.27.5，公共的 olicesx/outbound），代码在 component/outbound/tidal（dialer.go、link.go、tidal_test.go、README.md），在 component/outbound/outbound.go 注册；CI `Build (tidal)` 两个架构构建成功（run 52660022282）。socket 走 dae 的 next dialer（MagicNetwork 的 mark），每个 mark 一个 tunnel.Client。main 分支依赖私有的 qaz69s/outbound，CI 本来就拉不到，所以 main 上的提交已回滚；qaz69s/outbound 的 main 上也留有一份同样的 protocol/tidal + dialer/tidal（f73e4af）。
- v0.8.0：包级 FEC（pktfec 包），做在 quic-go 下面的 UDP socket 上，保护所有 QUIC 包（流也包括）。QUIC 包原样上线；每 K=32 个包或 3ms 发修复包（Cauchy RLNC，成员用 CRC-32C 标识），修复/清单/回报包伪装成 QUIC 短包头（01xxxxxx），AES-GCM 加密，带 8 字节 AES 标签快速识别。比例按对端回报的丢包率自适应：1.5×丢包+1 个百分点，上限 50%，无丢包时只发成员清单（用于测丢包）。协商：客户端先发回报，服务端收到才回报并开始发修复；旧客户端不受影响。客户端 -pkt-fec（默认开），服务端 -no-pkt-fec 关闭。开启时 QUIC 包长 1280、关闭 PMTUD，保证修复包 <1500。代价：服务端 socket 被包装后失去 GSO/recvmmsg（本机回环吞吐约降 1/3）。
  netem 对比（100 Mbit/s、120 ms、双向随机丢包，bbr → bbr+fec）：0% 58.0→56.1；1% 52.9→52.2；5% 41.3→49.0 Mbit/s，64KB 响应 p90 402→270 ms；10% 39.2→44.8 Mbit/s，p50 371→247 ms。单元测试 pktfec_test.go：固定 30% 时 1%/5% 丢包全部恢复，10% 剩 14/5000。
  真机实测（2026-12-30，沙箱→用户 VPS，RTT≈165ms，VPS 出口用 tc netem 对测试端口单向加丢包，下载 100MB，Mbit/s）：
  0%：cubic 141.6 / cubic+fec 178.6 / bbr 161.4 / bbr+fec 153.8 / brutal:200 144.2 / brutal:200+fec 141.1
  5%：cubic 2.3 / cubic+fec 4.9 / bbr 99.5 / bbr+fec 105.5 / brutal 99.1 / brutal+fec 114.5；HTTPS 小请求 p50 无 FEC ~700ms、有 FEC ~530ms
  10%：cubic 0.3 / cubic+fec 0.5 / bbr 71.8 / bbr+fec 86.8 / brutal 79.6 / brutal+fec 98.7
  netem（本地）brutal:95 / +fec：0% 92.9/92.9，1% 84.7/85.2，5% 73.6/77.2（64KB p90 487→248ms），10% 56.4/56.7（p50 367→247ms）。
  测试脚本 /root/setloss.sh 在 VPS 上（setloss.sh 0 恢复 fq）。VPS 上还跑着用户自己的 tsubasa-tun。
  已知不足：netem 的 drop-tail 队列丢包是突发的，K=32 的块覆盖不了，下行"看见丢失"的包只恢复约 60–90%；可以考虑交织或更长的块。
- v0.7.0：quic-go 换成 dae 用的 github.com/olicesx/quic-go@62d80bbebb5b（GSO、可替换拥塞控制），Go 1.24。移植 Hysteria app/v2.6.0 的 BBR 与 Brutal（MIT，tidal/internal/congestion，附 LICENSE-hysteria.md）。服务端 -cc 管下行、客户端 -cc 管上行：bbr（默认）| cubic | brutal:Mbps。不改线上格式。
  本地 netem 对比（tunnel/netem_test.go，TIDAL_PERF=1；100 Mbit/s、RTT 120 ms、双向随机丢包、60 ms drop-tail 队列，下载 24 MB）：0% cubic 78.0 / bbr 61.3；1% cubic 1.6 / bbr 53.6；5% cubic 0.7 / bbr 48.6；10% cubic 0.4 / bbr 47.5 Mbit/s。
- v0.6.1：smux 单流窗口 2MB→8MB、会话 16MB→32MB（165ms RTT 实测 TCP 通道 6.1→10.6–11.8 MB/s，等于该链路直连 TCP 上限）；两端加 -pprof 调试端口；测试里 :0 端口 TCP 撞车时自动换端口重试。
- 远程实测（沙箱→用户 VPS 91.132.145.196，Debian 12，1 vCPU/960MB，RTT≈165ms，VPS 直连下载 93 MB/s，沙箱直连 VPS TCP 10.9 MB/s）：QUIC 下载 19–23 MB/s（服务端约 35% 单核），TCP 通道 6.1 MB/s（v0.6.1 客户端 10.6–11.8），上传 QUIC 11.1 MB/s / TCP 5.0 MB/s；HTTPS 小请求首字节约 0.52s；DNS over SOCKS UDP 500/2000 次全部应答，中位 RTT 168–179ms（FEC 关/30%/自适应差别不大，链路无丢包）；服务端 RSS 25.9 MB。
- 泄漏压测（本地，32 并发 300s：5.59 万次短连接、1.02 万次中途断开的 10MB 下载、3099 次完整 10MB 下载、3.28 万次 UDP 关联，QUIC+TCP 两个客户端同时）：goroutine 负载中稳定在服务端 107–119、QUIC 客户端 82–106；停止后 15s 回到 19/10/8 并在 120s 内保持不变（基线 9/4/4，多出的是常驻连接本身）；HeapInuse 3–5 MB；RSS 峰值 23 MB、空闲 17 MB 不增长。TCP 错误 0，UDP 关联 41 次（0.12%）回包不足 18/20（本机回环突发丢包）。脚本见 test/soak/（soak.py、run.sh），可照此复跑。
- 仓库：https://github.com/qaz69s/Tidal 。v0.6.0 Release 由 Actions 构建（test 任务在 ubuntu amd64 上跑 vet + 全部测试 + proto/fec -race，全部通过；10 个平台包 + SHA256SUMS）。
- Release 二进制实测（linux-arm64，本机回环）：-version 输出 v0.6.0；SHA256 校验通过；tidal:// + pin 下载 200 MB：QUIC 269 MB/s、TCP 通道 675 MB/s；auto 模式 QUIC 端口不通时 4 秒后切 TCP，下载成功；UDP 500B×2000 QUIC/TCP 均 2000/2000，自适应 FEC 1200B×2000 全到，3000B 分片 500/500；错误密码被拒；curl 直连端口得到回落站点 200。
- v0.6：内置 ACME（-acme，TLS-ALPN-01，已对 Let's Encrypt staging 实测到 CA 正确响应）、自签证书持久化 + pin、tidal:// 链接、-password-file、-version、一键安装脚本、GitHub Actions、图标 assets/。冒烟：pin 重启不变、QUIC/TCP 用 tidal:// + pin 取页 200、错误 pin 被拒。
- v0.5：服务端在认证回复的填充里下发 PaddingScheme（"TPS1" 标记，旧客户端兼容）；自适应 FEC 前 5 次报告间隔 100 ms。测试：TestSchemePush（往返、旧客户端可跳过、普通填充无 scheme、超大 stop 拒绝）、TestPaddingSchemePush（QUIC/TCP 都在首次连接后换成服务端 scheme）；e2e 10% 双向丢包自适应 0.974→0.992；20% 丢包固定 30% 0.915 vs 自适应 0.990。
- 改名只改了模块名（module tidal）、二进制（tidal-server / tidal-client）、日志前缀和文档；认证 label 仍是 `AQ-AUTH-v1`，线上格式与 AQ v0.4 完全一致，可以互通。
- v0.4：自适应 FEC（REPORT 0x12，配置字节高位 0x80，客户端 -fec-adaptive，默认关）。测试 proto/adaptive_test.go：公式、配置往返、单向 15% 丢包时只有该方向升到 ~48%、恢复后回落到 10%、20% 丢包下固定 30% 0.935 vs 自适应 0.979；e2e 10% 双向丢包自适应 0.974（前 0.5 秒还在 30% 起步）。
- v0.4 压测（loopback）：TCP 单流 QUIC 484 MB/s、TCP 通道 1016 MB/s；FEC 编码 396 MB/s、3/10 解码 513 MB/s；UDP 会话 noFEC 2093 MB/s、FEC30 334 MB/s。

v0.3（线上格式与 v0.2 兼容；只是服务端行为和客户端指纹变化）
- v0.3：TCP 通道回落网站（-fallback）、首字节快速识别、uTLS 指纹（-fingerprint chrome|firefox|safari|go）、UDP 空闲超时、每连接关联上限、TCP 回落期间后台探测 QUIC 并自动切回（TestSwitchBackToQUIC 用 udpGate 模拟 UDP 先封后通）。测试 v03_test.go：回落（含 <56 字节短探测 1 秒内回应）、四种指纹、空闲/上限（QUIC 与 TCP 两种通道）。
- v0.2：新增 TCP+TLS+smux 备用通道与自动切换（auto/quic/tcp）；新增 END 帧（半关闭），**与 v0.1 不兼容，两端一起升级**。
- v0.1.1：性能优化。

## 现状 (v0.1, 2026-12-30)
- 协议规范：`DESIGN.md`（以它为准，改协议先改文档）。
- 语言/依赖：Go 1.24，`github.com/olicesx/quic-go`（dae 的 fork），`github.com/xtaci/smux v1.5.24`，`github.com/refraction-networking/utls v1.6.7`，无 cgo。
- 全部测试通过：`go test ./...`
  - fec：GF(2^8) 正确性；2000 组随机 k/r/丢失模式全部恢复；2 万块含修复包丢失，MDS 100% 解码；编码约 227 MB/s (arm64, 单核)。
  - proto：地址、认证(正确/重放/错密码/过期)、帧+padding 往返、5000B 分片重组、10% 丢包下交付率 89.4% → 99.0%。
  - tunnel e2e：SOCKS5 CONNECT 5×1MB 并发回显；错误密码被拒；UDP 300B×200、4000B 分片×50 回显；双向各 10% 丢包往返交付率 79.9% → 99.7%（FEC 10+4）。
  - 二进制冒烟：tidal-server + tidal-client + curl 经 SOCKS5 取页 200。
- 未跑：`-race`（沙箱无 gcc），请在有 cgo 的机器上跑 `go test -race ./...`。

## 性能 (v0.1.1, 2 核 arm64 沙箱, 全部组件跑在同一台机器 loopback)
| 项目 | v0.1 | v0.1.1 |
|---|---|---|
| FEC 编码 (k=16,r=4) | 234 MB/s | 393 MB/s |
| FEC 解码 (丢 3/10) | 273 MB/s | 446 MB/s |
| UDPSession 回环 无 FEC | 305 MB/s, 11 allocs | 1800 MB/s, 2 allocs |
| UDPSession 回环 FEC30 | 207 MB/s, 8 allocs | 339 MB/s, 4 allocs |
| FrameWriter 32KB | 7.6 GB/s, 40KB/op | 62 GB/s, 0 alloc |
| 端到端 TCP 单流 | 309 MB/s | 440 MB/s |
| 端到端 UDP 600Mbps 送达 (无FEC / FEC30) | 91.5% / 82.6% | ~97% / ~91-93% |
| 端到端 UDP 800Mbps 送达 (无FEC / FEC30) | 85.5% / 72.1% | ~92-93% / ~82-86% |

压测命令：`go test -run xxx -bench . ./...`；限速 UDP：`TIDAL_PERF=1 go test -run PerfUDP -v ./tunnel`。
剩余瓶颈（pprof）：quic-go 的 sendmsg/recvmsg 系统调用约 30%，AES-GCM 约 12%，FEC 乘加约 10%（仅 FEC 开启时）。
沙箱 2 核同时跑 client/server/echo，真实部署的上限会更高。

已做的优化：
1. GF(2^8) 乘法改为 64KB 全乘法表 + 8 字节展开；系数=1 时走 64 位 XOR；每块只算一次 perm。
2. UDP 发送：符号直接写在 datagram 缓冲里（FEC 持有子切片），去掉 crypto/rand 填充（QUIC 已加密，零填充等价）。
3. UDP 接收：解码器接管缓冲不再复制；无 FEC 时走快路径不建块；块 GC 节流。
4. FrameWriter 复用输出缓冲；io.CopyBuffer 60KB。
5. QUIC 流控窗口加大（流 2→16MB，连接 4→64MB），InitialPacketSize 1350。
6. UDP socket 读写缓冲 8MB。
7. dgPump：把 quic-go 只有 128 的 datagram 接收队列转进 4096 的 channel，吸收突发。

下一步性能方向：
- FEC 乘加写 SIMD 汇编（amd64 PSHUFB/AVX2 分半字节查表，arm64 NEON TBL），预计 5-10 倍；接口就是 fec.mulAddSlice。
- 自适应 FEC（见下文第 4 条）：无丢包时 repair=0，可省掉 30% 包量。
- 升级 quic-go（≥v0.50 有 GSO/ECN 与性能改进；v0.53+ API 改为 *quic.Conn，需改 tunnel 包）。
- 服务端 UDP 出口用 sendmmsg/recvmmsg 批量（golang.org/x/net/ipv4 ReadBatch/WriteBatch）。

## v0.2 备用通道
- 服务端：`-listen-tcp`（默认与 -listen 同端口，"-" 关闭）。
- 客户端：`-mode auto|quic|tcp`，`-server-tcp` 可指定不同的 TCP 地址。`Client.Transport()` 返回当前所用通道。
- 测试：forced-tcp 和 auto-fallback（QUIC 地址指向一个只绑定不回包的 UDP 端口）都跑了 5×1MB TCP、200 个小 UDP 包、30 个 4000B UDP 包，全部通过；TCP 通道认证失败会被拒绝；UDP 正常时优先用 QUIC。
- 单流吞吐（loopback）：QUIC 438 MB/s，TCP 通道 981 MB/s。内核 TCP 在 loopback 上占优；在真实的有损链路上 QUIC 更好。
- 已知：QUIC 失败后 5 分钟内的新请求都走 TCP，已建立的 TCP 连接不会主动迁回 QUIC。

## 目录
```
fec/      gf256.go  rlnc.go          随机化 Cauchy 矩阵 RLNC（MDS），Encode / Decoder.TryRecover
proto/    addr.go auth.go frame.go datagram.go
          datagram.go: UDPSession = 分片 + FEC 块管理 + 64B 桶填充 + 解码窗口
tunnel/   common.go(stream 抽象: quicStream/smuxStream) server.go client.go socks5.go cert.go e2e_test.go bench_test.go perf_test.go
cmd/      tidal-server  tidal-client
```

## 用法
```
tidal-server -listen :443 -password PW -cert fullchain.pem -key key.pem
tidal-client -server your.domain:443 -password PW -socks 127.0.0.1:1080 [-fec-k 10 -fec-repair 30 -fec-flush 10]
# 测试: tidal-server -selfsigned tidal.local ...  然后 tidal-client -sni tidal.local -ca tidal-selfsigned.pem
```

## 已知限制 / 注意
1. 认证失败只是延迟后关闭连接，没有回落网站 → 主动探测可区分。
2. quic-go 的 QUIC 指纹不是 Chrome；ALPN 虽为 h3，但不说 HTTP/3 帧。
3. MaxDG 固定 1100（注意：UDPSession.Deliver 回调拿到的切片不可保留，需自行复制）；未根据 PMTU / DatagramTooLargeError 动态调整。
4. SOCKS5 UDP 不支持 FRAG≠0；每个关联只记最后一个客户端 UDP 源地址。
5. 服务端每个 UDP 关联一个 socket（Full-cone 行为），未做 UDP 空闲超时（依赖流/连接关闭）。
6. FEC 参数由客户端决定，服务端未设上限（应加 kMax/repairPct 上限防放大）。
7. 客户端单 QUIC 连接；断线后下次请求懒重连，已有 UDP 关联随连接一起失效。
8. padding scheme 两端需手动一致。

## 后续工作（按优先级）
1. **服务端上限与安全**：限制 FEC 参数、单连接关联数、UDP 空闲超时(60s)、域名解析缓存 TTL。
2. **回落**：用 quic-go/http3 在同端口提供真实站点；未认证连接（首流不是合法 AuthReq）交给 http3.Server。需把认证改成在 HTTP/3 请求里（例如 CONNECT/扩展 CONNECT + 头部 HMAC），这是协议 v0.2 的主要变更。
3. **指纹**：评估 refraction-networking/uquic 模拟 Chrome Initial。
4. **自适应 FEC**：新增 DG type 0x12 FEEDBACK（接收端每秒上报丢包率），发送端动态调整 repairPct；参考 tsubasa 思路（注意其 PolyForm Noncommercial 许可，只借鉴思想不抄代码）。
5. **PMTU**：捕获 `quic.DatagramTooLargeError` 读取 MaxDatagramPayloadSize 更新 MaxDG。
6. **padding scheme 下发**：认证响应携带 scheme，客户端缓存 md5（anytls 方式）。
7. **拥塞控制**：fork quic-go 接 BBR / brutal。
8. **集成**：sing-box / mihomo outbound + inbound；配置文件(JSON/YAML)；systemd 单元。
9. **测试**：-race、长时间 soak、netem 真实丢包/乱序/抖动、fuzz（DecodeAddr / FrameReader / UDPSession.Receive）。

## 开发约定
- 协议改动：先改 DESIGN.md 并递增版本号（认证 label `AQ-AUTH-v1` 随大版本变化）。
- 每个包必须有单测；e2e 在 tunnel/e2e_test.go，丢包通过 `LossHook` 注入。

## 环境提示
- /tmp 可能被清空：重新下载 go1.23.4.linux-arm64 到 /tmp/go；GOPATH=/tmp/gopath GOFLAGS=-mod=mod。
- 沙箱里 curl 默认走 HTTPS 代理，本地测试要加 --noproxy '*'。
- 不要用 `pkill -f tidal-server`（会把 shell 自己杀掉），用 `pkill -x`。

## 建议的下一步
1. QUIC 通道认证失败回落到真实 HTTP/3 站点（用 quic-go/http3 反代）。
2. uQUIC / Chrome QUIC 指纹。
4. 服务端可强制自适应 FEC 的 Min/MaxPct。
5. 有 gcc 的机器上跑 go test -race。
