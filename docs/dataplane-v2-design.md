# 数据面 / 信令面 v2 设计

- 状态：**草案**，分支 `feat/udp-noise-v2`
- 基线：`main @ a1f6c98`（v0.1.19，`PROTOCOL_VERSION = 1`）
- 结论先行：**不兼容升级**，`PROTOCOL_VERSION` 提到 2，两端必须同时换。信令只剩 WebSocket，
  数据面从 QUIC 换成「UDP + Noise_IKpsk2」，打洞改为按需触发。

---

## 1. 范围

### 1.1 要做的

| 方向 | 内容 |
|---|---|
| 信令面 | WS 成为唯一事件源；撮合全部走 WS 消息；在线状态在 `connect` 时当场返回；候选存 WS attachment |
| 数据面 | 纯 UDP + Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s；16 B 头、64 位 counter nonce、2048 重放窗口 |
| 打洞 | 懒打洞：只由 TUN 来包触发；握手包即探针；失败回 ICMP 不可达 |
| 存活 | 空闲丢弃、活跃被动检测、单向补空包、常在线对端自适应保活 |
| IPv6 | 双 socket、v6 候选、v6 先发 v4 延后 50 ms 竞速、`v6_open` 状态 |
| 指纹 | 密钥流掩码包头、握手随机填充、随机高位端口、垃圾包、保活抖动、参数按时间轮换 |

### 1.2 要删的（逐个落实，不留残码）

- 事件轮询及其 3 / 20 / 60 秒三档（`POLL_HOT/WARM/COLD`、`poll_interval`、`err_streak` 退避体系）
- `peer_online` 广播（服务端 `announceOnline` 与客户端处理）
- `t = now + 500` 的同步起打洞、`ClockOffset`
- 主动拨号：`dial_round`、`should_dial`、`Wake::Tun` 之外的唤醒路径
- 预拨：`request_pre_dial`、`WakeReq.pre`、`PRE_DIAL_INTERVAL`
- `dedupe` / `CAP_DEDUPE` / `answer_punch` 选边、`REFUSED_BACKOFF`
- 流表（`route/flow.rs`）、每流双向流、`MAX_STREAMS` 配额
- BBR 相关的所有决策残留与 `congestion` 配置
- `tls_fp` 钉扎、`rcgen`、TLS 证书（`tls.crt.der` / `tls.key.der`）
- `PeerHealth`、`reap_unhealthy`、`silent_limit` / `suspect_limit` 等绑定 quinn 统计的判死逻辑
- quinn 连接层（保留 `quinn-udp` 的 socket 能力）

> 说明：`quinn-udp` 只作为 socket 封装（GSO / GRO / `recvmmsg`）保留；quinn 的
> QUIC 状态机、流多路复用、拥塞控制全部不再使用。

---

## 2. 信令面

### 2.1 WS 是唯一事件源

- 事件只从 `/v1/ws` 来。**没有轮询降级**：不再有 `transport = poll` / `auto` 退回。
- 客户端不存在「轮询循环」，主循环只等 WS 推送 + TUN 包 + 本地定时（保活/重协商）。
- 服务端 `handleEvents`（HTTP 拉事件）删除，只留 `resume`（断线补齐，同一套事件表）。

### 2.2 WS 建不起来的节点

按「**只能主动连、不能被唤醒**」处理：

- 仍然可以 `register`（HTTP 一次，拿到网络上下文与成员快照），也可以主动发起 `punch`。
- 收不到任何推送，因此**别人无法叫醒它**：对端只能在有包要发时由它自己发起。
- UI / 日志必须明确写出来，不要让用户以为在正常工作：
  `⚠ 无法建立长连接（原因），本机只能主动连接对端，别人无法唤醒本机；请检查网络是否拦截 WebSocket`
- 这种节点不参与「被叫方」的角色选择：如果对端也连不上 WS，两边都不能被叫醒，
  直连只能靠其中一侧的 TUN 来包触发。

### 2.3 消息集（全部 WS 明文 JSON，鉴权靠握手时的签名）

| 方向 | 消息 | 载荷 | 语义 |
|---|---|---|---|
| C→S | `register` | `node_id, pubkey, ed_sig, candidates[{kind,addr}], name, caps` | 注册/更新；候选写进 socket attachment |
| S→C | `registered` | `network{id,name,cidr}, self{virtual_ip}, peers[]`（含 `online`） | 注册回执，**在线状态在此当场返回** |
| C→S | `connect` | `target` | 请求打洞；服务端校验目标在线/有候选后回 `connect_ok` + 向目标推 `punch_request` |
| S→C | `connect_ok` | `target, candidates[], online` | 目标可达，附带**当前**候选（不依赖广播） |
| S→C | `connect_err` | `target, code, detail` | `target_offline` / `no_candidates` / `rate_limited` |
| S→C | `punch_request` | `from, candidates[]` | 有人要连你：立即向这些候选发握手探针 |
| S→C | `punch_info` | `from, candidates[]` | 对方候选**补发/变更**（漫游、v6 地址轮换） |
| C→S | `update` | `candidates[]` | 本机候选变化（STUN 刷新后、v6 地址变），服务端更新 attachment 并对相关对端推 `punch_info` |
| C→S | `ping` | — | 心跳（内容固定为 `ping`，运行时自动回 `pong`） |

- **删除** `t = now + 500`：`punch_request` / `connect_ok` 到达即刻发探针，不等统一时刻。
  两端时钟偏差不再影响打洞，`ClockOffset` 删除。
- 速率上限：`connect` 仍按 `(from,target)` 限速（沿用 2 秒），但不再靠「放大流量」的理由，
  而是防止对端被握手包刷。数值在 netem 实测后调整。

### 2.4 在线状态

- **不再广播 `peer_online`**。谁在线只在两个地方出现：
  1. `registered` 回执里的 `peers[].online`；
  2. `connect_ok` 里的 `online`（当场判定，目标不在线直接回 `connect_err`）。
- 对端上下线不再主动通知。需要知道对方是否还活着，靠数据面：发不出/收不到就重握手，
  重握手失败再走 WS 重新撮合。
- 服务端判活的依据只剩 socket 存活（WS 连接 + 自动应答时间戳），不再有 `last_seen` 心跳写库。

### 2.5 候选存 WS attachment

- `candidates` 写进 Durable Object 的 **WebSocket attachment**（`ws.serializeAttachment`），
  不再写 `nodes` 表的 `candidates` / `candidates_at` 列。
- 稳态（地址不变）下**不产生 SQLite 写**。只有以下情况落库：
  - 首次 `register`（要建 `nodes` 行、分配虚拟地址）；
  - 虚拟地址/名字变更；
  - 目标**没有**存活 socket 时产生的事件（见 2.6）。
- 目标有存活 socket：事件**只推送不落库**（`emit` 走直投分支，跳过 `INSERT INTO events`）。

### 2.6 心跳

- 心跳间隔**自适应 25～60 秒**：connection 空闲越久越慢。
- 具体曲线**先看 24 小时 DO 面板的实际计量再定**（`durableObjectsInvocationsAdaptiveGroups`
  的请求数 / duration）。在定值之前先按 25 秒（最保守）实现，留一个常量便于调。
- **Durable Object 内不得出现定时器**（`setTimeout` / `setInterval` / `setAlarm`），
  也不得发起出站连接。清理仍靠惰性 `sweep()`，由请求与 WS 消息顺带触发。

---

## 3. 懒打洞

### 3.1 只由 TUN 来包触发

- **删除对所有在线对端的主动拨号**。没有包要发给谁，就不为谁建连接。
- TUN 收到目标在虚拟网段内的包 → 查会话表：
  - 有会话且新鲜 → 直接加密发出；
  - 没有会话 / 会话已死 → 进持有队列，同时开始握手。

### 3.2 小持有队列

- 每条待建立的目标一个小队列：**几十个包 / 约 64 KB / 最多 2～3 秒**。
- 握手完成 → 立刻按序冲刷；超时或失败 → 丢弃并回 ICMP。
- 队列满时丢最旧的（保持 TCP 能靠重传自愈，不让内存无界）。

### 3.3 STUN 按需刷新

- **删除周期 STUN**。改为「唤醒时按需刷新」：第一次要发包、或会话重建时刷新一次。
- **发起方和目标方都刷**：被叫方在收到 `punch_request` 时先刷新自己的映射，
  再把新候选回给对方（必要时由服务端转 `punch_info`）。
- 映射变了（端口/地址变化）→ 走 `update` 补发候选，并对当前对端推 `punch_info`。

### 3.4 失败要快速失败

- 握手在预算内没有成功 → 给 TUN 回 **ICMP 目的不可达**（`type 3 code 3`，
  内层源地址用目标虚拟地址回填），让上层应用立即报错，而不是干等 TCP 超时。
- 预算：与 6.3 的「约 3 次、600 ms」对齐。

---

## 4. 数据面

### 4.1 身份与密钥

- 每节点新增 **X25519 静态密钥**（数据面），与既有 Ed25519 身份密钥并存。
- 注册时附 **Ed25519 签名**绑定 X25519 公钥：`ed_sig = Sign_ed("qp2p-x25519|" ‖ node_id ‖ x25519_pub)`。
- `PeerInfo` 补 `pubkey`（X25519）与 `ed_sig`；服务端校验签名后才接受该绑定。
- Noise 静态公钥由此得到，**首次连接不需要额外信任交换**。

### 4.2 握手

- 套件：`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`（WireGuard 同款形状，**不追求 wire 兼容**）。
- **握手包就是打洞探针**：一次 init 并行发往目标的**所有候选**，谁先回谁赢。
- Responder **幂等去重**：同一 `(initiator_static, session_id)` 重复到达只建一个会话，
  其余只回 resp（不新建状态）。
- **mac1 门控**：`mac1` 不合法**零回应**（不产生任何回包，避免被当作反射放大器）。
- 监听侧不主动发大包：只发**小探针**开孔（NAT 打洞的最小必要动作）。

### 4.3 报文格式

- 数据面头部 **16 B**：`type(1) | reserved(3) | receiver_index(4) | counter(8)`。
- `counter` 为 64 位，直接作 nonce；重放窗口 **2048 位**（滑动位图）。
- 加密只支持 **ChaCha20-Poly1305**，不做算法协商（避免降级面）。
- 包头用**密钥流掩码**（见 §7），没有固定魔数。

### 4.4 会话生命周期

- 会话约 **2 分钟**按需重新协商（`REKEY_AFTER`），也支持字节数触发。
- **会话与 socket 解耦**：会话只记 `(peer_static, session_id, keys, endpoint)`。
  socket 是共享的；对端漫游（源地址变化）时用同一会话验证通过即**自动更新 endpoint**，
  不需要重握手。
- 会话表按 `session_id` 索引（不再按虚拟 IP 索引）。

### 4.5 可选用户字符串密钥（PSK）

- 用户可给某个网络或某个对端设口令；口令参与 Noise 的 `psk`。
- 派生：
  - 高熵密钥（≥ 32 字节随机，或用户显式声明）→ **HKDF**；
  - 口令 → **Argon2id**，盐用 `network_id`（保证同一网络两端一致，不需要下发参数）。
- **只存内存**，不落盘（除非用户显式选择保存）。
- **psk 指纹不上报服务端**，服务端无法判断某对端是否设了口令。

> **实现注意**：`IKpsk2` 的 psk 是在**第二条**消息里混入的（`-> e, es, s, ss`，
> `<- e, ee, se, psk`）。所以 responder 用错口令也能解开第一条消息，口令不一致
> 要到 initiator 处理第二条时才暴露。这意味着 responder 的 msg1 计算成本挡不住
> 不知道口令的人——只能靠 **mac1**（必须先知道 responder 的 X25519 公钥）和
> 握手限速来防 CPU 消耗。限速在 M2 与信令侧一起做。

### 4.6 socket 与 MTU

- 保留 `quinn-udp` 的 socket 封装：GSO / GRO / `recvmmsg` / `sendmmsg`。
- **双 socket**：v4 一个、v6 一个（见 §6）。
- 默认隧道 **MTU 1380**；启用 **TCP MSS 钳制**（在 TUN 侧改写 SYN 的 MSS 选项），
  避免内层 TCP 因 PMTU 黑洞卡死。IPv6 时 MTU 与 MSS 相应下调（1280 / 1220）。

---

## 5. 存活检测

| 状态 | 做法 |
|---|---|
| **空闲**（桌面约 120 s，移动 30～60 s 无包） | **不检测、不保活**，直接丢弃会话（下次有包再握） |
| **活跃** | 被动检测：发过数据但长时间没收到合法包 → **同路径立即重握手**；握手不通 → 走 WS 重新撮合；旧会话在重握手成功前继续可用（先建后断的语义保留，但不再有「预拨」概念） |
| **单向流量** | 接收侧补一个**空 keepalive**，让对端的被动检测有东西可收 |
| **用户设为常在线** | **25 s 自适应保活**；连续 3 次漏响应 → 重打洞 |

- 怀疑阈值初定 **`max(1 s, 4 × srtt)`**，用 **netem 实测校准**（单向丢包 + 停顿注入）。
- **删除** `PeerHealth` / `reap_unhealthy` / `silent_limit` / `suspect_limit` 等
  依赖 quinn `stats.path` 的判死代码，改用本层自己的收发计数。

---

## 6. IPv6

### 6.1 socket 与会话

- **双 socket**（v4、v6 各一个），会话按 `session_id` 索引，`endpoint` 记录是 v4 还是 v6。
- 一个会话只走一条路径；路径失效时可在另一族上重握手（保留会话，不重撮合）。

### 6.2 候选

- 候选增加 `kind = "v6"`（同时保留 `host` / `srflx`）。
- 服务端 `parseCandidates` 放行 v6 地址。
- 防反射规则改为「**限速 + 探针无放大**」：
  - 不再要求「公网候选必须等于来源 IP」（这条在 CGNAT / 双栈下会误杀）；
  - 改为：`connect` 按 `(from,target)` 限速；握手 init 定长小包，responder 零回应非法包，
    因此不构成放大。
- 监听 v6 地址变化（隐私扩展临时地址约一天轮换）→ 变化时 `update`。

### 6.3 竞速与唤醒

- **v6 先发，v4 延后约 50 ms**竞速，先握手成功者胜；之后允许漫游到另一族。
- **v6 直接唤醒**：A 直接向 B 的 v6 地址发 `init`，**约 3 次、600 ms 内**失败则回退 WS 撮合。
- `v6_open` 状态：`unknown / yes / no`，靠**被动学习**（曾成功建立 v6 会话 → yes；
  连续失败 → no）或让在线对端主动发探测来判定。
- 全网 v6 开放时，节点**可以不建 WS**（纯 v6 直连）；只要还有一个 v4-only 节点，
  就必须保留 WS（否则无法被唤醒）。

---

## 7. 流量指纹

- **包头用密钥流掩码**：`mask = ChaCha20(key=obf_key, nonce=counter)`，`type/reserved/index`
  逐字节异或；接收端先解掩码再解析。没有固定魔数。
- **握手包随机填充、不定长**（长度在 `[min, min+随机]` 内），避免定长指纹。
- **随机高位端口**：默认不再固定 51820，从 `32768~60999` 随机取，配置可固定。
- **握手前发少量垃圾包**（0~3 个，随机长度），让首包特征不稳定。
- **保活加抖动**：`interval × (0.8~1.2)`。
- **参数按时间轮换**：`obf_key = HKDF(psk ‖ network_id, floor(unix_time / Δ))`，
  Δ 固定（初定 1 小时），两端自然一致，**不需要下发**。没有 psk 时用目标公钥派生。
- 可选开关（**默认关**）：
  - 长度分桶填充（pad 到 `64/128/256/512/1024/1280` 最近的桶）；
  - 空闲时发少量假包。

---

## 8. 里程碑

每个里程碑都能单独跑起来、单独回退。

| # | 内容 | 验收 |
|---|---|---|
| **M0** | 分支 + 本设计稿 + `PROTOCOL_VERSION = 2` 常量、模块骨架（空实现，不接线） | `cargo check` 绿；旧行为不变 |
| **M1** ✅ | 新数据面骨架：UDP socket + Noise 握手 + 单会话 + TUN 转发 + `qp2p wire` 调试命令，**LAN 直连（无信令）** | 已真机验收，见 §8.1 |
| **M2** ✅ | 信令面 WS-only：删轮询与三档、新消息集、候选进 attachment、在线状态随 `registered`/`connect_ok` 返回 | 服务端：候选进 attachment、`update`/`punch_info`、`connect` 当场返回 `online` 且去掉 `tls_fp`、稳态注册不写库。客户端：三档轮询与 `SignalClient::events` 已删，长连接是唯一事件源，断了只提示「只能主动连、对端唤不醒」。真机冒烟 150/150，节流探针确认 DO 跑新代码 |
| **M3** ✅ | 懒打洞：删主动拨号、持有队列、按需 STUN、ICMP 不可达 | `core::runner` 接管 v2 会话：建连只由 TUN 来包触发，`punch_request` 不产生任何动作；`qp2p up` 默认走 v2（`--dataplane v1` 回旧 QUIC 路径做对比）；STUN 跑在隧道同一个 socket 上 |
| **M4** ✅ | 存活检测重写（四态表）+ 删除 quinn 统计依赖 | 单向流量由收方补空包（1 秒），发方 1.5 秒没收到任何合法包就摘会话、下个包重新握手；空闲按 `--idle` 直接丢（不检测不保活）。阈值关系见 `KEEPALIVE_AFTER` / `SUSPECT_AFTER`，仍需 netem 实测校准 |
| **M5** 🚧 | IPv6 双栈 + 竞速 + `v6_open` | 已完成：共端口双 socket（v6 设 IPV6_V6ONLY）、按目的地址选 socket、候选报本机 v6（全球单播/ULA）、服务端接受 `[v6]:port` 并用独立判据（链路本地与组播丢弃，放大由 mac1 兜）。**未做**：v6 优先竞速（现在同时发）、`v6_open` 被动学习、纯 v6 网络免 WS |
| **M6** 🚧 | 指纹与混淆（默认关） | 已完成：包头类型掩码、保活抖动（0~600 ms）。**未做**：握手随机填充、长度分桶、空闲假包、按时间轮换掩码、随机高位端口（默认端口仍是 51820，改动会影响既有防火墙规则，留待确认） |
| **M7** | 三端打包、部署器、发版（v0.2.5） | 10 个附件、两端同时升级的说明；IPv6 默认关闭与可选开关、v6 仅上报出口地址、V6_DEFER 1000ms |

### 8.1 M1 实测记录（2026-12-08）

两台 Nokia XG-040G-MD（PonWrt，aarch64）跑 `qp2p wire`，走 n2n 的 `10.2.2.0/24`
互联，独立端口 51901 / 独立网段 `10.99.0.0/16` / 独立网卡 `qp2pwire0`：

- 握手：两端各 1 次，5 秒内完成（首包触发懒建连）。
- 数据：A→B 5/5 回包，avg 16.8 ms；B→A 3/3；**1300 字节大包 2/2**（MTU 1380 生效）。
- 隧道内 `tcpdump` 确认收到的是正常 `ICMP echo request`，加解密无误。

**踩到的坑（与代码无关，但上线必须处理）**：OpenWrt 的 `fw4` `input` 链是
`policy drop`，只给生产用的 `qp2p0` 配了 zone。新网卡 `qp2pwire0` 不在任何 zone 里，
包到了设备层（tcpdump 能看到）但被内核丢掉，表现为 ping 100% 丢包、A 收到
`ICMP dest-unreachable`。临时 `nft insert rule inet fw4 input iifname "qp2pwire0" accept`
之后立刻通。
→ **M7 之前必须给新数据面做防火墙集成**（复用 `qp2p-ctl firewall` 那套，按网卡名加 zone），
否则 OpenWrt 上装了也连不通。

---

## 9. 需要你确认 / 需要实测的点

1. **M1 先做哪一端**：Ubuntu 跑两端最容易，但 Windows（WinTun）和 Android 的
   socket 层差异较大。建议 M1 只在 Linux 上，Windows/Android 放 M7 前。
2. **心跳曲线**：先按 25 s 实现，等 24 小时 DO 计量（`workersInvocationsAdaptive` +
   `durableObjectsInvocationsAdaptiveGroups`）再调，需要线上跑满一天。
3. **怀疑阈值**：`max(1 s, 4×srtt)` 需要一台 Linux 主机做 netem（本机没有 WSL/Docker/tc）。
4. **`network_id` 作为 Argon2id 的盐**：这里是**公开值**，只用来让两端一致，
   不提供跨网络隔离之外的强度；要不要再混入用户名/对端 pubkey，需要你定。
5. **`v6_open` 的学习判据**：连续失败多少次判 `no`、多久后重试，需要实测。
