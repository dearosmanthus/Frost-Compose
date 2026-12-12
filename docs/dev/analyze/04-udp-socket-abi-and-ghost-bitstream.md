# 04. MSVC x64 UDP Socket 虚表 ABI、联机核心 Hook 与 Ghost 比特流容量约束

> 本篇提供 BF1 Frostbite 3 网络层（`ISocketManagerFactory` / `ISocketManager` / `ISocket`）的完整二进制契约、Winsock2 实务细节、`SecureReason` 完整枚举，以及实证定位的 `Receive Stream Mismatch`（Ghost 7-bit 玩家 ID 容量对齐）机制。

---

## 1. 联机核心 Hook 锚点（唯一 AOB）

### 1.1 `ServerPeer::listen`（`RVA 0x669F990`）
- 唯一 AOB：
  ```text
  48 89 5C 24 20 41 56 48 83 EC 30 4C 89 81 40 45 00 00 49 8B 00 4D 89 C2 49 89 D6
  ```
- 签名：`uint8_t __fastcall(void* peer, void* handler, void* sockMgr, const char* listenAddr, uint32_t titleHash, uint32_t protoVer, uint8_t flag)`
- 行为细节：内部调用 `sockMgr->vtable[2] (+0x10)`（`listen(listenAddr, false)`）并将返回的 `ISocket*` 存入 `peer + 0x4530`。
- **关键避坑**：BF1 在一次建房中会**两次**进入本函数——一次是服务端游戏端口（`":25200"`），一次是客户端对等端口（`":25100"`）。端口覆写逻辑必须放行 `":25100"`，切勿把客户端端口改写到游戏端口 `:25200` 上。

### 1.2 `Client::connectToAddress`（`RVA 0x606E280`）
- 唯一 AOB：
  ```text
  49 89 E3 49 89 5B 20 57 48 81 EC 80 00 00 00 48 8B 05 ?? ?? ?? ?? 48 31 E0 48 89 44 24 70 C6 44 24 60 00
  ```
- 签名：`void __fastcall(void* clientNetwork, const char* addrStr, const char* password)`
- 实务建议：在 Host 模式下若引擎传入 `"localhost:<port>"`，规范化为 `"127.0.0.1:<port>"` 可避免 Windows 下 IPv6 `::1` 解析歧义。

---

## 2. `ISocketManagerFactory` / `ISocketManager` / `ISocket` 完整 MSVC x64 ABI

> **编译器 ABI 警告**：BF1 本体使用 MSVC x64 C++ ABI，而 MinGW `g++` 使用 Itanium C++ ABI（Itanium 会为 `virtual ~T()` 生成 2 个虚表槽，且隐藏结构体返回指针位置不同）。在 MinGW 侧实现以下接口时，**严禁使用 `virtual`**，必须采用显式手工 POD 函数指针虚表结构体，并用 `static_assert(offsetof(...))` 锁定每个槽位偏移。

### 2.1 数据结构布局
```cpp
#pragma pack(push, 1)
struct FbSocketAddress {       // 65 字节，实证自 0x1447E21F0
    uint8_t data[64];          // +0x00: 原始 sockaddr（IPv4 为前 16 字节 sockaddr_in）
    uint8_t length;            // +0x40: IPv4 有效为 0x10 (16)，空为 0
};
#pragma pack(pop)

struct FbPacketInfo {          // 实证自 0x14476DD40
    uint32_t min_size;         // +0x00: 1
    uint32_t max_size;         // +0x04: 建议 1400（以太网无分片）或 0x640 (1600)
    uint64_t recommended_size; // +0x08: 1400
    uint32_t header_size;      // +0x10: 28 (IPv4 20 + UDP 8)
};
```

### 2.2 `ISocketManagerFactory`（1 槽，位于 `Client + 0x128`）
由 `ClientNetwork::init`（`0x140C54326`）在 `socketType == 1` 时直接调用：
| 偏移 | 槽 | 签名 |
|---:|---:|---|
| `+0x00` | 0 | `ISocketManager* __fastcall createSocketManager(void* self)` |

### 2.3 `ISocketManager`（6 槽，对照 `MemorySocketManager` `0x1429D2AD8`）
| 偏移 | 槽 | 签名 | 说明 |
|---:|---:|---|---|
| `+0x00` | 0 | `void __fastcall destroy(void* self)` | 调槽 4 `dtor(self, 1)` 销毁自身 |
| `+0x08` | 1 | `ISocket* __fastcall connect(void* self, const char* addr, uint8_t blocking)` | `addr` 为空串返回 `nullptr` |
| `+0x10` | 2 | `ISocket* __fastcall listen(void* self, const char* addr, uint8_t blocking)` | 解析 `":25200"` / `"0.0.0.0:25200"` 并 `bind` |
| `+0x18` | 3 | `ISocket* __fastcall createSocket(void* self)` | 构造未连接套接字并调用 `Create(0)` |
| `+0x20` | 4 | `void* __fastcall dtor(void* self, uint32_t flags)` | MSVC scalar deleting destructor（`flags & 1` 时 `delete`） |
| `+0x28` | 5 | `void __fastcall close(void* self, ISocket* sock)` | 从管理器列表注销指定 `ISocket*` |

### 2.4 `ISocket`（19 槽，对照 `MemorySocket` `0x1429D2A30`）
| 偏移 | 槽 | 签名 | 关键契约 |
|---:|---:|---|---|
| `+0x00` | 0 | `void* __fastcall dtor(void* self, uint32_t flags)` | 关闭原生 `SOCKET`，注销 manager，`flags & 1` 时释放 |
| `+0x08` | 1 | `uint8_t __fastcall Send(void* self, const uint8_t* buf, int size, uint32_t flags)` | 向 `peer_addr` 发送数据报，成功返回 `1` |
| `+0x10` | 2 | `int __fastcall ReceiveFrom(void* self, uint8_t* buf, int maxSize, uint32_t* outFlags)` | **必须**将 `*outFlags = 0`；无包（`WSAEWOULDBLOCK`）**必须返回 `-1`**（非 0！）；收包后将发送方 `sockaddr_in` 写入内部 `peer_addr` 并返回字节数 |
| `+0x18` | 3 | `uint8_t __fastcall ReceiveFromWhen(...)` | 返回 `0` |
| `+0x20` | 4 | `void __fastcall SetPeerAddress(void* self, const FbSocketAddress* addr)` | 拷贝到内部 `peer_addr` |
| `+0x28` | 5 | `FbSocketAddress* __fastcall PeerAddress(void* self, FbSocketAddress* outRet)` | **MSVC 隐藏返回指针在 `rdx`**，填满 `*outRet` 后返回 `outRet` |
| `+0x30` | 6 | `uint8_t __fastcall GetPacketInfo(void* self, FbPacketInfo* outInfo)` | 填充 `FbPacketInfo` 并返回 `1` |
| `+0x38` | 7 | `uint8_t __fastcall BlockingMode(void* self)` | 返回阻塞标志 |
| `+0x40` | 8 | `uint8_t __fastcall SetBlockingMode(void* self, uint8_t blocking)` | 经 `ioctlsocket(FIONBIO)` 切换并返回 `1` |
| `+0x48` | 9 | `void __fastcall noop9(void* self)` | 空实现 |
| `+0x50` | 10 | `void __fastcall Pulse(void* self, float dt)` | 真实 OS UDP 下空实现即可 |
| `+0x58` | 11 | `void __fastcall noop11(void* self)` | 空实现 |
| `+0x60` | 12 | `intptr_t __fastcall NativeSocket(void* self)` | 返回 `0`（避免外部误关内部 `SOCKET`） |
| `+0x68` | 13 | `int __fastcall Port(void* self)` | 返回主机字节序本地绑定端口（`ntohs`） |
| `+0x70` | 14 | `const FbSocketAddress* __fastcall Address(void* self)` | 返回本地绑定 `local_addr` 指针 |
| `+0x78` | 15 | `void __fastcall noop15(void* self)` | 空实现 |
| `+0x80` | 16 | `uint8_t __fastcall Connect(void* self, const FbSocketAddress* addr, uint8_t blocking)` | 调 `Create` 绑定本地临时口并记录 `peer_addr`（**不要**调 Winsock `::connect`，保持无连接以便切换对端） |
| `+0x88` | 17 | `uint8_t __fastcall Listen(void* self, const FbSocketAddress* addr, uint8_t blocking)` | 调用 `::bind` + `::getsockname` 回填 `local_addr` 与 `local_port` |
| `+0x90` | 18 | `uint8_t __fastcall Create(void* self, uint8_t blocking)` | 创建 UDP 套接字并立即 `bind(0.0.0.0:0)` |

### 2.5 Windows Winsock2 UDP 必避四坑
1. **未绑定套接字调 `recvfrom` 报 `WSAEINVAL (10022)`**：`Create()` 与 `Connect()` 必须立即 `bind(0.0.0.0:0)` 并调用 `getsockname()` 刷新本地地址。
2. **ICMP 端口不可达毒化（`WSAECONNRESET 10054`）**：任一客户端离线后，Windows 会让服务端下一次 `recvfrom()` 返回 `10054`。创建每个 UDP 套接字后必须立即执行 `WSAIoctl(s, SIO_UDP_CONNRESET, &FALSE, sizeof(FALSE), ...)`。
3. **同机双开 `:25100` 端口碰撞**：BF1 `ClientPeer` 固定优先请求绑定 `:25100`。`Listen()` 对 `req_port == 25100` 遇到 `WSAEADDRINUSE (10048)` 时自动回退绑定 `0.0.0.0:0`（临时端口）并通过 `getsockname()` 回传实际端口。
4. **首帧突发缓冲**：建议将 `SO_RCVBUF` / `SO_SNDBUF` 调大至 `256 KB`，防止 `WaitingForGhosts` 阶段突发大包在默认 8 KB 缓冲区中丢包。

---

## 3. `SecureReason` 断线原因码与 `Receive Stream Mismatch` 根因

### 3.1 `ClientNetwork` 断线回调
- `ClientNetwork::onDisconnect`（体部 `0x1460779F0`）：签名 `void __fastcall(void* cnet, uint32_t reason, const eastl::string* reasonText)`，同时写入 `cnet + 0x114 = reason` 并派发含可读明文 `reasonText` 的断线消息。
- 常用 `SecureReason` 枚举（实测自 `TypeInfoData 0x143E5D850`）：
  - `0 = Ok`、`1 = WrongProtocolVersion`、`2 = WrongTitleVersion`、`3 = ServerFull`、`4 = KickedOut`、`5 = Banned`、**`6 = GenericError`**、`7 = WrongPassword`、`12 = MissingContent`、`13 = NotVerified`、`14 = TimedOut`、`15 = ConnectFailed`、**`16 = NoReply`**、`18 = MismatchingContent`、`19 = ConnectionLost`、`42 = ServerShutdown`。

### 3.2 `Receive Stream Mismatch`（`SecureReason_GenericError = 6`）比特级根因
- **触发路径**：`ClientState_WaitingForGhosts (11)` → Ghost 接收流读函数 `0x140E6BCD0` 返回 `false` → 流错处理 `0x1466A479A` → `ClientNetwork::onDisconnect(6, "Receive Stream Mismatch")`（返回点 `0x145F0204F`）。
- **核心机制（实测比特流对照验证）**：
  - BF1 原生玩家/连接容量为 **`70`**（64 玩家 + 观战/预留），序列化玩家 ID 需要 **7 bit**（`ceil(log2(71)) = 7`）。
  - 客户端在启动早期即已缓存该容量为 `70`，解码 `ClientPlayer` Ghost 时于 **`0x145E4C09E`** 固定读取 **7 bit**；远端直连加入的客户端同样读取 **7 bit**。
  - 服务端在 **`0x147025DB5`** 会计算 `min(GameSettings.MaxPlayerCount, NetworkSettings.MaxClientCount)` 作为线上序列化容量，并在 **`0x14636792B`** 按该容量位宽写入 `ServerPlayer` 玩家 ID。
  - 若建房前将 **`NetworkSettings.MaxClientCount` 或 `GameSettings.MaxPlayerCount` 任一字段下调至 `64`**，服务端将改用 **6 bit** 写入玩家 ID，而客户端按 **7 bit** 读取，立即产生 1 bit 错位并导致后续全部 Ghost 状态长度读崩，触发 `'Receive Stream Mismatch'`。
- **工程铁律**：**绝不修改（尤其不得下调）`NetworkSettings.MaxClientCount` 与 `GameSettings.MaxPlayerCount`**（保持原生 `70`），对局人数上限一律通过 `BFServerSettings.RoundMaxPlayerCount` 与 `BFServerSettings.GameSize` 控制。
