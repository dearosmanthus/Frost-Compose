# 02. 引擎反射（`TypeInfo` / `SettingsManager`）与零售控制台裁剪边界

> 本篇汇总 BF1 Frostbite 3 运行期类型系统、96 个实时 `SystemSettings` 实例的反射布局、关键设置字段偏移与 `CString` 内存安全红线，便于模组直接通过 `FcHostApi v3` 读写配置而无需硬编码内存偏移。

---

## 1. `TypeInfo` 链与核心引擎单例

Frost Compose 运行时在 Stage 2 自动通过唯一 AOB 解析以下引擎锚点（全部在 `BF1OFFLINE.exe` 上验证唯一命中）：

| 符号 / 单例 | 锚点 RVA | 解析所得全局 RVA / 函数 RVA | 说明 |
|---|---:|---:|---|
| `FirstTypeInfo` 链表 | `0x366229`（Walk）/ `0x48324E0`（Count） | `0x3767488`（头指针） | 运行期遍历出 **14,473** 个 `TypeInfo`（含全部类、结构体与枚举），可通过 IPC `dump_typeinfo` 导出完整 JSON |
| `SettingsManager` | `0x2ECE57`（`SettingsManager_GetSettings`） | `g_SettingsManager = 0x3767408` / `getFn = 0x35ADB0` | 运行期共注册 **96** 个 `SystemSettings` 实例 |
| `ClientGameContext` | `0x2F0DDE` | `0x39C92E0` | 客户端上下文（注意：纯远端 Client 加入且无本地服时该指针可能为空，而 `ClientGameWorld` 有效） |
| `ClientGameWorld` | `0x675F8E` | `0x37F7740` | 实体世界与射线检测根指针 |
| `GameRenderer` / `DxRenderer` | `0x151FCF7` / `0xBEACEA` | `0x39E6D08` / `0x39E75F8` | 渲染器与相机视图（`RenderView::CopyToWorldView` `RVA 0xF72590`） |
| `ResourceManager` / `MeshSetRegistry` | `0x365132` / `0xF55663` | `0x3767478` / `0x39E7080` | 资产/Bundle 装载器（`RM_loadBundle RVA 0x362600`） |

---

## 2. `SettingsManager` 内部布局与安全读写接口

### 2.1 `SettingsManager` 内存结构（实测验证）
- `g_SettingsManager`：`0x143767408`（指向运行期 `SettingsManager` 单例）
- `SettingsManager + 0xA8`：**`eastl::hash_map<TypeInfo*, SystemSettings*>`**
  - `+0xA8`：`buckets` 数组指针
  - `+0xB0`：`uint32_t nbuckets`（主菜单态为 `97`）
  - `+0xB4`：`uint32_t nelems`（主菜单态为 `96`）
  - 链表节点：`+0x00 key (TypeInfo*)`、`+0x08 value (SystemSettings*)`、`+0x10 next`

模组开发者无需手写上述遍历逻辑，应直接调用 `FcHostApi v3` 提供的标准反射原语：
- `host->get_settings_object("NetworkSettings", &inst)`
- `host->find_type_field("NetworkSettings", "ServerPort", &field_view)`

---

## 3. 核心联机与对局 `SystemSettings` 字段速查

以下偏移均来自 `BF1OFFLINE.exe` 运行期 `TypeInfo` 实测导出：

### 3.1 `NetworkSettings`（`size = 184`，`TypeInfo = 0x143E440F0`）
| 字段名 | 偏移 | 类型 | 备注 |
|---|---:|---|---|
| `ProtocolVersion` | `+0x10` (16) | `Uint32` | 运行期实际协议版本（实测如 `5161504` / 早期 `3779779`，须动态读取） |
| `ClientPort` | `+0x20` (32) | `Uint32` | 默认 `25100` |
| `ServerPort` | `+0x24` (36) | `Uint32` | 默认 `25200` |
| `MaxGhostCount` | `+0x28` (40) | `Uint32` | 默认 `8192` |
| `MaxClientCount` | `+0x38` (56) | `Uint32` | **⚠️ 严禁下调！** 原生容量 `70` 参与 Ghost 7-bit 玩家 ID 序列化，见文档 04 |
| `IncrementServerPortOnFail` | `+0xB4` (180) | `Boolean` | 建房固定端口时建议置 `false` |

### 3.2 `OnlineSettings`（`size = 272`，`TypeInfo = 0x143E86390`）
| 字段名 | 偏移 | 类型 | 备注 |
|---|---:|---|---|
| `Backend` | `+0x20` (32) | `BackendType` (`uint32`) | `0 = Backend_Lan`、`1 = Blaze`、`2 = Peer`、`3 = Local` |
| `PeerBackend` | `+0x24` (36) | `BackendType` (`uint32`) | 默认 `2 (Backend_Peer)` |
| `DirtySockMaxConnectionCount` | `+0xC8` (200) | `Uint32` | 建议保持 `>= 70` |
| `IsSecure` | `+0x103` (259) | `Boolean` | 局域网无 Blaze 鉴权时置 `false` |

### 3.3 `ServerSettings` / `BFServerSettings` / `GameSettings` / `SyncedBFSettings`
| 所属设置类 | 关键字段 | 类型 | 用途与注意事项 |
|---|---|---|---|
| `ServerSettings` | `OutgoingFrequency`、`PlayerCountNeededForMultiplayer`、`AdministrationEnabled` | `Float32` / `Uint32` / `Boolean` | Tickrate、`BreakPreRound` 单人起局（置 `1`）、管理启用 |
| `BFServerSettings` | `RoundMaxPlayerCount`、`GameSize`、`BreakPreRound`、`ServerAuthoritativeBulletDamage` | `Int32` / `Uint32` / `Boolean` | **推荐通过 `RoundMaxPlayerCount` + `GameSize` 约束对局可玩人数（如 2..64）** |
| `GameSettings` | `MaxPlayerCount`、`DefaultLayerInclusion`、`DisablePreRound` | `Uint32` / `CString` / `Boolean` | **⚠️ 严禁下调 `MaxPlayerCount`（原生 70）！** `DefaultLayerInclusion`（如 `"GameMode=Conquest0"`）由 `Client::startLocalServer` 只读消费 |
| `SyncedBFSettings` | `AllUnlocksUnlocked`、`TicketCountScale`、`TeamSwitchingAllowed` | `Boolean` / `Float32` | 全解锁、兵力倍率与换边开关 |

---

## 4. `CString` 堆释放红线（`fb::MemoryArena::free` 崩溃陷阱）

> **踩坑实证**：曾向 `ServerSettings.ServerName`、`ServerSettings.ServerPassword`、`NetworkSettings.ServerAddress`、`GameSettings.Level` 写入 UCRT `std::string::c_str()` 指针，进入 `Client::startLocalServer` 后在 **`0x1457E6230` (`fb::MemoryArena::free`)** 立即触发 `0xC0000005` 访问违例。

- **根因**：Frostbite 的 `fb::String` / `CString` 字段在重新赋值或析构时，会按 Frostbite 自有内存池头结构调用 `fb::MemoryArena::free(ptr)`，对标准 UCRT 堆或静态区指针做头偏移解引用必崩。
- **工程规则**：
  1. 绝不向引擎可能会改写/释放的 `CString` 字段写入 UCRT 裸指针；
  2. 修改 `Client` 内部的 `fb::String` 字段（如 `LevelSetup.m_name` `client+0x3D0`、`password` `client+0x408`、`serverIp` `client+0x410`）时，**必须调用引擎自身的 `fb::String::assign`（`0x14030DB40 -> 0x14463ADB0`）**；
  3. 仅在已验证纯只读消费的字段（如 `GameSettings.DefaultLayerInclusion`，于 `0x145D5FD91` 仅作只读入参传递给 `LevelSetup::setInclusionOptions`）上才可临时挂接固定生命周期的静态字符串，并务必在停房/卸载时恢复原指针。

---

## 5. `ConsoleRegistry` 零售裁剪实证

实测遍历 `g_ConsoleRegistry` 方法向量（`RVA 0x3761C90`，getter `0x14034EC40 -> 0x1447EC270`）：
- 零售版 `BF1OFFLINE.exe` 主菜单态仅注册 **83 条** 调试白名单命令（`UI` / `Window` / `Render` / `NetworkPerfOverlay` 等）；
- **零售编译已裁剪 `admin.*` / `mapList.*` / `vars.*` 文本控制台命令**；
- 正确的原生管理通道为：
  1. 通过 `SettingsManager` 实时读写 `ServerSettings` / `BFServerSettings` / `SyncedBFSettings`；
  2. 在服务端安全 Tick 线程调用原生服务端消息与对象接口（`ServerAdminBanPlayerMessage`、`ServerGameManagerKickPlayerMessage`、`ServerGameAdministrationMovePlayerRequestedMessage`、`ServerMapSequencer`、`ServerPlayerManager`）。
