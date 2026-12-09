# 03. `Client` 状态机、建房/直连切换序列与服务端启动生命周期

> 本篇完整记录 BF1 客户端主状态机、原生 `Host`（State 5）与 `Join`（State 14）切换序列、`fb::Main` 本地服停服栅栏、`Server::start` 以及零售端 `createServerBackend` 后端表的实证逆向结果。

---

## 1. `ClientState` 枚举定义（实测自 `TypeInfoData 0x143E1EEB0`）

| 枚举值 | 名称 | 实机含义 |
|---:|---|---|
| `0` | `ClientState_WaitingForStaticBundleLoad` | 等待静态资源包加载 |
| `1` | `ClientState_LoadProfileOptions` | 加载本地配置 |
| `2` | `ClientState_LostConnection` | 断线恢复 |
| `3` | `ClientState_WaitingForUnload` | 等待关卡卸载 |
| `4` | `ClientState_Startup` | 初始化 |
| `5` | **`ClientState_StartServer`** | **启动本地监听服务器（Host）** |
| `6` | `ClientState_WaitingForLevel` | 等待服务端下发关卡信息 |
| `7` | `ClientState_StartLoadingLevel` | 开始加载关卡资源 |
| `8` | `ClientState_WaitingForLevelLoaded` | 等待关卡加载完成 |
| `9` | `ClientState_WaitingForLevelLink` | 等待实体链接 |
| `10` | `ClientState_LevelLinked` | 实体链接完成 |
| `11` | **`ClientState_WaitingForGhosts`** | **接收并解码首批 Ghost 实体流** |
| `12` | **`ClientState_Ingame`** | **稳态（主菜单 Frontend 与局内实战均为 `12`！）** |
| `13` | `ClientState_LeaveIngame` | 离开当前关卡并断开网络 |
| `14` | **`ClientState_ConnectToServer`** | **直连远端服务器（Join）** |
| `15` | `ClientState_ShuttingDown` | 正在退出 |
| `16` | `ClientState_Shutdown` | 已退出 |
| `17` | `ClientState_None` | 空状态 |

> **关键认知**：进入主菜单后游戏并不是停在某个“Menu”状态，而是已经启动了本地 `Levels/Frontend/Frontend` 服务器并稳态运行于 **`ClientState_Ingame (12)`**！

---

## 2. `Client::updateState` 与原生 Host / Join 状态切换

### 2.1 唯一 AOB 与动态解析链
1. **`Client::updateState`**（`RVA 0xB4B640`，跳转表 `0x140B4BC8C`）：
   - 签名：`int __fastcall(void* client, void* updateInfo, int currentState)`
   - 唯一 AOB：
     ```text
     40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 60 01 00 00 48 C7 44 24 40 FE FF FF FF 48 89 9C 24
     ```
   - 在 `va + 0x47B..+0x487` 处指令为 `lea rcx, [rsi+0x408]; call rel32`，可直接解出 **`fb::String::assign`**（`0x14030DB40 -> 0x14463ADB0`，签名 `void* __fastcall(void* fbStr, const char* cstr, uint32_t len)`）。
2. **`Client::onMessage` Host 分支锚点**（`0x140B3FB37`）：
   - 唯一 AOB：
     ```text
     E8 ?? ?? ?? ?? 48 8B 8F D0 03 00 00 E8 ?? ?? ?? ?? 48 8D 8F D0 03 00 00 E8 ?? ?? ?? ?? 48 8D 56 30 48 8D 8F D0 03 00 00 E8 ?? ?? ?? ??
     ```
   - 从该锚点可零硬编码解出 3 个原生函数：
     - `+0x00` `CALL` → **`Client::prepareTransition(client)`**（`0x140B3EC90 -> 0x145D021B0`）：断开当前会话、通知 `[client+0x118]->vfunc[0x30]()`、向状态队列入队 `State 13`；
     - `+0x18` `CALL` → **`LevelSetup::clear(client + 0x3D0)`**（`0x140D0D490 -> 0x146260EE0`）；
     - `+0x47` 尾随 `mov dword ptr [rdi+0x45c], 1; mov edx, 5; jmp rel32` → 目标处 `mov rcx, rdi; call rel32` → **`Client::requestStateChange(client, targetState)`**（`0x140B43EF0 -> 0x145D05390`）。

### 2.2 `Client` 关键成员偏移
| 偏移 | 含义 | 说明 |
|---:|---|---|
| `+0x128` | `ISocketManagerFactory*` | 离线模式默认为 `NULL`；`ClientNetwork::init` 在 `socketType == 1` 时调用其 `vtable[0]()` |
| `+0x3D0` | `LevelSetup` | `+0x00` 为地图路径 `fb::String`（如 `"Levels/MP/MP_Amiens/MP_Amiens"`） |
| `+0x408` | `fb::String password` | 建房或直连密码 |
| `+0x410` | `fb::String serverIp` | `State 14` 直连目标地址（如 `"127.0.0.1:25200"`） |
| `+0x45C` | `uint32_t serverMode` | `1` = 多人监听服务器（Host），`3` = 远端客户端（Join） |
| `+0x465` | `uint8_t isLocalHostOnly` | `1` 会强制使用内存态 `MemorySocketManager`；真实 UDP 联机须置 `0` |
| `+0x466` | `uint8_t isPeer` | 真实 UDP 联机置 `0` |
| `+0x470` | `fb::Main*` | `[obj+0x48]` 为当前存活的 `fb::Server*`；`vfunc[0x50]()` 判断服务器是否仍在运行，**`vfunc[0x68]()` 为 `fb::Main::requestStopServer()`** |
| `+0x488` | `ClientNetwork*` | `[cnet+0x110]` 为连接状态（`2=Connecting, 3=Connected, 4=Disconnected`），`[cnet+0x114]` 为 `SecureReason` |

### 2.3 必须遵守的停服栅栏（避免 `State 5` 永久自旋）
主菜单本身运行着 Frontend 本地服，若直接调用 `prepareTransition` + `requestStateChange(5)`，Frontend 本地服线程并不会退出，`State 5` 会在 `[client+0x470]->vfunc[0x50]()` 上永久自旋等待 `[fb::Main+0x48] == 0`。

**完整正确切换序列（在 `Client::updateState` 引擎主线程回调中执行）**：
1. 调用 `Client::prepareTransition(client)`（入队 `State 13` 卸载 Frontend）；
2. 调用 `fb::Main::requestStopServer()`（`[client+0x470]->vfunc[0x68]()`，`0x1402EA030 -> 0x144601590 -> 0x14628D980`），通知 Frontend 本地服线程退出并清空 `[fb::Main+0x48]`；
3. 调用 `LevelSetup::clear(client + 0x3D0)`；
4. 使用 `fb::String::assign` 写入地图路径（Host）或清空地图并写入 `serverIp`（Join）及 `password`；
5. 写入 `client+0x465/+0x466 = 0x0000` 与 `client+0x45C = 1 (Host)` 或 `3 (Join)`；
6. 调用 `Client::requestStateChange(client, 5)`（Host）或 `Client::requestStateChange(client, 14)`（Join）。

---

## 3. `Client::startLocalServer`、`Server::start` 与 `createServerBackend`

### 3.1 零售端服务端后端表（`createServerBackend`, `RVA 0x6FF2740`）
- 唯一 AOB：
  ```text
  53 48 83 EC 20 4C 8D 0D ?? ?? ?? ?? 48 63 D9 49 89 D2 4D 8B 0C D9 4D 85 C9 75 08 31 C0
  ```
- 签名：`void* __fastcall(int backendType, void* arena, void* cfg)`，索引全局工厂表 `0x1439F58B8[backendType]`：
  - `Backend[0]` (`Lan`) = **`NULL`**
  - `Backend[1]` (`Blaze`) = **`NULL`**
  - `Backend[2]` (`Peer`) = **`NULL`**
  - `Backend[3]` (`Local`) = **`0x1414FB040`**（`0x1478F2590`，完整可用、零 Blaze 依赖）
  - `Backend[4]` (`Playground`) = `0x1414FAE00`
  - `Backend[5]` (`FrontEnd`) = `0x1414FAF20`
- `chooseBackendType(ServerSpawnInfo*)`（`0x1414FF480`）：当 `isLocalHostOnly=0, isPeer=0, isFrontend=0` 时返回 `0 (Backend_Lan)`，零售版直接返回 `NULL` 并在 `0x147025D45` 崩溃。
- **解法**：Hook `createServerBackend`，在 `Hosting` 模式下将 `backendType < 3` 重定向为 `3 (Backend_Local)`。

### 3.2 `Server::start`（`RVA 0x62B5E70`）与 `ServerSpawnInfo`
- 唯一 AOB：
  ```text
  55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 00 FE FF FF 48 81 EC 00 03 00 00 48 C7 44 24 68 FE FF FF FF
  ```
- 签名：`uint8_t __fastcall(void* server, void* spawnInfo, void* startParams, void* a4, void* a5)`
- 关键偏移：
  - `spawnInfo + 0x25`：`isLocalHostOnly`（清 `0` 可防止服务端强行回落 `"127.0.0.1"`）；
  - **`spawnInfo + 0x29`：`isFrontend`**（**必须检测**！当 `isFrontend != 0` 时说明正在启动主菜单本地服，Hook 必须直接放行，避免把 Frontend 劫持到 UDP 上）；
  - `startParams + 0x08`：传入的 `ISocketManager*`。若为空或仍指向 `MemorySocketManager`，服务端不会绑定真实 UDP；将其替换为真实 UDP `ISocketManager*`，并在 `[server + 0x190] == 0` 时同步登记所有权（`Server::~Server` 会自动调 `destroy()` 析构，无内存泄漏亦无重复释放）。
- 关卡模式注入：`Client::startLocalServer`（`0x145D5FD91`）会自动读取 `GameSettings.DefaultLayerInclusion`（`[GameSettings + 0x98]`，如 `"GameMode=Conquest0"`）并调用 `LevelSetup::setInclusionOptions`（`0x140AE3970`）。
