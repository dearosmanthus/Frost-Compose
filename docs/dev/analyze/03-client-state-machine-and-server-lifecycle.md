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

---

## 4. `ServerGameContext`、消息总线与零售端存活/裁剪边界（2026-12-09 实测）

### 4.1 服务端根上下文与 `MessageManager` 无绕过直派发（2026-12-09 双开实证）
- **`ClientGameContext::s_context`**：全局指针 `0x1437F7758`（`+0x10` 共享 `MessageManager*`、`+0x30 ClientLevel*`、`+0x68 ClientPlayerManager*`）。
- **`ServerGameContext::s_context`**：全局指针 `0x1439C92E0`（`+0x10 MessageManager*`、`+0x30 ServerLevel*`、`+0x68 ServerPlayerManager*`、`+0x70 ServerPeer*`；注意纯远端客户端 `State 14` 关停本地 Frontend 后该指针为 `0`，判 Frontend 不可将空关卡名视作 Frontend）。
- **`MessageManager::dispatchMessage`（`0x1402F8E00 -> 0x144618520 -> 0x144618260`）返回地址校验与合规直派发**：
  - `0x144618520` 与 `0x144618260` 均会经 `0x140B4BCD0` 校验调用方返回地址是否位于主模块内，外部 DLL 直接调用会被静默丢弃。
  - **合规零绕过解法**：直接在安全引擎线程遍历 `MessageManager + 0x88`（`head`）/ `+0x98`（`root`）类别 RB-Tree（键为有符号 `int32_t` `category` 于节点 `+0x20`，监听器 RB-Tree 位于 `+0x30`，调用原生 `rb_tree_increment` `0x1402F5AB0` 步进，并按 `+0x10` 维护消息原子引用计数，逐项调用 `listener->onMessage(msg)`），全程不修补 `0x140B4BCD0`。

### 4.2 不断连切图 / 跨模式切换（`ServerLoadLevelMessage`，双开实机 PASS）
- `fb::Server` 在 `0x14628DBF0` 拦截 `category == 0xC6E40BA0 ("Server")` 后进入 **`fb::Server::onServerMessage`（`0x140D19D60`）**，原生处理 **`ServerLoadLevelMessage`（`cat=0xC6E40BA0, type=0xF8429A0E`，构造器 `0x14BBD7F00`，`+0x30` 为目标 `LevelSetup`）**。
- **关键实测细节**：
  - `LevelSetup` 不可在栈上零初始化后直接传入 `LevelSetup::clear`（`+0x28` 需要 Frostbite 合法空数组哨兵），须基于引擎已构造的 `client + 0x3D0`（`0x38` 字节）调用 `LevelSetup::clear` → `fb::String::assign` → `LevelSetup::setInclusionOptions`（`0x145B8E600`）后拷贝至 `msg + 0x30`；
  - `ServerLoadLevelMessage` 监听器挂接在 `ClientGameContext + 0x10` 共享 `MessageManager`（实测 `listeners = 16`）；派发后 Host 与已连接远端 Client 均自动经历 `12 -> 13 -> 6 -> 7 -> 8 -> 9 -> 10 -> 11 -> 12`，**`MP_Amiens / Conquest0 -> MP_Forest / Rush0` 跨模式切图双开实测 PASS，远端客户端零断连、零重连（`join_triggers_fired = 1`）**。

### 4.3 远端客户端安全退房（`ClientNetwork::disconnect`）
- 对**房主（存在本地 `fb::Server`，`client + 0x110 != 0`）**：`Stop` 走 `Client::prepareTransition` → `fb::Main::requestStopServer` → 恢复 `client + 0x3D0 = "Levels/Frontend/Frontend"`、`+0x465 = 1, +0x466 = 0, +0x45C = 1` → `requestStateChange(5)`（`[13 -> 5]`）。
- 对**远端客户端（`client + 0x110 == 0` 或 `serverMode == 3`）**：**严禁直接调用 `Client::prepareTransition`（`0x145D021B0 -> 0x145D01ED0`）**——当 `client + 0x110 == 0` 时 `Client::destroyNetwork` 会额外销毁 `[client + 0xC8]` 与 `[client + 0x130]`，导致后续重连本地 Frontend 在 `state=6` 挂死并触发 `0x146986195`（`[rcx+0x7060]`）空指针崩溃。
- **正解**：直接调用 `ClientNetwork::disconnect(cnet, 0)`（`0x140C51090`，可由 `prepareTransition -> destroyNetwork` 动态派生）并继续执行原始 `Client::updateState`，由引擎自身状态机关闭 UDP 并平滑退回 `Levels/Frontend/Frontend`（`mode=idle, active_sockets=0`，双开被踢/封禁实测 PASS）。

### 4.4 零售客户端裁剪边界（管理 / 解锁 / 玩家名）
- **原版局内 Admin UI 与专服管理消息**：
  - BF1 官方局内 Admin 菜单完全由 `Blaze::Rsp::*` / `PresenceRsp*` / Sparta 驱动，离线态无本地 Frostbite Admin UI 控件；
  - `ServerMapSequencerSwitchingLevelsMessage`（`0x2F39C42D`）、`ServerGameManagerKickPlayerMessage`（`0x016BC38F`）、`ServerAdminBanPlayerMessage`（`0x1896A9FA`）、`ServerGameAdministrationMovePlayerRequestedMessage`（`0x4848DE79`）在零售 `BF1OFFLINE.exe` 中仅保留 RTTI 构造器，运行时处理器已被裁剪（0 命中）。
- **零售端真正存活的管理与解锁原语**：
  - 换边：`ServerPlayerSwitchTeamMessage`（`cat=0xF3C93DD3, type=0xDAC6CEB7`，15 处活体处理器）；
  - 管理员喊话：`UINetworkAdminYellMessage`（`cat=0x89062F07, type=0x9D10817F`，默认实例 `0x143A1BDC0`，双开实测直派发命中 `listeners = 1`）；
  - 踢人 / 封禁：Sidecar 控制面通知远端客户端触发 `ClientNetwork::disconnect(cnet, 0)` + 房主本地 `AdminManager` 封禁表拒入 + 非回环 IPv4 UDP 封堵；
  - **全解锁四层闭环（实机人工全兵种/武器/载具验收 PASS）**：`SyncedBFSettings.AllUnlocksUnlocked (+0xD8)`、`BFSettings.DisableIgnoreAllUnlocked (+0x2B)`、`ServerSettings.UnlockResolver (+0x145)` 在零售端均无解锁判定读取；离线全解锁必须由四层可逆原语共同完成：
    1. **瞬时 `ServerSettings.IsRanked (+0x144)` 保护（禁止全局置 `false`！）**：`ServerSettings.IsRanked` 默认 `true`，会在 `ServerUnlockSystem::updatePlayer`（`0x148066770`）中硬跳过 `All` 分支；但**若全局置 `false`**，开服时 `ServerPlayerStatsManager` 会跳过玩家统计槽位分配，导致玩家部署触发 `ServerPlayerRespawnMessage`（`0xC935A574`）时在 `ServerMissionSystem::onPlayerRespawn`（`0x14150264A`）解引用空指针崩溃。正确做法是保持全局 `IsRanked = true`，仅 Hook `ServerUnlockSystem::updatePlayer` 在调用瞬间置 `false` 并于返回后立即恢复；
    2. **`EntitlementChecker::hasEntitlement`（`0x14157C430 -> 0x147A786B0`）**：`ServerUnlockSystem` 的 `All` 分支仍对 1,091 个 EA 权益标签（覆盖 1,202 / 2,767 项等级/战争债券/DLC 武器）调用该方法；Hook 在 `Hosting && all_unlocks` 时返回 `1`；
    3. **`ServerUnlockSystem::addPlayer`（`0x148062180`）→ `updatePlayer`（`0x148066770`）+ `ServerUnlockSystemSetupMessage(All)`（`cat=0x5DA10995, type=0xD43CFE59`, `0=All`）**：离线 `Backend_Local` 下 Blaze 从不派发 `ServerPlayerStatsLoadedMessage`，导致 `updatePlayer` 永不执行；Hook `addPlayer` 在原始调用后置 `[usys+0xECB0]=0` 并同步补调 `updatePlayer`，实测 `PlayerUnlockEntry` 与 `ServerPlayer+0x1CD8` 点亮 **2,765 / 2,767** 位（仅余 2 个 `hidden=1` 内部项）并经 `ServerPlayer::setUnlocks` 同步至客户端 `ClientPlayer+0x1D00`；
    4. **`ClientPersistence::findAssignmentForUnlock`（`0x147EE82D0`）**：即使全位图已点亮，客户端装备 UI 仍单独通过该函数（全程序仅 `hasWeaponAssignment` `0x147EECCA0` 与 `ClientAssignmentInfoEntity::update` `0x147EEFBAA` 两处调用）对分组 `5 / 0xC` 的任务/挑战武器显示 `0%` 锁；Hook 在 `(Hosting && all_unlocks) || Joining` 时返回 `nullptr` 解除任务 UI 门禁（`all_unlocks=false` 时完全保留 `ClientPlayer::isUnlockUnlocked` 原生位图校验）。
  - **管理员强制换边原语（`ServerPlayer::setTeamId` + Ghost 网络脏位同步）**：
    - 仅直接改写 `[sp + 0x1C34]` 并派发 `ServerPlayerSwitchTeamMessage`（`cat=0xF3C93DD3, type=0xDAC6CEB7`）不会置位 `ServerPlayer` 的 Ghost 网络同步脏位，导致 `ClientPlayer + 0x1C34` 与局内 HUD/部署界面/计分板均停留在旧阵营；
    - 真入口为 **`ServerPlayer::setTeamId`（`0x146365390`，`.link` 跳板 `0x140D53510`，1-of-1 AOB：`48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 8B B1 34 1C 00 00 89 D7 48 89 CB 39 F2 74 2C E8 ?? ?? ?? ?? 48 8B 8B 18 1D 00 00`，签名 `void __fastcall(void* server_player, uint32_t new_team_id)`）**；
    - 该函数在引擎线程直接绕过常规客户端失衡/冷却检查，完整执行：1) `Player::setTeamId`（`0x14622AAB0`）写入 `[sp + 0x1C34]`；2) 同步当前受控实体（`[sp + 0x1D18] + 0x148 -> vfunc[0]`）；3) **`ServerPlayer::onTeamChanged`（`0x14635FB20`）**遍历 `ServerPlayer` 扩展链（`[0x1439C9C60] vfunc[+0x18]`，处理小队/玩法逻辑）、在主模块内原生派发 `ServerPlayerSwitchTeamMessage` 并调用 **`markDirty(sp + 0x1CB0, 0x1)`（`0x140E6DC00`）** 置位 `TEAM_ID` Ghost 脏位，使 `ClientPlayer`（`0x140B75C1C`）通过网络即时同步新阵营；
  - **房间级限枪原语（Phase 3 实机验证 PASS）**：Hook `.link 0x141761160`（`ServerUnlockSystem::computeUnlockBitmask`，1-of-1 AOB `40 55 56 48 83 EC 38 48 63 81 B0 EC 00 00 48 8B F2 48 8B E9 83 F8 05`）可在 `ServerPlayer::setUnlocks` 同步前遍历 `[usys+0x200..0x208]`（2,767 项 `UnlockAssetBase*`，名称位于 `[ua+0x40]`），按规则清零受限位并置 `[entry+0x360]=1` 强制同步；局内热变更时遍历全部活体 `ServerPlayer*` 调用 `updatePlayer` 即刻生效；
  - **离线 `Backend_Local` 真名同步（Phase 3 实机验证 PASS，根除 `DEA-PC` 回退）**：`BF1OFFLINE.exe` 离线玩家名来源于 `fb::getLocalPlayerName`（`.xcode 0x14483AA00`，跳板 `0x1403713E0`，缓存 `GetComputerNameA` 于 `0x143790E30`，仅被名称哈希 `0x147D5DF85` 与玩家名读取 `0x147D5E101` 两处调用；1-of-1 AOB `48 83 EC 28 80 3D ?? ?? ?? ?? 00 75 3D 48 8D 54 24 30 48 8D 0D ?? ?? ?? ?? C7 44 24 30 10 00 00 00 FF 15`）。挂钩返回 Sidecar 校验通过的唯一 `player_name` 后，`ServerPlayer + 0x40` 与 `ClientPlayer + 0x40` 100% 同步真实玩家名，彻底消除 `DEA-PC` 计算机名回退。
