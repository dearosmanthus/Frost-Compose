# Battlefield 1 (Frostbite 3) 实证逆向分析与快速参考（`docs/dev/analyze/`）

> **定位**：面向 Frost Compose 核心维护者与原生模组开发者的高信噪比实证资料库。  
> **原则**：本目录内所有结构体偏移、虚表槽位、AOB 特征码、协议格式与时序数据，均已在真机运行态进程上实测验证，**零猜测、零第三方黑盒依赖、零个人路径或凭据信息**。

---

## 1. 目标二进制指纹（基线）

所有 RVA 均以 `ImageBase = 0x140000000` 为基准；生产代码应优先使用 AOB 特征码与相对跳转解析，而非硬编码 RVA。

| 组件 | 大小 (Bytes) | `TimeDateStamp` | SHA-256 | 签名与边界 |
|---|---:|---|---|---|
| `BF1OFFLINE.exe` | `208,568,744` | `0x5B92A7FA` | `60d78c35b790751205597f717c1a42d6358ee564a859e28ee920f253e63b4383` | EA/DICE 原厂签名；磁盘加壳（Denuvo），运行期于内存解包 |
| `dbdata.dll`（配对原件） | `1,060,264` | — | `80366388cacaa3ae59bcfae36ea47bed8e74dd0c814fb016136d7ceab5bd7fac` | EA/DICE 原厂签名；OriginSDK 10.6 激活通信层，仅 3 个序数导出 |
| `Core/Activation64.dll` | `980,488` | — | `109e6429fcfc6c29b318c69b0febaf4b17dda9965da65ed496028b46048c8e41` | EA 原厂激活模块 |

---

## 2. 文档导航

| 文档 | 核心内容 | 适用场景 |
|---|---|---|
| [01-offline-bootstrap-and-lsx.md](./01-offline-bootstrap-and-lsx.md) | 离线数据包 (Datapack) 只读 NTFS 联接布局、`dbdata.dll` 边界、`CREATE_SUSPENDED` 三段启动时序、Origin LSX v3 完整线协议与会话密钥推导 | 排查启动竞态、同机双开隔离、离线身份（`PersonaId`/`PlayerName`）与 LSX 通信问题 |
| [02-engine-reflection-and-settings.md](./02-engine-reflection-and-settings.md) | `TypeInfo` 运行期目录（14,473 类型）、`SettingsManager`（96 实例）内存布局、核心 `SystemSettings` 字段、零售 `ConsoleRegistry` 裁剪边界与 `CString` 堆释放陷阱 | 通过 `FcHostApi` 安全读写引擎设置、避免 `MemoryArena::free` 崩溃、排查反射与控制台命令问题 |
| [03-client-state-machine-and-server-lifecycle.md](./03-client-state-machine-and-server-lifecycle.md) | `ClientState` 枚举、`Client::updateState` 与 `Client::onMessage` 建房/直连序列、`fb::Main::requestStopServer()`、`Server::start` 与 `createServerBackend` 零售后端表 | 实现建房/进图/切图/直连状态切换、控制 `ServerSpawnInfo` 与无 Blaze 本地服务端启动 |
| [04-udp-socket-abi-and-ghost-bitstream.md](./04-udp-socket-abi-and-ghost-bitstream.md) | `ISocketManagerFactory` / `ISocketManager` / `ISocket` 完整 MSVC x64 虚表 ABI、MinGW vs MSVC ABI 避坑、Winsock2 UDP 实务、`SecureReason` 枚举与 Ghost 比特流容量对齐规则 | 实现自定义传输层/局域网联机、排查 `Receive Stream Mismatch` 与断线原因码 |

---

## 3. 通用探查与开发纪律（快速避坑）

1. **磁盘加壳 vs 运行期解包**：`BF1OFFLINE.exe` 在磁盘上受 Denuvo 保护，静态反汇编 `.text` 会看到加密乱码；任何代码扫描、反汇编或 AOB 验证都必须在进程进入运行态（Stage 1 解包完成、`.rdata` 出现明文 `ServerAuthoritativeBulletDamage`）后对活体内存执行，扫描时跳过 `.ooa` / `.trace` 节区。
2. **MinGW `g++` vs MSVC x64 C++ ABI**：Frost Compose 原生模组常用 MinGW-w64 UCRT64 `g++` 编译（Itanium C++ ABI），而 BF1 本体为 MSVC x64 ABI。**凡需暴露给 BF1 引擎调用的虚接口对象（如 `ISocket` / `ISocketManager`），严禁直接使用 C++ `virtual` 关键字**，必须采用手工 POD 虚表结构体（单槽 `scalar deleting destructor(this, flags)`，大结构体按值返回时显式以 `rdx` 接收隐藏返回缓冲区指针）。
3. **100% 可逆与只读原版目录**：绝不修改原版游戏目录、绝不写宿主机 `HKLM`、绝不将 UCRT `std::string::c_str()` 裸指针覆写到 Frostbite 会执行 `MemoryArena::free` 的 `CString` 字段中。
4. **先唯一 AOB + 前导字节校验再 Hook**：所有内联 Hook 统一经 `FcHostApi::hook_inline` 安装，并提供 `expect_bytes` 前导字节校验与完整卸载恢复。
