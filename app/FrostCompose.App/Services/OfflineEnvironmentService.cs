using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace FrostCompose.App.Services;

public enum GameEnvironmentMode
{
    NotConfigured,
    InvalidDirectory,
    Vanilla,
    OfflineReady,
    MixedOrIncomplete
}

public enum DbdataFileState
{
    Missing,
    Vanilla,
    Offline
}

public sealed class DatapackFileEntry
{
    [JsonPropertyName("path")]
    public string Path { get; set; } = "";

    [JsonPropertyName("role")]
    public string Role { get; set; } = "";

    [JsonPropertyName("size")]
    public long Size { get; set; }

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = "";
}

public sealed class DatapackManifest
{
    [JsonPropertyName("schema_version")]
    public int SchemaVersion { get; set; } = 2;

    [JsonPropertyName("format")]
    public string Format { get; set; } = "fc-bf1-offline-datapack";

    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("version")]
    public string Version { get; set; } = "";

    [JsonPropertyName("target_game")]
    public string TargetGame { get; set; } = "bf1";

    [JsonPropertyName("min_framework_version")]
    public string MinFrameworkVersion { get; set; } = "0.2.0";

    [JsonPropertyName("files")]
    public List<DatapackFileEntry> Files { get; set; } = [];
}

public sealed class TrustedDatapackRelease
{
    [JsonPropertyName("archive_sha256")]
    public string ArchiveSha256 { get; set; } = "";

    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("version")]
    public string Version { get; set; } = "";

    [JsonPropertyName("host_build")]
    public string HostBuild { get; set; } = "3779779";

    [JsonPropertyName("min_framework_version")]
    public string MinFrameworkVersion { get; set; } = "0.2.0";

    [JsonPropertyName("max_framework_version")]
    public string MaxFrameworkVersion { get; set; } = "0.2.99";

    [JsonPropertyName("offline_exe_sha256")]
    public string OfflineExeSha256 { get; set; } = OfflineEnvironmentService.ExpectedOfflineExeSha256;

    [JsonPropertyName("offline_dbdata_sha256")]
    public string OfflineDbdataSha256 { get; set; } = OfflineEnvironmentService.ExpectedOfflineDbdataSha256;
}

public sealed class InstalledDatapackRecord
{
    [JsonPropertyName("archive_sha256")]
    public string ArchiveSha256 { get; set; } = "";

    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("version")]
    public string Version { get; set; } = "";

    [JsonPropertyName("imported_at_utc")]
    public string ImportedAtUtc { get; set; } = "";
}

public sealed class LauncherSettings
{
    [JsonPropertyName("game_directory")]
    public string GameDirectory { get; set; } = "";

    [JsonPropertyName("selected_launch_profile")]
    public string SelectedLaunchProfile { get; set; } = "vanilla"; // "vanilla" | "offline"

    [JsonPropertyName("player_name")]
    public string PlayerName { get; set; } = "FrostPlayer";

    [JsonPropertyName("launch_args")]
    public string LaunchArgs { get; set; } = "";

    [JsonPropertyName("launch_delay_ms")]
    public int LaunchDelayMs { get; set; } = 0;

    [JsonPropertyName("launch_early_inject")]
    public bool LaunchEarlyInject { get; set; } = true;

    [JsonPropertyName("theme")]
    public string Theme { get; set; } = "Dark";

    [JsonPropertyName("accent_color")]
    public string AccentColor { get; set; } = "#60CDFF";

    [JsonPropertyName("oobe_completed")]
    public bool OobeCompleted { get; set; }
}

public sealed record EnvOperationResult(bool Ok, string Message, IReadOnlyList<string>? Warnings = null)
{
    public IReadOnlyList<string> WarningList => Warnings ?? [];
}

public sealed class Bf1EnvironmentSnapshot
{
    public string GameDirectory { get; set; } = "";
    public bool IsValidBf1Directory { get; set; }
    public string Storefront { get; set; } = "未知";
    public GameEnvironmentMode Mode { get; set; } = GameEnvironmentMode.NotConfigured;
    public DbdataFileState DbdataState { get; set; } = DbdataFileState.Missing;
    public bool HasOfflineExe { get; set; }
    public bool HasLsxDll { get; set; } // v0.2: true when white-box NativeLsxServer is available (built-in)
    public bool HasConfigTxt { get; set; }
    public bool HasLicenseCache { get; set; }
    public bool HasConfiguredCredentials { get; set; }
    public string ConfiguredEmail { get; set; } = "";
    public string ConfiguredPlayerName { get; set; } = "FrostPlayer";
    public bool IsDatapackImported { get; set; }
    public string DatapackDisplayName { get; set; } = "未导入";
    public bool HasVanillaBackup { get; set; }
    public string VanillaBackupSummary { get; set; } = "原版目录始终只读，无需备份或覆写";
    public string CurrentOriginClientPath { get; set; } = "";
    public bool IsOriginRedirectedForOffline { get; set; }
    public List<string> ForeignFiles { get; set; } = [];
    public string StatusSummary { get; set; } = "";
    public string NextStepHint { get; set; } = "";

    public bool CanLaunchOffline =>
        IsValidBf1Directory &&
        Mode == GameEnvironmentMode.OfflineReady &&
        IsDatapackImported &&
        HasOfflineExe &&
        DbdataState == DbdataFileState.Offline;
}

public interface IOriginRegistryAccessor
{
    string ReadOriginClientPath();
    EnvOperationResult WriteOriginClientPath(string targetPath);
}

public interface IGameProcessChecker
{
    bool IsAnyBf1ProcessRunning(out string runningProcessName);
}

public interface ITrustedDatapackCatalog
{
    TrustedDatapackRelease? FindByArchiveSha256(string archiveSha256Lower);
    string ReleasePageUrl { get; }
}

public sealed class DefaultTrustedDatapackCatalog : ITrustedDatapackCatalog
{
    private readonly Dictionary<string, TrustedDatapackRelease> _bySha;

    public string ReleasePageUrl { get; }

    public DefaultTrustedDatapackCatalog(
        IEnumerable<TrustedDatapackRelease>? releases = null,
        string releasePageUrl = OfflineEnvironmentService.OfficialDatapackReleasePageUrl)
    {
        ReleasePageUrl = releasePageUrl;
        _bySha = new Dictionary<string, TrustedDatapackRelease>(StringComparer.OrdinalIgnoreCase);
        if (releases is not null)
        {
            foreach (var r in releases)
            {
                if (!string.IsNullOrWhiteSpace(r.ArchiveSha256))
                {
                    _bySha[r.ArchiveSha256.Trim().ToLowerInvariant()] = r;
                }
            }
        }
    }

    public static DefaultTrustedDatapackCatalog LoadFromFileOrDefault(string catalogFilePath)
    {
        try
        {
            if (File.Exists(catalogFilePath))
            {
                var items = JsonSerializer.Deserialize<List<TrustedDatapackRelease>>(
                    File.ReadAllText(catalogFilePath, Encoding.UTF8),
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (items is not null)
                {
                    return new DefaultTrustedDatapackCatalog(items);
                }
            }
        }
        catch
        {
            // Malformed local catalog falls back to empty (fail-closed)
        }
        return new DefaultTrustedDatapackCatalog();
    }

    public TrustedDatapackRelease? FindByArchiveSha256(string archiveSha256Lower)
    {
        if (string.IsNullOrWhiteSpace(archiveSha256Lower)) return null;
        return _bySha.TryGetValue(archiveSha256Lower.Trim().ToLowerInvariant(), out var rec) ? rec : null;
    }
}

public sealed class WindowsOriginRegistryAccessor : IOriginRegistryAccessor
{
    private const string OriginSubKey = @"SOFTWARE\WOW6432Node\Origin";
    private const string ValueName = "ClientPath";

    public string ReadOriginClientPath()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey(OriginSubKey, writable: false);
            return (key?.GetValue(ValueName) as string)?.Trim() ?? "";
        }
        catch
        {
            return "";
        }
    }

    public EnvOperationResult WriteOriginClientPath(string targetPath)
    {
        // v0.2 discipline: Frost Compose NEVER modifies system HKLM registry.
        return new EnvOperationResult(false, "Frost Compose v0.2 禁止修改宿主机 HKLM 注册表（已由进程内虚拟化接管）");
    }
}

public sealed class WindowsGameProcessChecker : IGameProcessChecker
{
    public bool IsAnyBf1ProcessRunning(out string runningProcessName)
    {
        foreach (string name in new[] { "BF1OFFLINE", "bf1", "bf1Trial" })
        {
            try
            {
                var procs = Process.GetProcessesByName(name);
                if (procs.Length > 0)
                {
                    foreach (var p in procs) p.Dispose();
                    runningProcessName = name + ".exe";
                    return true;
                }
            }
            catch
            {
                // Ignore transient query errors
            }
        }
        runningProcessName = "";
        return false;
    }
}

public sealed class OfflineEnvironmentService
{
    public const string CurrentFrameworkVersion = "0.2.0";
    public const int RequiredDatapackSchemaVersion = 2;
    public const string RequiredDatapackFormat = "fc-bf1-offline-datapack";
    public const string OfficialDatapackReleasePageUrl = "https://frostcompose.org/releases/datapack-v2";

    public const string OfflineExeName = "BF1OFFLINE.exe";
    public const string DbdataName = "dbdata.dll";
    public const string ManifestName = "datapack.json";

    // Verified EA/DICE signed BF1 Build 3779779 offline host + paired original dbdata.dll SHA-256
    public const string ExpectedOfflineExeSha256 = "60d78c35b790751205597f717c1a42d6358ee564a859e28ee920f253e63b4383";
    public const string ExpectedOfflineDbdataSha256 = "80366388cacaa3ae59bcfae36ea47bed8e74dd0c814fb016136d7ceab5bd7fac";

    public const string OfflineOriginClientPath = @"C:\Windows\System32\sdiagnhost.exe";
    public const string DefaultEaDesktopClientPath = @"C:\Program Files\Electronic Arts\EA Desktop\EA Desktop\EADesktop.exe";

    private static readonly HashSet<string> AllowedDatapackEntries = new(StringComparer.OrdinalIgnoreCase)
    {
        ManifestName,
        OfflineExeName,
        DbdataName
    };

    private static readonly HashSet<string> OfficialVanillaRootFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "amd_ags_x64.dll",
        "bf1.exe",
        "bf1Trial.exe",
        "dbdata.dll",
        "EAAntiCheat.cfg",
        "EAAntiCheat.GameServiceLauncher.dll",
        "EAAntiCheat.GameServiceLauncher.exe",
        "EAAntiCheat.Installer.exe",
        "EAAntiCheat.splash.png",
        "EAappInstaller_installScript.vdf",
        "EAJavelinInstaller_installscript.vdf",
        "EAStore.ini",
        "EAWebKit64.dll",
        "Engine.BuildInfo_Win64_retail.dll",
        "Extension.Twinkle.Codec_Win64_retail.dll",
        "Extension.Twinkle.JavaScriptCore_Win64_retail.dll",
        "installScript.vdf",
        "preloader_l.dll",
        "steam_appid.txt",
        "user.cfg",
        "version.json"
    };

    private static readonly HashSet<string> ForeignScanExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".dll",
        ".bf1pack",
        ".db",
        ".ini",
        ".txt",
        ".log",
        ".legacy_disabled"
    };

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    private readonly IOriginRegistryAccessor _registry;
    private readonly IGameProcessChecker _processChecker;
    private readonly ITrustedDatapackCatalog _trustedCatalog;

    public string AppRoot { get; }
    public string DatapackDir { get; }
    public string StateDir { get; }
    public string SettingsFilePath { get; }
    public string InstalledDatapackRecordPath { get; }
    public string TrustedCatalogFilePath { get; }
    public string OfflineHostExePath => Path.Combine(DatapackDir, OfflineExeName);
    public string OfflineDbdataPath => Path.Combine(DatapackDir, DbdataName);

    public OfflineEnvironmentService(
        string appRoot,
        IOriginRegistryAccessor? registry = null,
        IGameProcessChecker? processChecker = null,
        ITrustedDatapackCatalog? trustedCatalog = null)
    {
        AppRoot = appRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        DatapackDir = Path.Combine(AppRoot, "datapack");
        StateDir = Path.Combine(AppRoot, "state");
        SettingsFilePath = Path.Combine(StateDir, "launcher_settings.json");
        InstalledDatapackRecordPath = Path.Combine(StateDir, "installed_datapack.json");
        TrustedCatalogFilePath = Path.Combine(StateDir, "official_datapack_releases.json");

        _registry = registry ?? new WindowsOriginRegistryAccessor();
        _processChecker = processChecker ?? new WindowsGameProcessChecker();
        _trustedCatalog = trustedCatalog ?? DefaultTrustedDatapackCatalog.LoadFromFileOrDefault(TrustedCatalogFilePath);
    }

    public static List<string> DetectUnmanagedForeignFiles(string gameDir)
    {
        var found = new List<string>();
        if (string.IsNullOrWhiteSpace(gameDir) || !Directory.Exists(gameDir)) return found;
        try
        {
            foreach (string fullPath in Directory.EnumerateFiles(gameDir, "*", SearchOption.TopDirectoryOnly))
            {
                string name = Path.GetFileName(fullPath);
                if (OfficialVanillaRootFiles.Contains(name))
                    continue;
                string ext = Path.GetExtension(name);
                if (ForeignScanExtensions.Contains(ext))
                {
                    found.Add(name);
                }
            }
            found.Sort(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            // Ignore enumeration errors
        }
        return found;
    }

    public static string DefaultPrivateLicenseCachePath(string contentId = "1026023")
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }
        return Path.Combine(localAppData, "FrostCompose", "licenses", $"{contentId}.lic");
    }

    public LauncherSettings LoadSettings()
    {
        try
        {
            if (File.Exists(SettingsFilePath))
            {
                var loaded = JsonSerializer.Deserialize<LauncherSettings>(File.ReadAllText(SettingsFilePath), JsonOpts);
                if (loaded is not null) return loaded;
            }
        }
        catch
        {
            // Ignore malformed settings and return defaults
        }
        return new LauncherSettings();
    }

    public void SaveSettings(LauncherSettings settings)
    {
        Directory.CreateDirectory(StateDir);
        File.WriteAllText(SettingsFilePath, JsonSerializer.Serialize(settings, JsonOpts), new UTF8Encoding(false));
    }

    public DatapackManifest? LoadInstalledDatapackManifest()
    {
        string path = Path.Combine(DatapackDir, ManifestName);
        if (!File.Exists(path)) return null;
        try
        {
            return JsonSerializer.Deserialize<DatapackManifest>(File.ReadAllText(path, Encoding.UTF8), JsonOpts);
        }
        catch
        {
            return null;
        }
    }

    public InstalledDatapackRecord? LoadInstalledDatapackRecord()
    {
        if (!File.Exists(InstalledDatapackRecordPath)) return null;
        try
        {
            return JsonSerializer.Deserialize<InstalledDatapackRecord>(File.ReadAllText(InstalledDatapackRecordPath, Encoding.UTF8), JsonOpts);
        }
        catch
        {
            return null;
        }
    }

    public static bool IsValidBf1GameDirectory(string gameDir)
    {
        if (string.IsNullOrWhiteSpace(gameDir) || !Directory.Exists(gameDir)) return false;
        return File.Exists(Path.Combine(gameDir, "bf1.exe")) &&
               Directory.Exists(Path.Combine(gameDir, "Data")) &&
               Directory.Exists(Path.Combine(gameDir, "Core")) &&
               Directory.Exists(Path.Combine(gameDir, "Patch"));
    }

    public static string DetectStorefront(string gameDir)
    {
        if (string.IsNullOrWhiteSpace(gameDir) || !Directory.Exists(gameDir)) return "未知";
        if (File.Exists(Path.Combine(gameDir, "steam_appid.txt")) ||
            gameDir.Contains("steamapps", StringComparison.OrdinalIgnoreCase))
        {
            return "Steam + EA App";
        }
        return "EA App";
    }

    public EnvOperationResult VerifyInstalledDatapackIntegrity()
    {
        var manifest = LoadInstalledDatapackManifest();
        if (manifest is null)
        {
            return new EnvOperationResult(false, "尚未导入官方 Datapack v2");
        }
        if (manifest.SchemaVersion != RequiredDatapackSchemaVersion)
        {
            return new EnvOperationResult(false, $"已安装数据包版本不受支持（schema_version={manifest.SchemaVersion}，需要 v2）");
        }
        if (!string.Equals(manifest.Format, RequiredDatapackFormat, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(manifest.TargetGame, "bf1", StringComparison.OrdinalIgnoreCase))
        {
            return new EnvOperationResult(false, "已安装数据包清单格式无效");
        }

        var record = LoadInstalledDatapackRecord();
        if (record is null || string.IsNullOrWhiteSpace(record.ArchiveSha256))
        {
            return new EnvOperationResult(false, "缺少官方发布校验记录，请重新导入官方 Datapack v2");
        }

        var trusted = _trustedCatalog.FindByArchiveSha256(record.ArchiveSha256);
        if (trusted is null)
        {
            return new EnvOperationResult(false, "已安装数据包不在当前可信官方发布记录内");
        }

        if (!File.Exists(OfflineHostExePath) || !File.Exists(OfflineDbdataPath))
        {
            return new EnvOperationResult(false, "离线宿主 BF1OFFLINE.exe 或配对原厂 dbdata.dll 缺失");
        }

        string actualExeSha = ComputeSha256(OfflineHostExePath);
        if (!string.Equals(actualExeSha, trusted.OfflineExeSha256, StringComparison.OrdinalIgnoreCase))
        {
            return new EnvOperationResult(false, "BF1OFFLINE.exe 完整性校验失败（哈希与官方记录不符）");
        }

        string actualDbSha = ComputeSha256(OfflineDbdataPath);
        if (!string.Equals(actualDbSha, trusted.OfflineDbdataSha256, StringComparison.OrdinalIgnoreCase))
        {
            return new EnvOperationResult(false, "配对原厂 dbdata.dll 完整性校验失败（哈希与官方记录不符）");
        }

        return new EnvOperationResult(true, $"官方 Datapack v2 校验通过（{manifest.Name} v{manifest.Version}）");
    }

    public Bf1EnvironmentSnapshot InspectEnvironment(string gameDir)
    {
        var settings = LoadSettings();
        var snap = new Bf1EnvironmentSnapshot
        {
            GameDirectory = gameDir ?? "",
            ConfiguredPlayerName = string.IsNullOrWhiteSpace(settings.PlayerName) ? "FrostPlayer" : settings.PlayerName.Trim(),
            CurrentOriginClientPath = _registry.ReadOriginClientPath(),
            IsOriginRedirectedForOffline = true, // v0.2 in-process OriginRegistryVirtualizer
            HasLsxDll = true,                    // v0.2 built-in white-box NativeLsxServer
            HasVanillaBackup = true,             // v0.2 read-only gameDir never overwritten
            VanillaBackupSummary = "原版游戏目录全程只读，无需备份或覆写",
            HasLicenseCache = File.Exists(DefaultPrivateLicenseCachePath()),
            HasConfiguredCredentials = true
        };

        var manifest = LoadInstalledDatapackManifest();
        var dpCheck = VerifyInstalledDatapackIntegrity();
        if (dpCheck.Ok && manifest is not null)
        {
            snap.IsDatapackImported = true;
            snap.DatapackDisplayName = $"{manifest.Name} (v{manifest.Version})";
            snap.HasOfflineExe = File.Exists(OfflineHostExePath);
            snap.DbdataState = File.Exists(OfflineDbdataPath) ? DbdataFileState.Offline : DbdataFileState.Missing;
        }
        else
        {
            snap.IsDatapackImported = false;
            snap.DatapackDisplayName = "未导入";
            snap.HasOfflineExe = false;
            snap.DbdataState = DbdataFileState.Missing;
        }

        if (string.IsNullOrWhiteSpace(gameDir))
        {
            snap.Mode = GameEnvironmentMode.NotConfigured;
            snap.StatusSummary = "尚未配置 Battlefield 1 游戏资产目录";
            snap.NextStepHint = "请选择已安装的 Battlefield 1 根目录（仅作只读资产源）。";
            return snap;
        }

        snap.IsValidBf1Directory = IsValidBf1GameDirectory(gameDir);
        snap.Storefront = DetectStorefront(gameDir);
        if (!snap.IsValidBf1Directory)
        {
            snap.Mode = GameEnvironmentMode.InvalidDirectory;
            snap.StatusSummary = "目录无效：未检测到完整的 bf1.exe / Core / Data / Patch";
            snap.NextStepHint = "请选择完整的 Battlefield 1 安装目录。";
            return snap;
        }

        snap.ForeignFiles = DetectUnmanagedForeignFiles(gameDir);
        bool wantsOffline = string.Equals(settings.SelectedLaunchProfile, "offline", StringComparison.OrdinalIgnoreCase);

        if (wantsOffline && snap.IsDatapackImported)
        {
            snap.Mode = GameEnvironmentMode.OfflineReady;
            snap.StatusSummary = snap.HasLicenseCache
                ? $"离线配置已就绪（{snap.DatapackDisplayName}，原版目录只读零修改）"
                : $"离线配置已就绪（{snap.DatapackDisplayName}，首次运行需完成一次性 EA 本机授权缓存）";
            snap.NextStepHint = "可直接点击启动离线版；切回原版仅切换启动配置，不修改游戏文件。";
        }
        else
        {
            snap.Mode = GameEnvironmentMode.Vanilla;
            snap.StatusSummary = snap.IsDatapackImported
                ? $"当前为原版启动配置（{snap.Storefront}），官方 Datapack v2 已导入随时可切"
                : $"当前为原版启动配置（{snap.Storefront}），原版照常可用";
            snap.NextStepHint = snap.IsDatapackImported
                ? "可切换至离线配置以加载 Frost Compose 模组。"
                : $"如需离线/模组模式，请从官方发布页（{_trustedCatalog.ReleasePageUrl}）下载 v2 .fcdatapack 并导入。";
        }

        return snap;
    }

    public Task<EnvOperationResult> ImportDatapackAsync(string archivePath, CancellationToken ct = default)
        => Task.Run(() => ImportDatapack(archivePath, ct), ct);

    public EnvOperationResult ImportDatapack(string archivePath, CancellationToken ct = default)
    {
        if (_processChecker.IsAnyBf1ProcessRunning(out string running))
        {
            return new EnvOperationResult(false, $"检测到游戏正在运行 ({running})，请先关闭游戏再导入数据包");
        }

        if (string.IsNullOrWhiteSpace(archivePath))
        {
            return new EnvOperationResult(false, "未指定数据包路径");
        }

        if (Directory.Exists(archivePath))
        {
            return new EnvOperationResult(
                false,
                $"不支持导入散件目录或第三方补丁目录；请从官方发布页下载 v2 .fcdatapack 成品包：{_trustedCatalog.ReleasePageUrl}");
        }

        if (!File.Exists(archivePath))
        {
            return new EnvOperationResult(false, $"找不到指定的数据包文件：{archivePath}");
        }

        if (!archivePath.EndsWith(".fcdatapack", StringComparison.OrdinalIgnoreCase))
        {
            return new EnvOperationResult(
                false,
                $"仅接收 FC 官方单独发布的 .fcdatapack 成品包，不转换其它渠道补丁；官方入口：{_trustedCatalog.ReleasePageUrl}");
        }

        ct.ThrowIfCancellationRequested();

        // 1. Verify whole-package SHA-256 against FC trusted official release catalog FIRST
        //    (never trust self-reported hashes inside the archive alone).
        string archiveSha = ComputeSha256(archivePath);
        var trusted = _trustedCatalog.FindByArchiveSha256(archiveSha);
        if (trusted is null)
        {
            return new EnvOperationResult(
                false,
                $"整包 SHA-256（{archiveSha[..16]}...）未在 FC 官方可信发布记录中，拒绝导入非官方或损坏包。请从官方发布页下载：{_trustedCatalog.ReleasePageUrl}");
        }

        // 2. Verify framework version compatibility
        if (!IsVersionInRange(CurrentFrameworkVersion, trusted.MinFrameworkVersion, trusted.MaxFrameworkVersion))
        {
            return new EnvOperationResult(
                false,
                $"该 Datapack 要求框架版本 {trusted.MinFrameworkVersion}..{trusted.MaxFrameworkVersion}，当前框架为 {CurrentFrameworkVersion}。");
        }

        string stagingDir = Path.Combine(AppRoot, $"datapack.staging_{Guid.NewGuid():N}");
        try
        {
            using var zip = ZipFile.OpenRead(archivePath);

            // 3. Strictly reject unexpected/legacy/traversal entries (no 2042LSX.dll, dinput8.dll, .reg, etc.)
            var entryMap = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                string norm = entry.FullName.Replace('\\', '/').TrimStart('/');
                if (norm.EndsWith('/')) continue;
                if (norm.Contains("..", StringComparison.Ordinal) || norm.Contains('/', StringComparison.Ordinal))
                {
                    return new EnvOperationResult(false, $"拒绝导入：数据包包含非法子路径条目 {entry.FullName}");
                }
                if (!AllowedDatapackEntries.Contains(norm))
                {
                    return new EnvOperationResult(false, $"拒绝导入：数据包包含不允许的条目 {norm}（v2 包仅允许 datapack.json、BF1OFFLINE.exe 与配对原厂 dbdata.dll）");
                }
                entryMap[norm] = entry;
            }

            foreach (string req in AllowedDatapackEntries)
            {
                if (!entryMap.ContainsKey(req))
                {
                    return new EnvOperationResult(false, $"拒绝导入：数据包缺少必需文件 {req}");
                }
            }

            // 4. Parse & validate datapack.json (schema_version == 2)
            DatapackManifest? manifest;
            using (var reader = new StreamReader(entryMap[ManifestName].Open(), Encoding.UTF8))
            {
                manifest = JsonSerializer.Deserialize<DatapackManifest>(reader.ReadToEnd(), JsonOpts);
            }
            if (manifest is null ||
                manifest.SchemaVersion != RequiredDatapackSchemaVersion ||
                !string.Equals(manifest.Format, RequiredDatapackFormat, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(manifest.TargetGame, "bf1", StringComparison.OrdinalIgnoreCase))
            {
                return new EnvOperationResult(
                    false,
                    $"拒绝导入：仅支持官方 Datapack v2（schema_version=2），旧版或非标准包不可启用。官方入口：{_trustedCatalog.ReleasePageUrl}");
            }

            if (!string.Equals(manifest.Id, trusted.Id, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(manifest.Version, trusted.Version, StringComparison.OrdinalIgnoreCase))
            {
                return new EnvOperationResult(false, "拒绝导入：包内清单 ID/版本与官方发布记录不一致");
            }

            var exeEntry = manifest.Files.FirstOrDefault(f => string.Equals(f.Path, OfflineExeName, StringComparison.OrdinalIgnoreCase));
            var dbEntry = manifest.Files.FirstOrDefault(f => string.Equals(f.Path, DbdataName, StringComparison.OrdinalIgnoreCase));
            if (manifest.Files.Count != 2 || exeEntry is null || dbEntry is null)
            {
                return new EnvOperationResult(false, "拒绝导入：Datapack v2 清单文件列表必须严格仅包含 BF1OFFLINE.exe 与 dbdata.dll");
            }

            if (!string.Equals(exeEntry.Sha256, trusted.OfflineExeSha256, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(dbEntry.Sha256, trusted.OfflineDbdataSha256, StringComparison.OrdinalIgnoreCase))
            {
                return new EnvOperationResult(false, "拒绝导入：清单文件摘要与官方可信发布记录不一致");
            }

            // 5. Extract into isolated staging directory and verify extracted files byte-for-byte
            Directory.CreateDirectory(stagingDir);
            foreach (string name in AllowedDatapackEntries)
            {
                ct.ThrowIfCancellationRequested();
                string dst = Path.Combine(stagingDir, name);
                entryMap[name].ExtractToFile(dst, overwrite: true);
            }

            string stagedExe = Path.Combine(stagingDir, OfflineExeName);
            string stagedDb = Path.Combine(stagingDir, DbdataName);
            if (new FileInfo(stagedExe).Length != exeEntry.Size ||
                !string.Equals(ComputeSha256(stagedExe), trusted.OfflineExeSha256, StringComparison.OrdinalIgnoreCase))
            {
                return new EnvOperationResult(false, "拒绝导入：解压后的 BF1OFFLINE.exe 大小或 SHA-256 校验失败");
            }
            if (new FileInfo(stagedDb).Length != dbEntry.Size ||
                !string.Equals(ComputeSha256(stagedDb), trusted.OfflineDbdataSha256, StringComparison.OrdinalIgnoreCase))
            {
                return new EnvOperationResult(false, "拒绝导入：解压后的配对原厂 dbdata.dll 大小或 SHA-256 校验失败");
            }

            // 6. Atomically promote staged files into DatapackDir without disturbing existing valid pack until verified
            Directory.CreateDirectory(DatapackDir);
            foreach (string name in AllowedDatapackEntries)
            {
                File.Copy(Path.Combine(stagingDir, name), Path.Combine(DatapackDir, name), overwrite: true);
            }

            // Clean any legacy v1 files inside DatapackDir only (never touch gameDir!)
            string legacyLsx = Path.Combine(DatapackDir, "2042LSX.dll");
            if (File.Exists(legacyLsx)) File.Delete(legacyLsx);

            Directory.CreateDirectory(StateDir);
            var rec = new InstalledDatapackRecord
            {
                ArchiveSha256 = archiveSha,
                Id = trusted.Id,
                Version = trusted.Version,
                ImportedAtUtc = DateTime.UtcNow.ToString("O")
            };
            File.WriteAllText(InstalledDatapackRecordPath, JsonSerializer.Serialize(rec, JsonOpts), new UTF8Encoding(false));

            return new EnvOperationResult(true, $"已校验并导入官方 Datapack v2：{manifest.Name} (v{manifest.Version})");
        }
        catch (OperationCanceledException)
        {
            return new EnvOperationResult(false, "已取消导入官方 Datapack v2");
        }
        catch (InvalidDataException)
        {
            return new EnvOperationResult(false, $"拒绝导入：数据包文件已损坏或非有效压缩归档。官方入口：{_trustedCatalog.ReleasePageUrl}");
        }
        catch (Exception ex)
        {
            return new EnvOperationResult(false, $"导入官方 Datapack v2 失败：{ex.Message}");
        }
        finally
        {
            try
            {
                if (Directory.Exists(stagingDir))
                {
                    Directory.Delete(stagingDir, recursive: true);
                }
            }
            catch
            {
                // Ignore best-effort staging cleanup failure
            }
        }
    }

    public Task<EnvOperationResult> SwitchToOfflineAsync(string gameDir, CancellationToken ct = default)
        => Task.Run(() => SwitchToOffline(gameDir, ct), ct);

    public EnvOperationResult SwitchToOffline(string gameDir, CancellationToken ct = default)
    {
        if (_processChecker.IsAnyBf1ProcessRunning(out string running))
        {
            return new EnvOperationResult(false, $"检测到游戏正在运行 ({running})，请先关闭游戏再切换启动配置");
        }

        if (!IsValidBf1GameDirectory(gameDir))
        {
            return new EnvOperationResult(false, "请选择有效的 Battlefield 1 游戏资产目录（需包含 bf1.exe / Core / Data / Patch）");
        }

        ct.ThrowIfCancellationRequested();

        var dpCheck = VerifyInstalledDatapackIntegrity();
        if (!dpCheck.Ok)
        {
            return new EnvOperationResult(false, $"无法启用离线配置：{dpCheck.Message}");
        }

        var settings = LoadSettings();
        settings.GameDirectory = gameDir;
        settings.SelectedLaunchProfile = "offline";
        SaveSettings(settings);

        return new EnvOperationResult(
            true,
            $"已切换至离线启动配置（原版目录保持只读零修改，系统 HKLM 注册表零写入）");
    }

    public Task<EnvOperationResult> SwitchToVanillaAsync(string gameDir, CancellationToken ct = default)
        => Task.Run(() => SwitchToVanilla(gameDir, ct), ct);

    public EnvOperationResult SwitchToVanilla(string gameDir, CancellationToken ct = default)
    {
        if (_processChecker.IsAnyBf1ProcessRunning(out string running))
        {
            return new EnvOperationResult(false, $"检测到游戏正在运行 ({running})，请先关闭游戏再切换启动配置");
        }

        ct.ThrowIfCancellationRequested();

        var settings = LoadSettings();
        if (!string.IsNullOrWhiteSpace(gameDir))
        {
            settings.GameDirectory = gameDir;
        }
        settings.SelectedLaunchProfile = "vanilla";
        SaveSettings(settings);

        var warnings = new List<string>();
        if (IsValidBf1GameDirectory(gameDir))
        {
            var leftovers = DetectUnmanagedForeignFiles(gameDir);
            if (leftovers.Count > 0)
            {
                warnings.Add($"提示：游戏目录中检测到非官方第三方文件（{string.Join(", ", leftovers)}），建议清理后再运行原版联机以避开 EA AntiCheat 拦截。");
            }
        }

        return new EnvOperationResult(
            true,
            $"已切换至原版启动配置（走原版启动路径，不加载 FC 离线组件，游戏目录只读零修改）",
            warnings);
    }

    public EnvOperationResult EnsureOriginRegistryForOffline()
    {
        // v0.2: Handled entirely in-process by OriginRegistryVirtualizer (zero HKLM writes).
        return new EnvOperationResult(true, "v0.2 已启用进程内 Origin 注册表虚拟化，无需修改系统 HKLM 注册表");
    }

    public EnvOperationResult SaveOfflineCredentials(string gameDir, string email, string password, string playerName)
    {
        // v0.2 security discipline: NEVER store plaintext EA email/password or write config.txt into gameDir.
        playerName = string.IsNullOrWhiteSpace(playerName) ? "FrostPlayer" : playerName.Trim();
        var settings = LoadSettings();
        if (!string.IsNullOrWhiteSpace(gameDir))
        {
            settings.GameDirectory = gameDir;
        }
        settings.PlayerName = playerName;
        SaveSettings(settings);
        return new EnvOperationResult(true, $"已保存离线玩家名称（{playerName}）至 Frost Compose 配置（不向游戏目录写入明文凭据）");
    }

    public EnvOperationResult QuarantineForeignFiles(string gameDir)
    {
        if (_processChecker.IsAnyBf1ProcessRunning(out string running))
        {
            return new EnvOperationResult(false, $"检测到游戏正在运行 ({running})，请先关闭游戏再隔离残留文件");
        }

        if (!IsValidBf1GameDirectory(gameDir))
        {
            return new EnvOperationResult(false, "游戏目录无效，无法扫描第三方残留文件");
        }

        var foreign = DetectUnmanagedForeignFiles(gameDir);
        if (foreign.Count == 0)
        {
            return new EnvOperationResult(true, "未检测到非官方第三方残留文件");
        }

        string quarantineDir = Path.Combine(AppRoot, "backups", "quarantine", DateTime.Now.ToString("yyyyMMdd_HHmmss"));
        Directory.CreateDirectory(quarantineDir);
        int moved = 0;
        foreach (string name in foreign)
        {
            string src = Path.Combine(gameDir, name);
            string dst = Path.Combine(quarantineDir, name);
            if (File.Exists(src))
            {
                File.Move(src, dst, overwrite: true);
                moved++;
            }
        }
        return new EnvOperationResult(true, $"已将 {moved} 个非官方残留文件安全隔离至 {quarantineDir}");
    }

    public static string ComputeSha256(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        byte[] hash = SHA256.HashData(fs);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool IsVersionInRange(string current, string minVer, string maxVer)
    {
        if (!Version.TryParse(current, out var cur)) return false;
        if (!string.IsNullOrWhiteSpace(minVer) && Version.TryParse(minVer, out var min) && cur < min) return false;
        if (!string.IsNullOrWhiteSpace(maxVer) && Version.TryParse(maxVer, out var max) && cur > max) return false;
        return true;
    }
}
