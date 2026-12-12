using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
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
    public string OfflineExeSha256 { get; set; } = "";

    [JsonPropertyName("offline_dbdata_sha256")]
    public string OfflineDbdataSha256 { get; set; } = "";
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

    [JsonPropertyName("dev_mode")]
    public bool DevMode { get; set; }
}

public sealed class LauncherSettings
{
    [JsonPropertyName("game_directory")]
    public string GameDirectory { get; set; } = "";

    [JsonPropertyName("selected_launch_profile")]
    public string SelectedLaunchProfile { get; set; } = "vanilla"; // "vanilla" | "offline"

    [JsonPropertyName("player_name")]
    public string PlayerName { get; set; } = "FrostPlayer";

    [JsonPropertyName("configured_email")]
    public string ConfiguredEmail { get; set; } = "";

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
    public bool HasLsxDll { get; set; } // Built-in local NativeLsxServer
    public bool HasConfigTxt { get; set; }
    public bool HasLicenseCache { get; set; }
    public bool HasConfiguredCredentials { get; set; }
    public string ConfiguredEmail { get; set; } = "";
    public string ConfiguredPlayerName { get; set; } = "FrostPlayer";
    public bool IsDatapackImported { get; set; }
    public string DatapackDisplayName { get; set; } = "未导入";
    public bool HasVanillaBackup { get; set; }
    public string VanillaBackupSummary { get; set; } = "只读挂载游戏目录，无需备份";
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
    public int Count => _bySha.Count;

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
                if (IsValidSha256Hex(r.ArchiveSha256) &&
                    IsValidSha256Hex(r.OfflineExeSha256) &&
                    IsValidSha256Hex(r.OfflineDbdataSha256))
                {
                    _bySha[r.ArchiveSha256.Trim().ToLowerInvariant()] = r;
                }
            }
        }
    }

    public static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string s = value.Trim();
        if (s.Length != 64) return false;
        foreach (char c in s)
        {
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    public static bool TryParseReleasesJson(string json, out List<TrustedDatapackRelease> releases)
    {
        releases = [];
        if (string.IsNullOrWhiteSpace(json)) return false;
        try
        {
            var items = JsonSerializer.Deserialize<List<TrustedDatapackRelease>>(
                json,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (items is null) return false;
            foreach (var item in items)
            {
                if (item is not null &&
                    IsValidSha256Hex(item.ArchiveSha256) &&
                    IsValidSha256Hex(item.OfflineExeSha256) &&
                    IsValidSha256Hex(item.OfflineDbdataSha256))
                {
                    releases.Add(item);
                }
            }
            return releases.Count > 0;
        }
        catch
        {
            return false;
        }
    }

    public static DefaultTrustedDatapackCatalog LoadFromFileOrDefault(string catalogFilePath)
    {
        try
        {
            if (File.Exists(catalogFilePath))
            {
                string raw = File.ReadAllText(catalogFilePath, Encoding.UTF8);
                if (TryParseReleasesJson(raw, out var items))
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
        return new EnvOperationResult(false, "已启用进程内虚拟化，禁止写入宿主机 HKLM 注册表");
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
    public const string OfficialDatapackReleasePageUrl = "https://github.com/siilm/Frost-Compose";
    public const string OfficialDatapackCatalogUrl = "https://raw.githubusercontent.com/siilm/Frost-Compose/main/official_datapack_releases.json";
    public const string OfficialDatapackCatalogFallbackUrl = "https://gitee.com/siilm/frost-compose-release/raw/master/official_datapack_releases.json";

    public const string OfflineExeName = "BF1OFFLINE.exe";
    public const string DbdataName = "dbdata.dll";
    public const string ManifestName = "datapack.json";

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

    private static readonly HttpClient SharedHttpClient = CreateHttpClient();

    private readonly IOriginRegistryAccessor _registry;
    private readonly IGameProcessChecker _processChecker;
    private readonly Func<string, CancellationToken, Task<string>>? _remoteCatalogFetcher;
    private readonly bool _allowRemoteRefresh;
    private readonly object _catalogLock = new();
    private ITrustedDatapackCatalog _trustedCatalog;

    public bool DevMode { get; }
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
        ITrustedDatapackCatalog? trustedCatalog = null,
        bool devMode = false,
        Func<string, CancellationToken, Task<string>>? remoteCatalogFetcher = null)
    {
        DevMode = devMode;
        AppRoot = appRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        DatapackDir = Path.Combine(AppRoot, "datapack");
        StateDir = Path.Combine(AppRoot, "state");
        SettingsFilePath = Path.Combine(StateDir, "launcher_settings.json");
        InstalledDatapackRecordPath = Path.Combine(StateDir, "installed_datapack.json");
        TrustedCatalogFilePath = Path.Combine(StateDir, "official_datapack_releases.json");

        _registry = registry ?? new WindowsOriginRegistryAccessor();
        _processChecker = processChecker ?? new WindowsGameProcessChecker();
        _remoteCatalogFetcher = remoteCatalogFetcher;
        // Fetch from GitHub, then Gitee by default, or whenever an explicit fetcher is injected;
        // preserve static custom test catalogs when no remote fetcher is supplied.
        _allowRemoteRefresh = remoteCatalogFetcher is not null || trustedCatalog is null;
        _trustedCatalog = trustedCatalog ?? DefaultTrustedDatapackCatalog.LoadFromFileOrDefault(TrustedCatalogFilePath);
    }

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("FrostCompose/0.2");
        return client;
    }

    private ITrustedDatapackCatalog CurrentCatalog
    {
        get { lock (_catalogLock) return _trustedCatalog; }
    }

    public async Task<EnvOperationResult> RefreshTrustedCatalogAsync(CancellationToken ct = default)
    {
        if (!_allowRemoteRefresh)
        {
            return new EnvOperationResult(true, "使用本地静态发布记录");
        }

        string? envUrl = Environment.GetEnvironmentVariable("FC_DATAPACK_CATALOG_URL");
        string[] urls = !string.IsNullOrWhiteSpace(envUrl)
            ? [envUrl.Trim()]
            : [OfficialDatapackCatalogUrl, OfficialDatapackCatalogFallbackUrl];

        string? lastError = null;
        foreach (string url in urls)
        {
            try
            {
                using var request = CancellationTokenSource.CreateLinkedTokenSource(ct);
                request.CancelAfter(TimeSpan.FromSeconds(10));
                string json = _remoteCatalogFetcher is not null
                    ? await _remoteCatalogFetcher(url, request.Token)
                    : await SharedHttpClient.GetStringAsync(url, request.Token);
                ct.ThrowIfCancellationRequested();
                if (!DefaultTrustedDatapackCatalog.TryParseReleasesJson(json, out var releases))
                {
                    lastError = "仓库返回的发布记录格式无效或为空";
                    continue;
                }

                var updated = new DefaultTrustedDatapackCatalog(releases, CurrentCatalog.ReleasePageUrl);
                Directory.CreateDirectory(StateDir);
                string temp = TrustedCatalogFilePath + $".{Guid.NewGuid():N}.tmp";
                try
                {
                    File.WriteAllText(temp, json, new UTF8Encoding(false));
                    lock (_catalogLock)
                    {
                        File.Move(temp, TrustedCatalogFilePath, overwrite: true);
                        _trustedCatalog = updated;
                    }
                }
                finally { File.Delete(temp); }
                string source = url == OfficialDatapackCatalogFallbackUrl ? "Gitee" :
                    url == OfficialDatapackCatalogUrl ? "GitHub" : "自定义源";
                return new EnvOperationResult(true, $"已从 {source} 同步 {releases.Count} 条可信数据包记录");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                lastError = "请求超时（10 秒）";
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        return new EnvOperationResult(false, $"无法同步可信数据包发布记录：{lastError}");
    }

    public (string ExpectedExeSha256, string ExpectedDbdataSha256) GetExpectedInstalledHashes()
    {
        var record = LoadInstalledDatapackRecord();
        if (record is null || string.IsNullOrWhiteSpace(record.ArchiveSha256)) return ("", "");
        var trusted = CurrentCatalog.FindByArchiveSha256(record.ArchiveSha256);
        return trusted is null ? ("", "") : (trusted.OfflineExeSha256, trusted.OfflineDbdataSha256);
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

    public static string DefaultEaDlfLicensePath(string contentId = "1026023")
    {
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            return "";
        }
        return Path.Combine(programData, "Electronic Arts", "EA Services", "License", $"{contentId}.dlf");
    }

    public string EncryptedAuthPath => Path.Combine(StateDir, "ea_auth.dpapi");
    public string LicenseCachePath { get; set; } = DefaultPrivateLicenseCachePath();

    public static string DefaultEncryptedAuthPath()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }
        return Path.Combine(localAppData, "FrostCompose", "state", "ea_auth.dpapi");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[] ProtectDpapiCurrentUser(byte[] plainBytes)
    {
        IntPtr inPtr = Marshal.AllocHGlobal(plainBytes.Length);
        try
        {
            Marshal.Copy(plainBytes, 0, inPtr, plainBytes.Length);
            var inBlob = new DATA_BLOB { cbData = plainBytes.Length, pbData = inPtr };
            const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;
            if (!CryptProtectData(ref inBlob, "FrostComposeEA", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out var outBlob))
            {
                throw new InvalidOperationException($"CryptProtectData failed (Win32 error {Marshal.GetLastWin32Error()})");
            }
            try
            {
                byte[] encrypted = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, encrypted, 0, outBlob.cbData);
                return encrypted;
            }
            finally
            {
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }
        finally
        {
            Marshal.Copy(new byte[plainBytes.Length], 0, inPtr, plainBytes.Length);
            Marshal.FreeHGlobal(inPtr);
        }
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
        if (!File.Exists(OfflineHostExePath) || !File.Exists(OfflineDbdataPath))
        {
            return new EnvOperationResult(false, "尚未导入数据包或核心文件缺失（BF1OFFLINE.exe / dbdata.dll）");
        }

        var manifest = LoadInstalledDatapackManifest();
        if (DevMode)
        {
            string label = manifest is not null ? $"{manifest.Name} v{manifest.Version}" : "开发模式数据包";
            return new EnvOperationResult(true, $"开发模式已跳过数据包可信校验（{label}）");
        }

        if (manifest is null)
        {
            return new EnvOperationResult(false, "尚未导入数据包");
        }
        if (manifest.SchemaVersion != RequiredDatapackSchemaVersion)
        {
            return new EnvOperationResult(false, $"已安装数据包版本不受支持（schema_version={manifest.SchemaVersion}，与当前启动器不兼容）");
        }
        if (!string.Equals(manifest.Format, RequiredDatapackFormat, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(manifest.TargetGame, "bf1", StringComparison.OrdinalIgnoreCase))
        {
            return new EnvOperationResult(false, "已安装数据包清单格式无效");
        }

        var record = LoadInstalledDatapackRecord();
        if (record is null || string.IsNullOrWhiteSpace(record.ArchiveSha256))
        {
            return new EnvOperationResult(false, "缺少发布校验记录，请重新导入数据包");
        }

        var trusted = CurrentCatalog.FindByArchiveSha256(record.ArchiveSha256);
        if (trusted is null)
        {
            return new EnvOperationResult(false, "已安装数据包不在当前可信发布记录内");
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

        return new EnvOperationResult(true, $"数据包校验通过（{manifest.Name} v{manifest.Version}）");
    }

    public Bf1EnvironmentSnapshot InspectEnvironment(string gameDir)
    {
        var settings = LoadSettings();
        var snap = new Bf1EnvironmentSnapshot
        {
            GameDirectory = gameDir ?? "",
            ConfiguredPlayerName = string.IsNullOrWhiteSpace(settings.PlayerName) ? "FrostPlayer" : settings.PlayerName.Trim(),
            CurrentOriginClientPath = _registry.ReadOriginClientPath(),
            IsOriginRedirectedForOffline = true,
            HasLsxDll = true,
            HasVanillaBackup = true,
            VanillaBackupSummary = "只读挂载游戏目录，无需备份",
            HasLicenseCache = File.Exists(LicenseCachePath) ||
                              (!string.IsNullOrWhiteSpace(DefaultEaDlfLicensePath()) && File.Exists(DefaultEaDlfLicensePath())),
            HasConfiguredCredentials = File.Exists(EncryptedAuthPath) || File.Exists(DefaultEncryptedAuthPath()) || !string.IsNullOrWhiteSpace(settings.PlayerName),
            ConfiguredEmail = settings.ConfiguredEmail ?? ""
        };

        var manifest = LoadInstalledDatapackManifest();
        var dpCheck = VerifyInstalledDatapackIntegrity();
        if (dpCheck.Ok)
        {
            snap.IsDatapackImported = true;
            snap.DatapackDisplayName = manifest is not null
                ? $"{manifest.Name} (v{manifest.Version})"
                : "开发模式数据包";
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
            snap.NextStepHint = "请选择已安装的 Battlefield 1 根目录。";
            return snap;
        }

        snap.IsValidBf1Directory = IsValidBf1GameDirectory(gameDir);
        snap.Storefront = DetectStorefront(gameDir);
        if (!snap.IsValidBf1Directory)
        {
            snap.Mode = GameEnvironmentMode.InvalidDirectory;
            snap.StatusSummary = "目录无效：未检测到Battlefield 1 实例";
            snap.NextStepHint = "请选择完整的 Battlefield 1 安装目录。";
            return snap;
        }

        snap.ForeignFiles = DetectUnmanagedForeignFiles(gameDir);

        if (snap.IsDatapackImported)
        {
            snap.Mode = GameEnvironmentMode.OfflineReady;
            snap.StatusSummary = snap.HasLicenseCache
                ? $"离线版已就绪（{snap.DatapackDisplayName}）"
                : $"离线版已就绪（{snap.DatapackDisplayName}，首次运行将自动获取本机授权缓存）";
            snap.NextStepHint = "可直接点击启动离线版。";
        }
        else
        {
            snap.Mode = GameEnvironmentMode.Vanilla;
            snap.StatusSummary = $"已识别游戏目录（{snap.Storefront}），尚未导入离线数据包";
            snap.NextStepHint = $"请导入离线数据包（发布页：{CurrentCatalog.ReleasePageUrl}）后启动离线版。";
        }

        return snap;
    }

    public async Task<EnvOperationResult> ImportDatapackAsync(string archivePath, CancellationToken ct = default)
    {
        EnvOperationResult? refreshRes = null;
        if (!DevMode && !string.IsNullOrWhiteSpace(archivePath) && File.Exists(archivePath))
        {
            string archiveSha = await Task.Run(() => ComputeSha256(archivePath), ct);
            if (CurrentCatalog.FindByArchiveSha256(archiveSha) is null)
            {
                refreshRes = await RefreshTrustedCatalogAsync(ct);
            }
        }

        var imp = await Task.Run(() => ImportDatapack(archivePath, ct), ct);
        if (!imp.Ok && refreshRes is not null && !refreshRes.Ok)
        {
            return new EnvOperationResult(false, $"{imp.Message}（{refreshRes.Message}）", imp.Warnings);
        }
        return imp;
    }

    public EnvOperationResult ImportDatapack(string archivePath, CancellationToken ct = default)
    {
        var catalog = CurrentCatalog;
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
                $"请选择压缩格式的数据包文件（.fcdatapack 或 .zip）；官方发布页：{catalog.ReleasePageUrl}");
        }

        if (!File.Exists(archivePath))
        {
            return new EnvOperationResult(false, $"找不到指定的数据包文件：{archivePath}");
        }

        if (!archivePath.EndsWith(".fcdatapack", StringComparison.OrdinalIgnoreCase) &&
            !archivePath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            return new EnvOperationResult(
                false,
                $"不支持的数据包文件格式，请选用 .fcdatapack 或 .zip 归档；发布页：{catalog.ReleasePageUrl}");
        }

        ct.ThrowIfCancellationRequested();

        string archiveSha = ComputeSha256(archivePath);
        TrustedDatapackRelease? trusted = null;
        if (!DevMode)
        {
            // 1. Verify whole-package SHA-256 against the synchronized release catalog FIRST.
            trusted = catalog.FindByArchiveSha256(archiveSha);
            if (trusted is null)
            {
                return new EnvOperationResult(
                    false,
                    $"整包 SHA-256（{archiveSha[..16]}...）未在可信发布记录中，请确保数据包来源可靠：{catalog.ReleasePageUrl}");
            }

            // 2. Verify framework version compatibility
            if (!IsVersionInRange(CurrentFrameworkVersion, trusted.MinFrameworkVersion, trusted.MaxFrameworkVersion))
            {
                return new EnvOperationResult(
                    false,
                    $"该 Datapack 要求框架版本 {trusted.MinFrameworkVersion}..{trusted.MaxFrameworkVersion}，当前框架为 {CurrentFrameworkVersion}。");
            }
        }

        string stagingDir = Path.Combine(AppRoot, $"datapack.staging_{Guid.NewGuid():N}");
        try
        {
            using var zip = ZipFile.OpenRead(archivePath);

            // 3. Reject unexpected/traversal entries in normal mode; in DevMode require core binaries and allow flat datapack entries.
            var entryMap = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                string norm = entry.FullName.Replace('\\', '/').TrimStart('/');
                if (norm.EndsWith('/')) continue;
                if (norm.Contains("..", StringComparison.Ordinal) || norm.Contains('/', StringComparison.Ordinal))
                {
                    return new EnvOperationResult(false, $"拒绝导入：数据包内含非法子路径条目 {entry.FullName}");
                }
                if (!DevMode && !AllowedDatapackEntries.Contains(norm))
                {
                    return new EnvOperationResult(false, $"拒绝导入：数据包内含意料之外的条目 {norm}");
                }
                if (AllowedDatapackEntries.Contains(norm))
                {
                    entryMap[norm] = entry;
                }
            }

            if (DevMode)
            {
                foreach (string req in new[] { OfflineExeName, DbdataName })
                {
                    if (!entryMap.ContainsKey(req))
                    {
                        return new EnvOperationResult(false, $"拒绝导入：数据包缺少必需文件 {req}");
                    }
                }
            }
            else
            {
                foreach (string req in AllowedDatapackEntries)
                {
                    if (!entryMap.ContainsKey(req))
                    {
                        return new EnvOperationResult(false, $"拒绝导入：数据包缺少必需文件 {req}");
                    }
                }
            }

            DatapackManifest? manifest = null;
            if (entryMap.TryGetValue(ManifestName, out var manifestZipEntry))
            {
                try
                {
                    using var reader = new StreamReader(manifestZipEntry.Open(), Encoding.UTF8);
                    manifest = JsonSerializer.Deserialize<DatapackManifest>(reader.ReadToEnd(), JsonOpts);
                }
                catch when (DevMode)
                {
                    manifest = null;
                }
            }

            if (!DevMode)
            {
                if (manifest is null ||
                    manifest.SchemaVersion != RequiredDatapackSchemaVersion ||
                    !string.Equals(manifest.Format, RequiredDatapackFormat, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(manifest.TargetGame, "bf1", StringComparison.OrdinalIgnoreCase))
                {
                    return new EnvOperationResult(
                        false,
                        $"拒绝导入：此数据包不受信任或版本不兼容。官方入口：{catalog.ReleasePageUrl}");
                }

                if (!string.Equals(manifest.Id, trusted!.Id, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(manifest.Version, trusted.Version, StringComparison.OrdinalIgnoreCase))
                {
                    return new EnvOperationResult(false, "拒绝导入：包内清单 ID/版本与可信发布记录不一致");
                }

                var exeEntry = manifest.Files.FirstOrDefault(f => string.Equals(f.Path, OfflineExeName, StringComparison.OrdinalIgnoreCase));
                var dbEntry = manifest.Files.FirstOrDefault(f => string.Equals(f.Path, DbdataName, StringComparison.OrdinalIgnoreCase));
                if (manifest.Files.Count != 2 || exeEntry is null || dbEntry is null)
                {
                    return new EnvOperationResult(false, "拒绝导入：Datapack 清单文件损坏。");
                }

                if (!string.Equals(exeEntry.Sha256, trusted.OfflineExeSha256, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(dbEntry.Sha256, trusted.OfflineDbdataSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return new EnvOperationResult(false, "拒绝导入：清单文件摘要与可信发布记录不一致");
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
                    return new EnvOperationResult(false, "拒绝导入：解压后的文件 SHA-256 校验失败");
                }
                if (new FileInfo(stagedDb).Length != dbEntry.Size ||
                    !string.Equals(ComputeSha256(stagedDb), trusted.OfflineDbdataSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return new EnvOperationResult(false, "拒绝导入：解压后的配对原厂 dbdata.dll 大小或 SHA-256 校验失败");
                }
            }
            else
            {
                Directory.CreateDirectory(stagingDir);
                foreach (var kv in entryMap)
                {
                    ct.ThrowIfCancellationRequested();
                    kv.Value.ExtractToFile(Path.Combine(stagingDir, kv.Key), overwrite: true);
                }
            }

            // 6. Atomically promote staged files into DatapackDir once ready
            Directory.CreateDirectory(DatapackDir);
            foreach (var kv in entryMap)
            {
                File.Copy(Path.Combine(stagingDir, kv.Key), Path.Combine(DatapackDir, kv.Key), overwrite: true);
            }
            if (DevMode && !entryMap.ContainsKey(ManifestName))
            {
                string installedManifest = Path.Combine(DatapackDir, ManifestName);
                if (File.Exists(installedManifest)) File.Delete(installedManifest);
            }

            // Clean any obsolete files inside DatapackDir
            string legacyLsx = Path.Combine(DatapackDir, "2042LSX.dll");
            if (File.Exists(legacyLsx)) File.Delete(legacyLsx);

            Directory.CreateDirectory(StateDir);
            var rec = new InstalledDatapackRecord
            {
                ArchiveSha256 = archiveSha,
                Id = trusted?.Id ?? manifest?.Id ?? "dev-datapack",
                Version = trusted?.Version ?? manifest?.Version ?? "dev",
                ImportedAtUtc = DateTime.UtcNow.ToString("O"),
                DevMode = DevMode
            };
            File.WriteAllText(InstalledDatapackRecordPath, JsonSerializer.Serialize(rec, JsonOpts), new UTF8Encoding(false));

            string displayLabel = manifest is not null
                ? $"{manifest.Name} (v{manifest.Version})"
                : Path.GetFileName(archivePath);
            return new EnvOperationResult(
                true,
                DevMode
                    ? $"已通过开发模式免校验导入：{displayLabel}"
                    : $"已校验并导入 Datapack：{displayLabel}");
        }
        catch (OperationCanceledException)
        {
            return new EnvOperationResult(false, "已取消导入 Datapack");
        }
        catch (InvalidDataException)
        {
            return new EnvOperationResult(false, $"拒绝导入：数据包文件已损坏或非有效压缩归档。官方入口：{catalog.ReleasePageUrl}");
        }
        catch (Exception ex)
        {
            return new EnvOperationResult(false, $"导入 Datapack 失败：{ex.Message}");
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
            return new EnvOperationResult(false, "请选择有效的 Battlefield 1 游戏资产目录");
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
            $"已切换至离线启动配置");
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
                warnings.Add($"提示：游戏目录中包含非官方第三方文件（{string.Join(", ", leftovers)}），建议清理后再运行原版以避开 EA AntiCheat 拦截。");
            }
        }

        return new EnvOperationResult(
            true,
            $"已切换至原版启动配置",
            warnings);
    }

    public EnvOperationResult EnsureOriginRegistryForOffline()
    {
        return new EnvOperationResult(true, "已启用进程内 Origin 注册表虚拟化");
    }

    public EnvOperationResult SaveOfflineCredentials(string gameDir, string email, string password, string playerName)
    {
        email = (email ?? "").Trim();
        password ??= "";
        playerName = string.IsNullOrWhiteSpace(playerName) ? "FrostPlayer" : playerName.Trim();

        var settings = LoadSettings();
        if (!string.IsNullOrWhiteSpace(gameDir))
        {
            settings.GameDirectory = gameDir;
        }
        settings.PlayerName = playerName;
        if (!string.IsNullOrWhiteSpace(email))
        {
            settings.ConfiguredEmail = email;
        }

        bool savedEaAuth = false;
        if (!string.IsNullOrWhiteSpace(email) && !string.IsNullOrWhiteSpace(password))
        {
            try
            {
                string authPath = EncryptedAuthPath;
                string? authDir = Path.GetDirectoryName(authPath);
                if (!string.IsNullOrWhiteSpace(authDir)) Directory.CreateDirectory(authDir);
                string payload = JsonSerializer.Serialize(new Dictionary<string, string>
                {
                    ["email"] = email,
                    ["password"] = password
                }, new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
                byte[] plain = Encoding.UTF8.GetBytes(payload);
                try
                {
                    byte[] encrypted = ProtectDpapiCurrentUser(plain);
                    File.WriteAllBytes(authPath, encrypted);
                    savedEaAuth = true;
                }
                finally
                {
                    Array.Clear(plain, 0, plain.Length);
                }
            }
            catch (Exception ex)
            {
                return new EnvOperationResult(false, $"加密保存 EA 授权凭据失败：{ex.Message}");
            }
        }
        else if (!string.IsNullOrWhiteSpace(password) && string.IsNullOrWhiteSpace(email))
        {
            return new EnvOperationResult(false, "填写密码时请同时填写 EA 账号邮箱");
        }

        SaveSettings(settings);
        return new EnvOperationResult(
            true,
            savedEaAuth
                ? $"已加密保存 EA 授权信息与离线玩家名称（{playerName}）"
                : $"已保存离线玩家名称（{playerName}）");
    }

    public EnvOperationResult ClearLicenseCache()
    {
        try
        {
            if (File.Exists(LicenseCachePath))
            {
                File.Delete(LicenseCachePath);
                return new EnvOperationResult(true, "已清除本地 LSX 授权缓存，下次启动将自动重新获取授权");
            }
            return new EnvOperationResult(true, "本地无待清除的 LSX 授权缓存");
        }
        catch (Exception ex)
        {
            return new EnvOperationResult(false, $"清除授权缓存失败：{ex.Message}");
        }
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
            return new EnvOperationResult(true, "未检测到第三方残留文件");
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
        return new EnvOperationResult(true, $"已将 {moved} 个残留文件安全隔离至 {quarantineDir}");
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
