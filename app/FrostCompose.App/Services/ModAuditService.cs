using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using FrostCompose.ModUI.Contracts;

namespace FrostCompose.App.Services;

public enum ModNetworkTier
{
    VerifiedVisual = 0,
    ServerOnly = 1,
    GameplayShared = 2,
    OpaqueCode = 3
}

public sealed class ModAuditResult
{
    public bool Ok { get; set; } = true;
    public bool Outdated { get; set; }
    public bool AuditViolation { get; set; }
    public ModNetworkTier NetworkTier { get; set; } = ModNetworkTier.GameplayShared;
    public string DiagnosticKind { get; set; } = "";
    public string Reason { get; set; } = "";
}

public sealed class ModFingerprintResult
{
    public bool Ok { get; set; }
    public string PackageSha256Hex { get; set; } = "";
    public bool HasGameplayConfig { get; set; }
    public string GameplayConfigSha256Hex { get; set; } = "";
    public int HashedFileCount { get; set; }
}

/// <summary>
/// Objective payload auditor & deterministic SHA-256 package fingerprinter.
/// Mirrors runtime/core/mod_audit.cpp verbatim (SSOT verified by shared vectors).
/// </summary>
public static class ModAuditService
{
    public const int RequiredSchemaVersion = ModManifestDto.RequiredSchemaVersion;

    public static string NetworkTierToString(ModNetworkTier tier) => tier switch
    {
        ModNetworkTier.VerifiedVisual => "verified_visual",
        ModNetworkTier.ServerOnly => "server_only",
        ModNetworkTier.GameplayShared => "gameplay_shared",
        ModNetworkTier.OpaqueCode => "opaque_code",
        _ => "gameplay_shared"
    };

    public static string NetworkTierDisplayLabel(ModNetworkTier tier) => tier switch
    {
        ModNetworkTier.VerifiedVisual => "纯视觉",
        ModNetworkTier.ServerOnly => "仅主机",
        ModNetworkTier.GameplayShared => "双端共享",
        ModNetworkTier.OpaqueCode => "原生代码",
        _ => "双端共享"
    };

    public static bool IsValidNetworkSide(string? side) => (side ?? "").Trim().ToLowerInvariant() switch
    {
        "both" or "client_only" or "server_only" => true,
        _ => false
    };

    public static bool IsValidNetworkScope(string? scope) => (scope ?? "").Trim().ToLowerInvariant() switch
    {
        "visual_only" or "gameplay_shared" or "server_logic" or "client_tool" => true,
        _ => false
    };

    public static bool IsVisualSafeDomain(string? domain)
    {
        string d = (domain ?? "").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(d)) return false;
        return d == "asset.material" || d.StartsWith("asset.material.", StringComparison.Ordinal) ||
               d == "asset.texture"  || d.StartsWith("asset.texture.", StringComparison.Ordinal) ||
               d == "asset.mesh"     || d.StartsWith("asset.mesh.", StringComparison.Ordinal) ||
               d == "asset.audio"    || d.StartsWith("asset.audio.", StringComparison.Ordinal) ||
               d == "ui"             || d.StartsWith("ui.", StringComparison.Ordinal) ||
               d == "locale"         || d.StartsWith("locale.", StringComparison.Ordinal);
    }

    public static bool IsVisualSafeCapability(CapabilityClaimDto claim)
    {
        string key = ModConflictSolver.NormalizeResourceKey(claim.Name);
        if (ModConflictSolver.ParseAccessMode(claim.Mode) == ModAccessMode.Observe)
        {
            return true;
        }
        if (key.StartsWith("rule:asset:", StringComparison.Ordinal))
        {
            return true;
        }
        if (key.StartsWith("cap:bf1.asset.visual", StringComparison.Ordinal) ||
            key.StartsWith("cap:bf1.ui.", StringComparison.Ordinal) || key == "cap:bf1.ui" ||
            key.StartsWith("cap:bf1.locale.", StringComparison.Ordinal) || key == "cap:bf1.locale")
        {
            return true;
        }
        return false;
    }

    public static ModAuditResult AuditManifest(SolverModInput mod)
    {
        var result = new ModAuditResult();

        if (mod.SchemaVersion != RequiredSchemaVersion)
        {
            result.Ok = false;
            result.Outdated = true;
            result.NetworkTier = ModNetworkTier.GameplayShared;
            result.DiagnosticKind = "outdated_mod";
            result.Reason = $"mod.json schema_version={mod.SchemaVersion} is outdated; Frost Compose v0.2 requires schema_version={RequiredSchemaVersion}";
            return result;
        }

        string side = (mod.Network?.Side ?? "").Trim().ToLowerInvariant();
        string scope = (mod.Network?.Scope ?? "").Trim().ToLowerInvariant();
        if (mod.Network is null || !IsValidNetworkSide(side) || !IsValidNetworkScope(scope))
        {
            result.Ok = false;
            result.AuditViolation = true;
            result.NetworkTier = ModNetworkTier.GameplayShared;
            result.DiagnosticKind = "manifest_audit_violation";
            result.Reason = "mod.json v3 requires a valid network object (side: both|client_only|server_only, scope: visual_only|gameplay_shared|server_logic|client_tool)";
            return result;
        }

        bool hasCode = !string.IsNullOrWhiteSpace(mod.RuntimeDll);
        bool hasWorldRule = false;
        bool hasNonVisualDomain = false;
        bool hasGameplayCap = false;
        bool hasMissingAssetDomain = false;

        foreach (var cap in mod.Capabilities)
        {
            string key = ModConflictSolver.NormalizeResourceKey(cap.Name);
            if (key.StartsWith("rule:world:", StringComparison.Ordinal))
            {
                hasWorldRule = true;
            }
            if (!IsVisualSafeCapability(cap))
            {
                hasGameplayCap = true;
            }
        }

        foreach (var asset in mod.Assets)
        {
            string dom = (asset.Domain ?? "").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(dom))
            {
                hasMissingAssetDomain = true;
                hasNonVisualDomain = true;
            }
            else if (!IsVisualSafeDomain(dom))
            {
                hasNonVisualDomain = true;
                if (dom.StartsWith("world.", StringComparison.Ordinal))
                {
                    hasWorldRule = true;
                }
            }
        }

        if (hasMissingAssetDomain)
        {
            result.Ok = false;
            result.AuditViolation = true;
            result.NetworkTier = ModNetworkTier.GameplayShared;
            result.DiagnosticKind = "manifest_audit_violation";
            result.Reason = "mod.json v3 requires explicit assets[].domain (e.g. asset.material.1p, ui.locale, gameplay.data)";
            return result;
        }

        if (scope == "visual_only")
        {
            if (hasCode)
            {
                result.Ok = false;
                result.AuditViolation = true;
                result.NetworkTier = ModNetworkTier.OpaqueCode;
                result.DiagnosticKind = "manifest_audit_violation";
                result.Reason = "declared network.scope=visual_only but mod contains native runtime_dll";
                return result;
            }
            if (hasWorldRule || hasNonVisualDomain || hasGameplayCap)
            {
                result.Ok = false;
                result.AuditViolation = true;
                result.NetworkTier = ModNetworkTier.GameplayShared;
                result.DiagnosticKind = "manifest_audit_violation";
                result.Reason = "declared network.scope=visual_only but payload touches world/physics/gameplay domain or capability";
                return result;
            }
            if (side == "server_only")
            {
                result.Ok = false;
                result.AuditViolation = true;
                result.NetworkTier = ModNetworkTier.ServerOnly;
                result.DiagnosticKind = "manifest_audit_violation";
                result.Reason = "network.scope=visual_only cannot be combined with network.side=server_only";
                return result;
            }
            result.Ok = true;
            result.NetworkTier = ModNetworkTier.VerifiedVisual;
            return result;
        }

        if (side == "server_only")
        {
            if (hasWorldRule || hasNonVisualDomain)
            {
                result.Ok = false;
                result.AuditViolation = true;
                result.NetworkTier = ModNetworkTier.GameplayShared;
                result.DiagnosticKind = "manifest_audit_violation";
                result.Reason = "declared network.side=server_only but payload includes world/asset overlays requiring client sync";
                return result;
            }
            result.Ok = true;
            result.NetworkTier = ModNetworkTier.ServerOnly;
            return result;
        }

        if (scope == "client_tool")
        {
            if (hasWorldRule || hasNonVisualDomain)
            {
                result.Ok = false;
                result.AuditViolation = true;
                result.NetworkTier = ModNetworkTier.GameplayShared;
                result.DiagnosticKind = "manifest_audit_violation";
                result.Reason = "declared network.scope=client_tool but payload touches world/gameplay assets";
                return result;
            }
            result.Ok = true;
            result.NetworkTier = hasCode ? ModNetworkTier.OpaqueCode : ModNetworkTier.VerifiedVisual;
            return result;
        }

        result.Ok = true;
        if (scope == "server_logic" && side == "server_only")
        {
            result.NetworkTier = ModNetworkTier.ServerOnly;
        }
        else if (scope == "gameplay_shared" || hasWorldRule || hasNonVisualDomain || hasGameplayCap)
        {
            result.NetworkTier = ModNetworkTier.GameplayShared;
        }
        else if (hasCode)
        {
            result.NetworkTier = ModNetworkTier.OpaqueCode;
        }
        else
        {
            result.NetworkTier = ModNetworkTier.GameplayShared;
        }
        return result;
    }

    public static ModFingerprintResult ComputeModFingerprint(string modDirectory, ModManifestDto manifest)
    {
        var result = new ModFingerprintResult();
        if (string.IsNullOrWhiteSpace(modDirectory) || !Directory.Exists(modDirectory))
        {
            return result;
        }

        string root = Path.GetFullPath(modDirectory);
        string rootWithSep = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        var files = new SortedDictionary<string, string>(StringComparer.Ordinal);

        void TryAddFile(string candidatePath)
        {
            if (string.IsNullOrWhiteSpace(candidatePath)) return;
            string full = Path.GetFullPath(candidatePath);
            if (!full.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase)) return;
            if (!File.Exists(full)) return;
            string rel = Path.GetRelativePath(root, full).Replace('\\', '/').ToLowerInvariant();
            while (rel.StartsWith("./", StringComparison.Ordinal)) rel = rel[2..];
            if (string.IsNullOrEmpty(rel)) return;
            if (rel.EndsWith(".pdb", StringComparison.Ordinal) ||
                rel.EndsWith(".log", StringComparison.Ordinal) ||
                rel.EndsWith(".tmp", StringComparison.Ordinal))
            {
                return;
            }
            files[rel] = full;
        }

        TryAddFile(Path.Combine(root, "mod.json"));

        foreach (string sub in new[] { "runtime", "rules", "assets", "ui" })
        {
            string subPath = Path.Combine(root, sub);
            if (!Directory.Exists(subPath)) continue;
            foreach (string f in Directory.EnumerateFiles(subPath, "*", SearchOption.AllDirectories))
            {
                TryAddFile(f);
            }
        }

        if (!string.IsNullOrWhiteSpace(manifest.RuntimeDll))
        {
            TryAddFile(Path.Combine(root, manifest.RuntimeDll.Trim()));
        }
        if (manifest.Rules is not null)
        {
            foreach (string r in manifest.Rules)
            {
                if (!string.IsNullOrWhiteSpace(r)) TryAddFile(Path.Combine(root, r.Trim()));
            }
        }
        if (manifest.Assets is not null)
        {
            foreach (var a in manifest.Assets)
            {
                if (!string.IsNullOrWhiteSpace(a.Path)) TryAddFile(Path.Combine(root, a.Path.Trim()));
            }
        }

        if (files.Count == 0) return result;

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] nul = [0];
        byte[] sizeLe = new byte[8];
        byte[] buf = new byte[65536];

        foreach (var kv in files)
        {
            byte[] pathBytes = Encoding.UTF8.GetBytes(kv.Key);
            var fi = new FileInfo(kv.Value);
            BinaryPrimitives.WriteUInt64LittleEndian(sizeLe, (ulong)fi.Length);

            hasher.AppendData(pathBytes);
            hasher.AppendData(nul);
            hasher.AppendData(sizeLe);

            using var fs = File.OpenRead(kv.Value);
            int n;
            while ((n = fs.Read(buf, 0, buf.Length)) > 0)
            {
                hasher.AppendData(buf, 0, n);
            }
        }

        result.PackageSha256Hex = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
        result.HashedFileCount = files.Count;

        if (manifest.Network?.SyncConfig == true)
        {
            string cfgRel = string.IsNullOrWhiteSpace(manifest.ConfigFile) ? "config.json" : manifest.ConfigFile.Trim();
            string cfgFull = Path.GetFullPath(Path.Combine(root, cfgRel));
            if (cfgFull.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase) && File.Exists(cfgFull))
            {
                using var cfgStream = File.OpenRead(cfgFull);
                byte[] cfgHash = SHA256.HashData(cfgStream);
                result.GameplayConfigSha256Hex = Convert.ToHexString(cfgHash).ToLowerInvariant();
                result.HasGameplayConfig = true;
            }
        }

        result.Ok = true;
        return result;
    }
}
