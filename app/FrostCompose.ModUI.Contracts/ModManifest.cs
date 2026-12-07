using System.Text.Json;
using System.Text.Json.Serialization;

namespace FrostCompose.ModUI.Contracts;

public sealed class ModManifestDto
{
    public const int RequiredSchemaVersion = 3;

    [JsonPropertyName("schema_version")] public int SchemaVersion { get; set; } = 1;
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("version")] public string Version { get; set; } = "1.0.0";
    [JsonPropertyName("author")] public string Author { get; set; } = "";
    [JsonPropertyName("description")] public string Description { get; set; } = "";
    [JsonPropertyName("runtime_dll")] public string RuntimeDll { get; set; } = "";
    [JsonPropertyName("load_stage")] public string LoadStage { get; set; } = "runtime";
    [JsonPropertyName("priority")] public int Priority { get; set; }
    [JsonPropertyName("enabled_by_default")] public bool EnabledByDefault { get; set; }

    /// <summary>v3 Contract: Required multiplayer consistency metadata audited against actual payloads.</summary>
    [JsonPropertyName("network")] public NetworkManifestDto? Network { get; set; }

    /// <summary>Unified Package Payload 2: Optional relative paths to declarative World/Asset rule JSON files.</summary>
    [JsonPropertyName("rules")] public List<string>? Rules { get; set; }

    /// <summary>Unified Package Payload 3: Optional Frost Compose native asset overlay entries.</summary>
    [JsonPropertyName("assets")] public List<AssetEntryDto>? Assets { get; set; }

    /// <summary>v2 Conflict Contract: Semantic capability claims (observe / layer / lease / replace).</summary>
    [JsonPropertyName("capabilities")] public List<CapabilityClaimDto>? Capabilities { get; set; }

    /// <summary>v2 Conflict Contract: Hard dependencies (missing or version mismatch is Fatal).</summary>
    [JsonPropertyName("depends")] public List<ModConstraintDto>? Depends { get; set; }

    /// <summary>v2 Conflict Contract: Explicit declared conflicts.</summary>
    [JsonPropertyName("conflicts")] public List<ModConstraintDto>? Conflicts { get; set; }

    /// <summary>v2 Conflict Contract: Single-sided compatibility waivers (cooperate / yield).</summary>
    [JsonPropertyName("compatible_with")] public List<CompatWaiverDto>? CompatibleWith { get; set; }

    /// <summary>v2 Conflict Contract: Soft ordering edges (load after target mod when both are active).</summary>
    [JsonPropertyName("load_after")] public List<string>? LoadAfter { get; set; }

    /// <summary>Tier 2: Optional relative path to a .NET 10 WPF assembly implementing IModConfigProvider.</summary>
    [JsonPropertyName("ui_assembly")] public string UiAssembly { get; set; } = "";

    /// <summary>Optional full type name inside ui_assembly implementing IModConfigProvider.</summary>
    [JsonPropertyName("ui_type")] public string UiType { get; set; } = "";

    /// <summary>Tier 1: Optional relative config JSON file path for schema-driven mods.</summary>
    [JsonPropertyName("config_file")] public string ConfigFile { get; set; } = "config.json";

    /// <summary>Tier 1: Optional declarative sections rendered automatically by Frost Compose Console.</summary>
    [JsonPropertyName("config_schema")] public List<ConfigSchemaSectionDto>? ConfigSchema { get; set; }
}

public sealed class CapabilityClaimDto
{
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    /// <summary>Supported: "observe", "layer", "lease", "replace".</summary>
    [JsonPropertyName("mode")] public string Mode { get; set; } = "layer";
    [JsonPropertyName("note")] public string Note { get; set; } = "";
}

public sealed class ModConstraintDto
{
    [JsonPropertyName("mod")] public string Mod { get; set; } = "";
    [JsonPropertyName("version")] public string Version { get; set; } = "*";
    [JsonPropertyName("reason")] public string Reason { get; set; } = "";
}

public sealed class CompatWaiverDto
{
    [JsonPropertyName("mod")] public string Mod { get; set; } = "";
    [JsonPropertyName("version")] public string Version { get; set; } = "*";
    [JsonPropertyName("on")] public List<string>? On { get; set; }
    [JsonPropertyName("load_after")] public bool LoadAfter { get; set; }
    /// <summary>Supported: "cooperate", "yield".</summary>
    [JsonPropertyName("mode")] public string Mode { get; set; } = "cooperate";
    [JsonPropertyName("note")] public string Note { get; set; } = "";
}

public sealed class NetworkManifestDto
{
    /// <summary>Supported: "both", "client_only", "server_only".</summary>
    [JsonPropertyName("side")] public string Side { get; set; } = "";
    /// <summary>Supported: "visual_only", "gameplay_shared", "server_logic", "client_tool".</summary>
    [JsonPropertyName("scope")] public string Scope { get; set; } = "";
    /// <summary>Whether config_file affects shared simulation and must be hashed into GameplayConfigHash.</summary>
    [JsonPropertyName("sync_config")] public bool SyncConfig { get; set; }
}

public sealed class AssetEntryDto
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    /// <summary>Supported: "overlay" (maps to vfs:&lt;domain&gt;/&lt;target&gt;).</summary>
    [JsonPropertyName("kind")] public string Kind { get; set; } = "overlay";
    /// <summary>v3 Required orthogonal asset domain (e.g. asset.material.1p, asset.audio.weapon, ui.locale, gameplay.data).</summary>
    [JsonPropertyName("domain")] public string Domain { get; set; } = "";
    [JsonPropertyName("target")] public string Target { get; set; } = "";
}

public sealed class ConfigSchemaSectionDto
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("title")] public string Title { get; set; } = "";
    [JsonPropertyName("description")] public string Description { get; set; } = "";
    [JsonPropertyName("fields")] public List<ConfigSchemaFieldDto> Fields { get; set; } = [];
}

public sealed class ConfigSchemaFieldDto
{
    [JsonPropertyName("key")] public string Key { get; set; } = "";
    [JsonPropertyName("label")] public string Label { get; set; } = "";
    /// <summary>Supported: "bool", "int", "float", "enum", "string".</summary>
    [JsonPropertyName("type")] public string Type { get; set; } = "string";
    [JsonPropertyName("default")] public JsonElement? DefaultValue { get; set; }
    [JsonPropertyName("min")] public double? Min { get; set; }
    [JsonPropertyName("max")] public double? Max { get; set; }
    [JsonPropertyName("step")] public double? Step { get; set; }
    [JsonPropertyName("unit")] public string Unit { get; set; } = "";
    [JsonPropertyName("tooltip")] public string Tooltip { get; set; } = "";
    [JsonPropertyName("choices")] public List<string>? Choices { get; set; }
}
