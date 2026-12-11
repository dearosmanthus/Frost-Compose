#include "core/mod_audit.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <vector>

namespace fc::audit {

namespace {

std::string trim_ascii(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

std::string digest_to_hex(const uint8_t digest[32]) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (int i = 0; i < 32; ++i) {
        out[i * 2]     = kHex[(digest[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
    }
    return out;
}

std::string wide_to_utf8_local(const std::wstring& ws) {
    if (ws.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide_local(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string normalize_rel_posix_lower(const std::filesystem::path& rel) {
    std::string u8 = wide_to_utf8_local(rel.generic_wstring());
    for (char& c : u8) {
        if (c == '\\') c = '/';
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    while (starts_with(u8, "./")) {
        u8.erase(0, 2);
    }
    return u8;
}

bool should_ignore_payload_file(std::string_view rel_lower) {
    return ends_with(rel_lower, ".pdb") ||
           ends_with(rel_lower, ".log") ||
           ends_with(rel_lower, ".tmp");
}

bool is_inside_dir(const std::filesystem::path& root, const std::filesystem::path& candidate) {
    std::error_code ec;
    const auto rel = std::filesystem::relative(candidate, root, ec);
    if (ec || rel.empty()) return false;
    const std::string r = normalize_rel_posix_lower(rel);
    return !r.empty() && r != ".." && !starts_with(r, "../");
}

class Sha256Hasher {
public:
    Sha256Hasher() = default;
    ~Sha256Hasher() { cleanup(); }

    bool init() {
        if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
            return false;
        }
        DWORD obj_len = 0;
        DWORD got = 0;
        if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &got, 0) < 0) {
            cleanup();
            return false;
        }
        hash_obj_.resize(obj_len);
        if (BCryptCreateHash(alg_, &hash_, hash_obj_.data(), obj_len, nullptr, 0, 0) < 0) {
            cleanup();
            return false;
        }
        return true;
    }

    bool update(const void* data, size_t len) {
        if (len == 0) return true;
        if (!hash_) return false;
        const auto* p = static_cast<const uint8_t*>(data);
        size_t rem = len;
        while (rem > 0) {
            const ULONG chunk = static_cast<ULONG>((std::min)(rem, static_cast<size_t>(1u << 24)));
            if (BCryptHashData(hash_, const_cast<PUCHAR>(p), chunk, 0) < 0) {
                return false;
            }
            p += chunk;
            rem -= chunk;
        }
        return true;
    }

    bool finish(uint8_t out_digest[32]) {
        if (!hash_) return false;
        const NTSTATUS st = BCryptFinishHash(hash_, out_digest, 32, 0);
        cleanup();
        return st >= 0;
    }

private:
    void cleanup() {
        if (hash_) { BCryptDestroyHash(hash_); hash_ = nullptr; }
        if (alg_) { BCryptCloseAlgorithmProvider(alg_, 0); alg_ = nullptr; }
    }

    BCRYPT_ALG_HANDLE    alg_ = nullptr;
    BCRYPT_HASH_HANDLE   hash_ = nullptr;
    std::vector<uint8_t> hash_obj_;
};

bool hash_single_file_raw(const std::filesystem::path& path, uint8_t out_digest[32], std::string& out_hex) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return false;
    Sha256Hasher hasher;
    if (!hasher.init()) return false;
    std::vector<uint8_t> buf(65536);
    while (ifs) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = ifs.gcount();
        if (n > 0 && !hasher.update(buf.data(), static_cast<size_t>(n))) {
            return false;
        }
    }
    if (!hasher.finish(out_digest)) return false;
    out_hex = digest_to_hex(out_digest);
    return true;
}

} // namespace

bool is_valid_network_side(std::string_view side) {
    const std::string s = fc::conflict::to_lower_ascii(trim_ascii(side));
    return s == "both" || s == "client_only" || s == "server_only";
}

bool is_valid_network_scope(std::string_view scope) {
    const std::string s = fc::conflict::to_lower_ascii(trim_ascii(scope));
    return s == "visual_only" || s == "gameplay_shared" ||
           s == "server_logic" || s == "client_tool";
}

bool is_visual_safe_domain(std::string_view domain) {
    const std::string d = fc::conflict::to_lower_ascii(trim_ascii(domain));
    if (d.empty()) return false;
    return d == "asset.material" || starts_with(d, "asset.material.") ||
           d == "asset.texture"  || starts_with(d, "asset.texture.") ||
           d == "asset.mesh"     || starts_with(d, "asset.mesh.") ||
           d == "asset.audio"    || starts_with(d, "asset.audio.") ||
           d == "ui"             || starts_with(d, "ui.") ||
           d == "locale"         || starts_with(d, "locale.");
}

bool is_visual_safe_capability(const fc::conflict::CapabilityClaim& claim) {
    const std::string key = fc::conflict::normalize_resource_key(claim.name);
    const auto mode = fc::conflict::parse_access_mode(claim.mode);
    if (mode == fc::conflict::AccessMode::Observe) {
        return true;
    }
    if (starts_with(key, "rule:asset:")) {
        return true;
    }
    if (starts_with(key, "cap:bf1.asset.visual") ||
        starts_with(key, "cap:bf1.ui.") || key == "cap:bf1.ui" ||
        starts_with(key, "cap:bf1.locale.") || key == "cap:bf1.locale") {
        return true;
    }
    return false;
}

ModAuditResult audit_mod_manifest(const fc::conflict::ModManifest& mod) {
    ModAuditResult out{};

    // 1. Strict schema_version gate (no unbounded legacy compatibility)
    if (mod.schema_version != fc::conflict::kRequiredManifestSchemaVersion) {
        out.ok = false;
        out.outdated = true;
        out.network_tier = fc::conflict::NetworkTier::GameplayShared;
        out.diagnostic_kind = "outdated_mod";
        out.reason = "mod.json schema_version=" + std::to_string(mod.schema_version) +
                     " is unsupported; current Frost Compose requires schema_version=" +
                     std::to_string(fc::conflict::kRequiredManifestSchemaVersion);
        return out;
    }

    // 2. Validate required network declaration
    const std::string side  = fc::conflict::to_lower_ascii(trim_ascii(mod.network.side));
    const std::string scope = fc::conflict::to_lower_ascii(trim_ascii(mod.network.scope));
    if (!mod.network.present || !is_valid_network_side(side) || !is_valid_network_scope(scope)) {
        out.ok = false;
        out.audit_violation = true;
        out.network_tier = fc::conflict::NetworkTier::GameplayShared;
        out.diagnostic_kind = "manifest_audit_violation";
        out.reason = "mod.json v3 requires a valid network object (side: both|client_only|server_only, "
                     "scope: visual_only|gameplay_shared|server_logic|client_tool)";
        return out;
    }

    // 3. Inspect objective payloads
    const bool has_code = !trim_ascii(mod.runtime_dll).empty();
    bool has_world_rule = false;
    bool has_non_visual_domain = false;
    bool has_gameplay_cap = false;
    bool has_missing_asset_domain = false;

    for (const auto& cap : mod.capabilities) {
        const std::string key = fc::conflict::normalize_resource_key(cap.name);
        if (starts_with(key, "rule:world:")) {
            has_world_rule = true;
        }
        if (!is_visual_safe_capability(cap)) {
            has_gameplay_cap = true;
        }
    }

    for (const auto& asset : mod.assets) {
        const std::string dom = fc::conflict::to_lower_ascii(trim_ascii(asset.domain));
        if (dom.empty()) {
            has_missing_asset_domain = true;
            has_non_visual_domain = true;
        } else if (!is_visual_safe_domain(dom)) {
            has_non_visual_domain = true;
            if (starts_with(dom, "world.")) {
                has_world_rule = true;
            }
        }
    }

    if (has_missing_asset_domain) {
        out.ok = false;
        out.audit_violation = true;
        out.network_tier = fc::conflict::NetworkTier::GameplayShared;
        out.diagnostic_kind = "manifest_audit_violation";
        out.reason = "mod.json v3 requires explicit assets[].domain (e.g. asset.material.1p, ui.locale, gameplay.data)";
        return out;
    }

    // 4. Fail-Fast cross-validation between declared scope/side and actual payloads
    if (scope == "visual_only") {
        if (has_code) {
            out.ok = false;
            out.audit_violation = true;
            out.network_tier = fc::conflict::NetworkTier::OpaqueCode;
            out.diagnostic_kind = "manifest_audit_violation";
            out.reason = "declared network.scope=visual_only but mod contains native runtime_dll";
            return out;
        }
        if (has_world_rule || has_non_visual_domain || has_gameplay_cap) {
            out.ok = false;
            out.audit_violation = true;
            out.network_tier = fc::conflict::NetworkTier::GameplayShared;
            out.diagnostic_kind = "manifest_audit_violation";
            out.reason = "declared network.scope=visual_only but payload touches world/physics/gameplay domain or capability";
            return out;
        }
        if (side == "server_only") {
            out.ok = false;
            out.audit_violation = true;
            out.network_tier = fc::conflict::NetworkTier::ServerOnly;
            out.diagnostic_kind = "manifest_audit_violation";
            out.reason = "network.scope=visual_only cannot be combined with network.side=server_only";
            return out;
        }
        out.ok = true;
        out.network_tier = fc::conflict::NetworkTier::VerifiedVisual;
        return out;
    }

    if (side == "server_only") {
        if (has_world_rule || has_non_visual_domain) {
            out.ok = false;
            out.audit_violation = true;
            out.network_tier = fc::conflict::NetworkTier::GameplayShared;
            out.diagnostic_kind = "manifest_audit_violation";
            out.reason = "declared network.side=server_only but payload includes world/asset overlays requiring client sync";
            return out;
        }
        out.ok = true;
        out.network_tier = fc::conflict::NetworkTier::ServerOnly;
        return out;
    }

    if (scope == "client_tool") {
        if (has_world_rule || has_non_visual_domain) {
            out.ok = false;
            out.audit_violation = true;
            out.network_tier = fc::conflict::NetworkTier::GameplayShared;
            out.diagnostic_kind = "manifest_audit_violation";
            out.reason = "declared network.scope=client_tool but payload touches world/gameplay assets";
            return out;
        }
        out.ok = true;
        out.network_tier = has_code
            ? fc::conflict::NetworkTier::OpaqueCode
            : fc::conflict::NetworkTier::VerifiedVisual;
        return out;
    }

    // scope == "gameplay_shared" or "server_logic" on both/client_only
    out.ok = true;
    if (scope == "server_logic" && side == "server_only") {
        out.network_tier = fc::conflict::NetworkTier::ServerOnly;
    } else if (scope == "gameplay_shared" || has_world_rule || has_non_visual_domain || has_gameplay_cap) {
        out.network_tier = fc::conflict::NetworkTier::GameplayShared;
    } else if (has_code) {
        out.network_tier = fc::conflict::NetworkTier::OpaqueCode;
    } else {
        out.network_tier = fc::conflict::NetworkTier::GameplayShared;
    }
    return out;
}

bool sha256_buffer(const uint8_t* data, size_t len, uint8_t out_digest[32], std::string& out_hex) {
    Sha256Hasher hasher;
    if (!hasher.init()) return false;
    if (data && len > 0 && !hasher.update(data, len)) return false;
    if (!hasher.finish(out_digest)) return false;
    out_hex = digest_to_hex(out_digest);
    return true;
}

bool compute_mod_fingerprint(const std::wstring& mod_dir_w,
                             const fc::conflict::ModManifest& mod,
                             ModFingerprintResult& out) {
    out = ModFingerprintResult{};
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = fs::weakly_canonical(fs::path(mod_dir_w), ec);
    if (ec || !fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        return false;
    }

    // Sorted map: normalized lowercase POSIX relative path -> absolute filesystem path
    std::map<std::string, fs::path> files;

    auto add_file = [&](const fs::path& candidate) {
        std::error_code lec;
        const fs::path canon = fs::weakly_canonical(candidate, lec);
        if (lec || !fs::is_regular_file(canon, lec)) return;
        if (!is_inside_dir(root, canon)) return;
        const fs::path rel = fs::relative(canon, root, lec);
        if (lec) return;
        const std::string key = normalize_rel_posix_lower(rel);
        if (key.empty() || should_ignore_payload_file(key)) return;
        files[key] = canon;
    };

    // 1. Top-level mod.json
    add_file(root / L"mod.json");

    // 2. Standard payload subdirectories
    for (const wchar_t* sub : {L"runtime", L"rules", L"assets", L"ui"}) {
        const fs::path sub_dir = root / sub;
        if (!fs::exists(sub_dir, ec) || !fs::is_directory(sub_dir, ec)) continue;
        for (const auto& entry : fs::recursive_directory_iterator(sub_dir, ec)) {
            if (ec) break;
            if (entry.is_regular_file(ec)) {
                add_file(entry.path());
            }
        }
    }

    // 3. Explicitly referenced payload files (in case runtime_dll/rules/assets live outside standard folders)
    if (!trim_ascii(mod.runtime_dll).empty()) {
        add_file(root / utf8_to_wide_local(trim_ascii(mod.runtime_dll)));
    }
    for (const auto& r : mod.rules) {
        if (!trim_ascii(r).empty()) {
            add_file(root / utf8_to_wide_local(trim_ascii(r)));
        }
    }
    for (const auto& a : mod.assets) {
        if (!trim_ascii(a.path).empty()) {
            add_file(root / utf8_to_wide_local(trim_ascii(a.path)));
        }
    }

    if (files.empty()) {
        return false;
    }

    Sha256Hasher hasher;
    if (!hasher.init()) return false;

    std::vector<uint8_t> buf(65536);
    for (const auto& kv : files) {
        const std::string& rel_key = kv.first;
        const fs::path& abs_path = kv.second;

        std::error_code sec;
        const uint64_t fsize = static_cast<uint64_t>(fs::file_size(abs_path, sec));
        if (sec) return false;

        if (!hasher.update(rel_key.data(), rel_key.size())) return false;
        const uint8_t nul = 0;
        if (!hasher.update(&nul, 1)) return false;

        uint8_t le_size[8]{};
        for (int b = 0; b < 8; ++b) {
            le_size[b] = static_cast<uint8_t>((fsize >> (b * 8)) & 0xFFu);
        }
        if (!hasher.update(le_size, 8)) return false;

        std::ifstream ifs(abs_path, std::ios::binary);
        if (!ifs.is_open()) return false;
        while (ifs) {
            ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            const std::streamsize n = ifs.gcount();
            if (n > 0 && !hasher.update(buf.data(), static_cast<size_t>(n))) {
                return false;
            }
        }
    }

    if (!hasher.finish(out.package_sha256)) return false;
    out.package_sha256_hex = digest_to_hex(out.package_sha256);
    out.hashed_file_count = files.size();

    // 4. Optional GameplayConfigHash when network.sync_config == true
    if (mod.network.sync_config) {
        const std::string cfg_rel = trim_ascii(mod.config_file).empty()
            ? std::string("config.json")
            : trim_ascii(mod.config_file);
        const fs::path cfg_path = root / utf8_to_wide_local(cfg_rel);
        if (fs::is_regular_file(cfg_path, ec) && is_inside_dir(root, cfg_path)) {
            if (hash_single_file_raw(cfg_path, out.gameplay_config_sha256, out.gameplay_config_sha256_hex)) {
                out.has_gameplay_config = true;
            }
        }
    }

    out.ok = true;
    return true;
}

} // namespace fc::audit
