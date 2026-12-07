#pragma once

#include "core/conflict_solver.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace fc::audit {

struct ModAuditResult {
    bool                         ok = true;
    bool                         outdated = false;
    bool                         audit_violation = false;
    fc::conflict::NetworkTier    network_tier = fc::conflict::NetworkTier::GameplayShared;
    std::string                  diagnostic_kind;
    std::string                  reason;
};

struct ModFingerprintResult {
    bool        ok = false;
    uint8_t     package_sha256[32]{};
    std::string package_sha256_hex;
    bool        has_gameplay_config = false;
    uint8_t     gameplay_config_sha256[32]{};
    std::string gameplay_config_sha256_hex;
    size_t      hashed_file_count = 0;
};

/* Pure, deterministic helpers (mirrored verbatim in C# ModAuditService.cs). */
bool is_valid_network_side(std::string_view side);
bool is_valid_network_scope(std::string_view scope);
bool is_visual_safe_domain(std::string_view domain);
bool is_visual_safe_capability(const fc::conflict::CapabilityClaim& claim);

/*
 * Objective payload auditor & Fail-Fast cross-checker:
 * - Enforces schema_version == fc::conflict::kRequiredManifestSchemaVersion (3).
 * - Validates required manifest.network fields (side / scope).
 * - Derives objective NetworkTier from actual payloads (runtime_dll, world rules,
 *   asset domains, capabilities) and rejects contradictory declarations.
 */
ModAuditResult audit_mod_manifest(const fc::conflict::ModManifest& mod);

// Deterministic SHA-256 package fingerprint over normalized relative payload paths:
// - Includes mod.json, runtime/*, rules/*, assets/*, ui/* (recursively) plus any explicitly
//   referenced runtime_dll / rules[] / assets[].path inside mod_dir.
// - Excludes personal config files (config.json unless sync_config=true -> GameplayConfigHash),
//   *.pdb, *.log, *.tmp.
// - Feed format per sorted file: lowercase_posix_rel_path + '\0' + uint64_le(size) + bytes.
bool compute_mod_fingerprint(const std::wstring& mod_dir,
                             const fc::conflict::ModManifest& mod,
                             ModFingerprintResult& out_result);

bool sha256_buffer(const uint8_t* data, size_t len, uint8_t out_digest[32], std::string& out_hex);

} // namespace fc::audit
