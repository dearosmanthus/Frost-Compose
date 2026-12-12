#pragma once

#include "bf1/typeinfo/typeinfo_scanner.hpp"
#include "core/pe_info.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fc::bf1::settings {

struct SettingsInstanceEntry {
    std::string type_name;
    uintptr_t   type_info_va = 0;
    uintptr_t   instance_va = 0;
    uint16_t    total_size = 0;
    uint16_t    field_count = 0;
};

/*
 * Engine-generic Frostbite 3 SettingsManager discovery & read-only/reflection service.
 * Depends strictly on runtime/core/ and runtime/bf1/typeinfo/ (zero mod-specific logic).
 *
 * Uses verified unique AOB "SettingsManager_GetSettings" to locate g_SettingsManager and
 * safely traverses its SEH-guarded TypeInfo* -> SystemSettings* hash map (+0xA8) without
 * invoking internal game functions.
 */
class SettingsService {
public:
    bool init(const fc::pe::ModuleFingerprint& mod);
    void shutdown();

    bool is_ready() const noexcept { return ready_; }
    uintptr_t settings_manager_ptr_va() const noexcept { return sm_global_ptr_va_; }
    uint64_t  settings_manager_ptr_rva() const noexcept { return sm_global_ptr_rva_; }
    uintptr_t get_settings_fn_va() const noexcept { return get_settings_fn_va_; }

    /* Returns live g_SettingsManager* instance (0 if not initialized yet). */
    uintptr_t settings_manager_instance() const;

    /* Enumerates all live SystemSettings instances registered in g_SettingsManager + 0xA8. */
    bool list_settings(const fc::bf1::rtti::TypeInfoCatalog& catalog,
                       std::vector<SettingsInstanceEntry>& out_entries) const;

    /* Finds a single live SystemSettings instance by exact Frostbite TypeInfo name. */
    bool find_settings(const fc::bf1::rtti::TypeInfoCatalog& catalog,
                       std::string_view type_name,
                       SettingsInstanceEntry& out_entry) const;

    /* Reads reflected primitive/CString fields of a live SystemSettings object as JSON. */
    bool inspect_settings_json(const fc::bf1::rtti::TypeInfoCatalog& catalog,
                               std::string_view type_name,
                               std::string& out_json,
                               std::string& out_err) const;

private:
    bool      ready_ = false;
    uintptr_t image_base_ = 0;
    uintptr_t sm_global_ptr_va_ = 0;
    uint64_t  sm_global_ptr_rva_ = 0;
    uintptr_t get_settings_fn_va_ = 0;
};

} // namespace fc::bf1::settings
