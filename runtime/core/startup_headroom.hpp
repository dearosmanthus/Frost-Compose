#pragma once
#include <windows.h>
#include <cstdint>

namespace fc::core {
// Preserve one small uncommitted range across engine startup. No executable
// pages, no fixed host addresses, and no allocation retained by a mod.
class StartupHeadroom {
public:
    StartupHeadroom() = default;
    StartupHeadroom(const StartupHeadroom&) = delete;
    StartupHeadroom& operator=(const StartupHeadroom&) = delete;
    ~StartupHeadroom() { release(); }

    bool reserve(uintptr_t image) noexcept {
        if (base_ || !image) return false;
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        const uintptr_t unit = si.dwAllocationGranularity;
        if (!unit || image < 4 * unit) return false;
        const uintptr_t end = image - image % unit;
        for (uintptr_t distance = 4 * unit; distance <= 128 * 1024 * 1024 && distance < end; distance += 4 * unit) {
            auto* candidate = reinterpret_cast<void*>(end - distance);
            MEMORY_BASIC_INFORMATION region{};
            if (!VirtualQuery(candidate, &region, sizeof(region)) || region.State != MEM_FREE || region.RegionSize < 4 * unit) continue;
            base_ = VirtualAlloc(candidate, 4 * unit, MEM_RESERVE, PAGE_NOACCESS);
            if (base_) return true;
        }
        return false;
    }
    bool release() noexcept {
        if (!base_) return true;
        if (!VirtualFree(base_, 0, MEM_RELEASE)) return false;
        base_ = nullptr;
        return true;
    }
    void* base() const noexcept { return base_; }
private:
    void* base_ = nullptr;
};
}
