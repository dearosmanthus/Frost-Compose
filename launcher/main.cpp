#include "core/conflict_solver.hpp"

#include <windows.h>
#include <shellapi.h>
#include <winioctl.h>
#include <tlhelp32.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint32_t kMaxIpcBytes = 4u * 1024u * 1024u;
constexpr const wchar_t* kDefaultPipe = LR"(\\.\pipe\FrostCompose)";

std::string wide_to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

bool iequals_w(const std::wstring& a, const std::wstring& b) {
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
}

std::wstring default_runtime_dll_path() {
    wchar_t exe_path[MAX_PATH * 4]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_path, static_cast<DWORD>(std::size(exe_path)));
    if (len == 0 || len >= std::size(exe_path)) {
        return L"fc_runtime.dll";
    }
    std::filesystem::path p(std::wstring(exe_path, len));
    return (p.parent_path() / L"fc_runtime.dll").wstring();
}

DWORD find_process_by_name(const std::wstring& name_or_path) {
    const std::wstring target_name = std::filesystem::path(name_or_path).filename().wstring();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (iequals_w(pe.szExeFile, target_name)) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

HMODULE find_remote_module(DWORD pid, const std::wstring& dll_filename) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return nullptr;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    HMODULE found = nullptr;
    if (Module32FirstW(snap, &me)) {
        do {
            if (iequals_w(me.szModule, dll_filename)) {
                found = me.hModule;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

bool read_exact(HANDLE h, void* buf, uint32_t len) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    uint32_t rem = len;
    while (rem > 0) {
        DWORD got = 0;
        if (!ReadFile(h, p, rem, &got, nullptr) || got == 0) return false;
        p += got;
        rem -= got;
    }
    return true;
}

bool write_exact(HANDLE h, const void* buf, uint32_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    uint32_t rem = len;
    while (rem > 0) {
        DWORD sent = 0;
        if (!WriteFile(h, p, rem, &sent, nullptr) || sent == 0) return false;
        p += sent;
        rem -= sent;
    }
    return true;
}

bool send_ipc(const std::wstring& pipe_name, const std::string& req_json, std::string& out_resp, uint32_t timeout_ms = 5000) {
    out_resp.clear();
    if (req_json.empty() || req_json.size() > kMaxIpcBytes) return false;

    HANDLE hPipe = INVALID_HANDLE_VALUE;
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    while (true) {
        hPipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY || GetTickCount64() >= deadline) {
            return false;
        }
        WaitNamedPipeW(pipe_name.c_str(), 100);
    }

    const uint32_t req_len = static_cast<uint32_t>(req_json.size());
    bool ok = write_exact(hPipe, &req_len, sizeof(req_len)) &&
              write_exact(hPipe, req_json.data(), req_len);
    if (ok) {
        uint32_t resp_len = 0;
        if (read_exact(hPipe, &resp_len, sizeof(resp_len)) && resp_len > 0 && resp_len <= kMaxIpcBytes) {
            out_resp.resize(resp_len);
            ok = read_exact(hPipe, out_resp.data(), resp_len);
        } else {
            ok = false;
        }
    }
    CloseHandle(hPipe);
    return ok;
}

int cmd_attach(DWORD pid, const std::wstring& dll_path_in) {
    std::error_code ec;
    std::filesystem::path abs_dll = std::filesystem::weakly_canonical(std::filesystem::path(dll_path_in), ec);
    if (ec || !std::filesystem::exists(abs_dll)) {
        std::cerr << "[ERROR] DLL not found: " << wide_to_utf8(dll_path_in) << "\n";
        return 1;
    }

    const std::wstring dll_path = abs_dll.wstring();
    const std::wstring dll_name = abs_dll.filename().wstring();

    if (find_remote_module(pid, dll_name) != nullptr) {
        std::cout << "[INFO] Module already loaded in PID " << pid << ": " << wide_to_utf8(dll_name) << "\n";
        return 0;
    }

    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!hProc) {
        std::cerr << "[ERROR] OpenProcess failed for PID " << pid << " (GetLastError=" << GetLastError() << ")\n";
        return 1;
    }

    const size_t bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    LPVOID remote_mem = VirtualAllocEx(hProc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_mem) {
        std::cerr << "[ERROR] VirtualAllocEx failed (GetLastError=" << GetLastError() << ")\n";
        CloseHandle(hProc);
        return 1;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, remote_mem, dll_path.c_str(), bytes, &written) || written != bytes) {
        std::cerr << "[ERROR] WriteProcessMemory failed (GetLastError=" << GetLastError() << ")\n";
        VirtualFreeEx(hProc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 1;
    }

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC load_lib_w = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryW") : nullptr;
    if (!load_lib_w) {
        std::cerr << "[ERROR] Failed to resolve kernel32!LoadLibraryW\n";
        VirtualFreeEx(hProc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 1;
    }

    HANDLE hThread = CreateRemoteThread(
        hProc, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<uintptr_t>(load_lib_w)),
        remote_mem, 0, nullptr);
    if (!hThread) {
        std::cerr << "[ERROR] CreateRemoteThread failed (GetLastError=" << GetLastError() << ")\n";
        VirtualFreeEx(hProc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return 1;
    }

    const DWORD wait_rc = WaitForSingleObject(hThread, 10000);
    CloseHandle(hThread);
    VirtualFreeEx(hProc, remote_mem, 0, MEM_RELEASE);
    CloseHandle(hProc);

    if (wait_rc != WAIT_OBJECT_0) {
        std::cerr << "[ERROR] Timed out waiting for remote LoadLibraryW\n";
        return 1;
    }

    HMODULE loaded = find_remote_module(pid, dll_name);
    if (!loaded) {
        std::cerr << "[ERROR] Remote LoadLibraryW returned but module is not present in PID " << pid << "\n";
        return 1;
    }

    std::cout << "[OK] Injected " << wide_to_utf8(dll_name)
              << " into PID " << pid
              << " (base=0x" << std::hex << reinterpret_cast<uintptr_t>(loaded) << std::dec << ")\n";
    return 0;
}

int cmd_eject(DWORD pid, const std::wstring& dll_name, const std::wstring& pipe_name) {
    HMODULE mod = find_remote_module(pid, dll_name);
    if (!mod) {
        std::cout << "[INFO] Module not loaded in PID " << pid << ": " << wide_to_utf8(dll_name) << "\n";
        return 0;
    }

    // Prefer graceful IPC unload first so runtime shuts down IPC/hooks cleanly.
    std::string resp;
    if (send_ipc(pipe_name, R"({"jsonrpc":"2.0","id":1,"method":"unload","params":{}})", resp, 1500)) {
        for (int i = 0; i < 60; ++i) {
            Sleep(50);
            if (!find_remote_module(pid, dll_name)) {
                std::cout << "[OK] Cleanly unloaded " << wide_to_utf8(dll_name) << " via IPC from PID " << pid << "\n";
                return 0;
            }
        }
    }

    // Fallback: remote FreeLibrary
    mod = find_remote_module(pid, dll_name);
    if (!mod) return 0;

    HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION, FALSE, pid);
    if (!hProc) {
        std::cerr << "[ERROR] OpenProcess failed for eject (GetLastError=" << GetLastError() << ")\n";
        return 1;
    }

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC free_lib = hKernel32 ? GetProcAddress(hKernel32, "FreeLibrary") : nullptr;
    HANDLE hThread = free_lib
        ? CreateRemoteThread(hProc, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<uintptr_t>(free_lib)), mod, 0, nullptr)
        : nullptr;
    if (hThread) {
        WaitForSingleObject(hThread, 5000);
        CloseHandle(hThread);
    }
    CloseHandle(hProc);

    for (int i = 0; i < 20; ++i) {
        if (!find_remote_module(pid, dll_name)) {
            std::cout << "[OK] Ejected " << wide_to_utf8(dll_name) << " from PID " << pid << "\n";
            return 0;
        }
        Sleep(50);
    }

    std::cerr << "[ERROR] Module still present after eject attempt\n";
    return 1;
}

fc::conflict::ResolutionResult resolve_mods_prelaunch(
    const std::wstring& runtime_dll_path,
    const std::wstring& mods_dir_override,
    bool force_launch) {
    std::error_code ec;
    std::filesystem::path rt = std::filesystem::weakly_canonical(std::filesystem::path(runtime_dll_path), ec);
    if (ec) rt = std::filesystem::path(runtime_dll_path);
    const std::filesystem::path rt_dir = rt.parent_path();
    std::filesystem::path mods_dir;
    if (!mods_dir_override.empty()) {
        mods_dir = std::filesystem::path(mods_dir_override);
    } else {
        mods_dir = rt_dir / L"mods";
        if (!std::filesystem::exists(mods_dir, ec)) {
            mods_dir = rt_dir / L".." / L"mods";
        }
    }

    auto read_text = [](const std::filesystem::path& path, std::string& out) -> bool {
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs) return false;
        std::ostringstream ss;
        ss << ifs.rdbuf();
        out = ss.str();
        return true;
    };

    bool has_enabled_list = false;
    std::unordered_set<std::string> enabled_ids;
    std::string enabled_raw;
    if (std::filesystem::exists(mods_dir, ec) && read_text(mods_dir / L"enabled_mods.json", enabled_raw)) {
        has_enabled_list = true;
        size_t pos = 0;
        while (pos < enabled_raw.size()) {
            const size_t q1 = enabled_raw.find('"', pos);
            if (q1 == std::string::npos) break;
            const size_t q2 = enabled_raw.find('"', q1 + 1);
            if (q2 == std::string::npos) break;
            std::string tok = enabled_raw.substr(q1 + 1, q2 - q1 - 1);
            if (!tok.empty() && tok != "enabled") {
                enabled_ids.insert(fc::conflict::to_lower_ascii(tok));
            }
            pos = q2 + 1;
        }
    }

    std::vector<fc::conflict::ModManifest> manifests;
    if (std::filesystem::exists(mods_dir, ec) && std::filesystem::is_directory(mods_dir, ec)) {
        std::vector<std::filesystem::path> dirs;
        for (const auto& entry : std::filesystem::directory_iterator(mods_dir, ec)) {
            if (entry.is_directory(ec)) dirs.push_back(entry.path());
        }
        std::sort(dirs.begin(), dirs.end());

        for (const auto& dir : dirs) {
            std::string raw;
            if (!read_text(dir / L"mod.json", raw)) continue;
            fc::conflict::ModManifest m{};
            if (!fc::conflict::parse_mod_manifest_json(raw, m)) continue;
            if (m.id.empty()) m.id = wide_to_utf8(dir.filename().wstring());
            const std::string low_id = fc::conflict::to_lower_ascii(m.id);
            m.enabled = has_enabled_list ? (enabled_ids.count(low_id) > 0) : m.enabled_by_default;
            for (const auto& rel_rule : m.rules) {
                if (rel_rule.empty()) continue;
                std::string r_raw;
                if (read_text(dir / utf8_to_wide(rel_rule), r_raw)) {
                    fc::conflict::extract_rule_claims_from_json(r_raw, m.capabilities);
                }
            }
            manifests.push_back(std::move(m));
        }
    }

    return fc::conflict::solve_mod_graph(manifests, force_launch);
}

bool compute_file_sha256_lower(const std::wstring& file_path, std::string& out_hex) {
    out_hex.clear();
    HANDLE hFile = CreateFileW(file_path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD obj_size = 0, cb = 0;
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_size),
                              sizeof(obj_size), &cb, 0) == 0) {
            std::vector<UCHAR> obj(obj_size);
            if (BCryptCreateHash(hAlg, &hHash, obj.data(), obj_size, nullptr, 0, 0) == 0) {
                std::vector<UCHAR> buf(1024 * 1024);
                DWORD got = 0;
                bool hash_ok = true;
                while (ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
                    if (BCryptHashData(hHash, buf.data(), got, 0) != 0) {
                        hash_ok = false;
                        break;
                    }
                }
                UCHAR digest[32]{};
                if (hash_ok && BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                    char hex[65]{};
                    for (size_t i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", digest[i]);
                    out_hex.assign(hex, 64);
                    ok = true;
                }
            }
        }
    }
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    CloseHandle(hFile);
    return ok;
}

std::string to_lower_ascii_str(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Helpers for JSON trusted datapack release lookup (no hardcoded release digests).
bool is_valid_sha256_hex(const std::string& s) {
    if (s.size() != 64u) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

struct TrustedReleasePair {
    std::string exe_sha;
    std::string dbdata_sha;
};

std::string extract_json_string_field_in_range(
    const std::string& raw, size_t start, size_t end, const char* field_name) {
    const std::string needle = std::string("\"") + field_name + "\"";
    const size_t k = raw.find(needle, start);
    if (k == std::string::npos || k >= end) return {};
    const size_t colon = raw.find(':', k + needle.size());
    if (colon == std::string::npos || colon >= end) return {};
    const size_t q1 = raw.find('"', colon + 1);
    if (q1 == std::string::npos || q1 >= end) return {};
    const size_t q2 = raw.find('"', q1 + 1);
    if (q2 == std::string::npos || q2 >= end) return {};
    return to_lower_ascii_str(raw.substr(q1 + 1, q2 - q1 - 1));
}

std::vector<TrustedReleasePair> load_trusted_release_digests(
    const std::filesystem::path& exe_dir, std::string& out_source_path) {
    std::vector<TrustedReleasePair> pairs;
    wchar_t mod_buf[MAX_PATH * 4]{};
    const DWORD mod_len = GetModuleFileNameW(nullptr, mod_buf, static_cast<DWORD>(std::size(mod_buf)));
    const std::filesystem::path launcher_dir =
        (mod_len > 0 && mod_len < std::size(mod_buf))
            ? std::filesystem::path(std::wstring(mod_buf, mod_len)).parent_path()
            : std::filesystem::current_path();

    const std::vector<std::filesystem::path> candidates = {
        launcher_dir / L".." / L"state" / L"official_datapack_releases.json",
        launcher_dir / L"state" / L"official_datapack_releases.json",
        exe_dir / L".." / L"state" / L"official_datapack_releases.json",
        launcher_dir / L".." / L"official_datapack_releases.json",
        launcher_dir / L"official_datapack_releases.json",
    };

    std::error_code ec;
    for (const auto& cand : candidates) {
        if (!std::filesystem::exists(cand, ec) || !std::filesystem::is_regular_file(cand, ec)) {
            continue;
        }
        std::ifstream ifs(cand, std::ios::binary);
        if (!ifs) continue;
        std::ostringstream ss;
        ss << ifs.rdbuf();
        const std::string raw = ss.str();

        size_t pos = 0;
        while (pos < raw.size()) {
            const size_t obj_open = raw.find('{', pos);
            if (obj_open == std::string::npos) break;
            const size_t obj_close = raw.find('}', obj_open + 1);
            if (obj_close == std::string::npos) break;

            const std::string exe_sha = extract_json_string_field_in_range(raw, obj_open, obj_close, "offline_exe_sha256");
            const std::string db_sha  = extract_json_string_field_in_range(raw, obj_open, obj_close, "offline_dbdata_sha256");
            if (is_valid_sha256_hex(exe_sha) && is_valid_sha256_hex(db_sha)) {
                pairs.push_back(TrustedReleasePair{exe_sha, db_sha});
            }
            pos = obj_close + 1;
        }
        if (!pairs.empty()) {
            out_source_path = wide_to_utf8(cand.wstring());
            return pairs;
        }
    }
    return pairs;
}

bool verify_datapack_prelaunch(
    const std::filesystem::path& exe_path,
    const std::string& explicit_exe_sha,
    const std::string& explicit_dbdata_sha,
    bool dev_mode,
    std::string& out_err) {
    const std::filesystem::path dir = exe_path.parent_path();
    const std::filesystem::path dbdata_path = dir / L"dbdata.dll";
    const std::filesystem::path manifest_path = dir / L"datapack.json";

    std::error_code ec;
    if (!std::filesystem::exists(dbdata_path, ec)) {
        out_err = "Paired dbdata.dll missing alongside BF1OFFLINE.exe: " + wide_to_utf8(dbdata_path.wstring());
        return false;
    }

    if (dev_mode) {
        std::cout << "[WARN] [DevMode] Skipping trusted datapack manifest & SHA-256 verification.\n";
        return true;
    }

    // Fail closed: datapack.json manifest MUST exist alongside BF1OFFLINE.exe.
    if (!std::filesystem::exists(manifest_path, ec)) {
        out_err = "Missing offline datapack manifest (datapack.json) alongside BF1OFFLINE.exe (or pass --dev-mode)";
        return false;
    }

    std::ifstream ifs(manifest_path, std::ios::binary);
    if (!ifs) {
        out_err = "Cannot read datapack.json in host directory";
        return false;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    const std::string raw = ss.str();

    // Enforce schema_version == 2, format == "fc-bf1-offline-datapack", target_game == "bf1"
    const size_t sv = raw.find("\"schema_version\"");
    if (sv == std::string::npos) {
        out_err = "datapack.json missing schema_version";
        return false;
    }
    const size_t colon = raw.find(':', sv);
    if (colon == std::string::npos) {
        out_err = "datapack.json malformed schema_version";
        return false;
    }
    size_t pos = colon + 1;
    while (pos < raw.size() && std::isspace(static_cast<unsigned char>(raw[pos]))) ++pos;
    const int schema_ver = std::atoi(raw.c_str() + pos);
    if (schema_ver != 2) {
        out_err = "Unsupported datapack schema_version=" + std::to_string(schema_ver) +
                  " (required schema_version=2)";
        return false;
    }
    if (raw.find("\"fc-bf1-offline-datapack\"") == std::string::npos ||
        raw.find("\"bf1\"") == std::string::npos) {
        out_err = "datapack.json format or target_game invalid";
        return false;
    }

    auto extract_file_sha = [&](const char* filename) -> std::string {
        const std::string needle = std::string("\"") + filename + "\"";
        const size_t p = raw.find(needle);
        if (p == std::string::npos) return {};
        const size_t block_end = raw.find('}', p);
        const size_t sp = raw.find("\"sha256\"", p);
        if (sp == std::string::npos || (block_end != std::string::npos && sp > block_end)) return {};
        const size_t sc = raw.find(':', sp);
        if (sc == std::string::npos) return {};
        const size_t q1 = raw.find('"', sc + 1);
        if (q1 == std::string::npos) return {};
        const size_t q2 = raw.find('"', q1 + 1);
        if (q2 == std::string::npos) return {};
        return to_lower_ascii_str(raw.substr(q1 + 1, q2 - q1 - 1));
    };

    const std::string manifest_exe_sha = extract_file_sha("BF1OFFLINE.exe");
    const std::string manifest_db_sha = extract_file_sha("dbdata.dll");
    if (!is_valid_sha256_hex(manifest_exe_sha) || !is_valid_sha256_hex(manifest_db_sha)) {
        out_err = "datapack.json missing valid SHA-256 digests for BF1OFFLINE.exe or dbdata.dll";
        return false;
    }

    // Verify manifest & optional CLI overrides against dynamically loaded trusted catalog (GitHub/local state).
    std::string catalog_source;
    const auto trusted_pairs = load_trusted_release_digests(dir, catalog_source);
    if (trusted_pairs.empty()) {
        out_err = "No trusted datapack release catalog found (state/official_datapack_releases.json); "
                  "sync via FrostCompose or pass --dev-mode";
        return false;
    }

    const TrustedReleasePair* matched = nullptr;
    for (const auto& pair : trusted_pairs) {
        if (manifest_exe_sha == pair.exe_sha && manifest_db_sha == pair.dbdata_sha) {
            matched = &pair;
            break;
        }
    }
    if (!matched) {
        out_err = "datapack.json digests do not match any entry in trusted datapack release catalog (" + catalog_source + ")";
        return false;
    }
    if (!explicit_exe_sha.empty() && to_lower_ascii_str(explicit_exe_sha) != matched->exe_sha) {
        out_err = "Requested --expect-exe-sha256 does not match trusted datapack release record";
        return false;
    }
    if (!explicit_dbdata_sha.empty() && to_lower_ascii_str(explicit_dbdata_sha) != matched->dbdata_sha) {
        out_err = "Requested --expect-dbdata-sha256 does not match trusted datapack release record";
        return false;
    }

    std::string actual_exe;
    if (!compute_file_sha256_lower(exe_path.wstring(), actual_exe)) {
        out_err = "Failed to hash BF1OFFLINE.exe before Stage 0";
        return false;
    }
    if (actual_exe != matched->exe_sha) {
        out_err = "BF1OFFLINE.exe SHA-256 mismatch (expected=" + matched->exe_sha +
                  ", actual=" + actual_exe + ")";
        return false;
    }

    std::string actual_db;
    if (!compute_file_sha256_lower(dbdata_path.wstring(), actual_db)) {
        out_err = "Failed to hash paired dbdata.dll before Stage 0";
        return false;
    }
    if (actual_db != matched->dbdata_sha) {
        out_err = "Paired dbdata.dll SHA-256 mismatch (expected=" + matched->dbdata_sha +
                  ", actual=" + actual_db + ")";
        return false;
    }
    return true;
}

#pragma pack(push, 1)
struct ReparseMountPointBuffer {
    ULONG  ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    USHORT SubstituteNameOffset;
    USHORT SubstituteNameLength;
    USHORT PrintNameOffset;
    USHORT PrintNameLength;
    WCHAR  PathBuffer[1];
};
#pragma pack(pop)

bool ensure_readonly_junction(
    const std::filesystem::path& link_path,
    const std::filesystem::path& target_dir,
    std::string& out_err) {
    std::error_code ec;
    if (!std::filesystem::exists(target_dir, ec) || !std::filesystem::is_directory(target_dir, ec)) {
        out_err = "Game assets subdirectory missing: " + wide_to_utf8(target_dir.wstring());
        return false;
    }

    std::filesystem::path canon_target = std::filesystem::weakly_canonical(target_dir, ec);
    if (ec) canon_target = target_dir;
    std::wstring target_w = canon_target.wstring();
    while (target_w.size() > 3 && (target_w.back() == L'\\' || target_w.back() == L'/')) {
        target_w.pop_back();
    }
    const std::wstring nt_subst = L"\\??\\" + target_w;

    const DWORD attrs = GetFileAttributesW(link_path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            out_err = "Refusing to overwrite non-junction directory at " + wide_to_utf8(link_path.wstring());
            return false;
        }
        // Check whether existing junction already points to target_w
        HANDLE hCheck = CreateFileW(link_path.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (hCheck != INVALID_HANDLE_VALUE) {
            std::vector<uint8_t> rbuf(16384u);
            DWORD ret_bytes = 0;
            if (DeviceIoControl(hCheck, FSCTL_GET_REPARSE_POINT, nullptr, 0,
                                rbuf.data(), static_cast<DWORD>(rbuf.size()), &ret_bytes, nullptr)) {
                const auto* rp = reinterpret_cast<const ReparseMountPointBuffer*>(rbuf.data());
                if (rp->ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
                    const std::wstring cur(
                        reinterpret_cast<const wchar_t*>(
                            reinterpret_cast<const uint8_t*>(rp->PathBuffer) + rp->SubstituteNameOffset),
                        rp->SubstituteNameLength / sizeof(wchar_t));
                    if (iequals_w(cur, nt_subst)) {
                        CloseHandle(hCheck);
                        return true;
                    }
                }
            }
            CloseHandle(hCheck);
        }
        // Safe removal of stale reparse point ONLY (RemoveDirectoryW removes junction without touching target!)
        if (!RemoveDirectoryW(link_path.c_str())) {
            out_err = "Failed to replace stale junction " + wide_to_utf8(link_path.wstring()) +
                      " (err=" + std::to_string(GetLastError()) + ")";
            return false;
        }
    }

    if (!CreateDirectoryW(link_path.c_str(), nullptr)) {
        out_err = "CreateDirectoryW failed for junction " + wide_to_utf8(link_path.wstring()) +
                  " (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    HANDLE hDir = CreateFileW(link_path.c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(link_path.c_str());
        out_err = "Failed to open directory handle for junction " + wide_to_utf8(link_path.wstring()) +
                  " (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    const USHORT subst_bytes = static_cast<USHORT>(nt_subst.size() * sizeof(wchar_t));
    const USHORT print_bytes = static_cast<USHORT>(target_w.size() * sizeof(wchar_t));
    const size_t data_bytes = 8u + subst_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t);
    const size_t total_bytes = 8u + data_bytes;

    std::vector<uint8_t> buf(total_bytes, 0);
    auto* rp = reinterpret_cast<ReparseMountPointBuffer*>(buf.data());
    rp->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rp->ReparseDataLength = static_cast<USHORT>(data_bytes);
    rp->Reserved = 0;
    rp->SubstituteNameOffset = 0;
    rp->SubstituteNameLength = subst_bytes;
    rp->PrintNameOffset = static_cast<USHORT>(subst_bytes + sizeof(wchar_t));
    rp->PrintNameLength = print_bytes;
    std::memcpy(rp->PathBuffer, nt_subst.data(), subst_bytes);
    std::memcpy(reinterpret_cast<uint8_t*>(rp->PathBuffer) + rp->PrintNameOffset, target_w.data(), print_bytes);

    DWORD bytes_out = 0;
    const BOOL ok = DeviceIoControl(hDir, FSCTL_SET_REPARSE_POINT, buf.data(),
                                    static_cast<DWORD>(total_bytes), nullptr, 0, &bytes_out, nullptr);
    const DWORD err = ok ? 0 : GetLastError();
    CloseHandle(hDir);
    if (!ok) {
        RemoveDirectoryW(link_path.c_str());
        out_err = "FSCTL_SET_REPARSE_POINT failed for " + wide_to_utf8(link_path.wstring()) +
                  " (err=" + std::to_string(err) + ")";
        return false;
    }
    return true;
}

std::wstring build_child_env_block(const std::vector<std::pair<std::wstring, std::wstring>>& overrides) {
    std::vector<std::wstring> entries;
    LPWCH raw = GetEnvironmentStringsW();
    if (raw) {
        const wchar_t* p = raw;
        while (*p) {
            std::wstring kv(p);
            p += kv.size() + 1;
            const size_t eq = kv.find(L'=');
            if (eq == std::wstring::npos || eq == 0) {
                entries.push_back(kv);
                continue;
            }
            const std::wstring key = kv.substr(0, eq);
            bool replaced = false;
            for (const auto& ov : overrides) {
                if (iequals_w(key, ov.first)) {
                    replaced = true;
                    break;
                }
            }
            if (!replaced) entries.push_back(kv);
        }
        FreeEnvironmentStringsW(raw);
    }
    for (const auto& ov : overrides) {
        entries.push_back(ov.first + L"=" + ov.second);
    }
    std::wstring block;
    for (const auto& e : entries) {
        block += e;
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

void append_offline_origin_env_defaults(std::vector<std::pair<std::wstring, std::wstring>>& env_ov) {
    auto add_default = [&](const wchar_t* key, const wchar_t* val) {
        for (const auto& kv : env_ov) {
            if (iequals_w(kv.first, key)) return;
        }
        wchar_t existing[8]{};
        if (GetEnvironmentVariableW(key, existing, 8) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
            env_ov.emplace_back(key, val);
        }
    };
    add_default(L"EAFreeTrialGame", L"false");
    add_default(L"EAAuthCode", L"NeedsAFreshAuthCode");
    add_default(L"EALaunchOfflineMode", L"false");
    add_default(L"EALaunchEnv", L"production");
    add_default(L"EAEntitlementSource", L"EA");
    add_default(L"EAUseIGOAPI", L"0");
    add_default(L"EALicenseToken", L"Origin.OFR.50.0000721");
    add_default(L"EALaunchCode", L"unavailable");
    add_default(L"EARtPLaunchCode", L"0123456789ABCDEF");
    add_default(L"EALsxPort", L"3216");
    add_default(L"EAEgsProxyIpcPort", L"1705");
    add_default(L"EASteamProxyIpcPort", L"1704");
    add_default(L"EASecureLaunchTokenTemp", L"1001006949032");
    add_default(L"EAExternalSource", L"EA");
    add_default(L"ContentId", L"1026023");
    add_default(L"EAConnectionId", L"1026023");
    add_default(L"OPENSSL_ia32cap", L"~0x200000200000000");
    add_default(L"EALaunchOwner", L"EA");
    add_default(L"OriginSessionKey", L"71020304-0506-4708-890a-0b0c0d0e0f10");
}

bool wait_for_ipc_ready(const std::wstring& pipe_name, DWORD max_wait_ms) {
    const ULONGLONG deadline = GetTickCount64() + max_wait_ms;
    std::string resp;
    while (GetTickCount64() < deadline) {
        if (send_ipc(pipe_name, R"({"jsonrpc":"2.0","id":1,"method":"ping","params":{}})", resp, 150)) {
            return true;
        }
        Sleep(50);
    }
    return false;
}

std::wstring build_offline_bf1_default_args(const std::wstring& existing_args) {
    auto has_arg = [&](const wchar_t* flag) -> bool {
        if (existing_args.empty()) return false;
        std::wstring low_ex = existing_args;
        std::wstring low_fl = flag;
        for (auto& c : low_ex) c = static_cast<wchar_t>(towlower(c));
        for (auto& c : low_fl) c = static_cast<wchar_t>(towlower(c));
        return low_ex.find(low_fl) != std::wstring::npos;
    };

    std::wstring out;
    auto add_if_missing = [&](const wchar_t* flag, const wchar_t* full_arg) {
        if (!has_arg(flag)) {
            if (!out.empty()) out += L" ";
            out += full_arg;
        }
    };

    // Only minimal offline-backend flags (prevents hanging on EA Blaze/Sparta presence).
    // Gameplay/room rules and player caps belong strictly to mods, NOT launcher defaults.
    add_if_missing(L"-Online.ClientIsPresenceEnabled", L"-Online.ClientIsPresenceEnabled false");
    add_if_missing(L"-Online.ServerIsPresenceEnabled", L"-Online.ServerIsPresenceEnabled false");
    add_if_missing(L"-Online.Backend", L"-Online.Backend Backend_Lan");
    return out;
}

struct LaunchOptions {
    std::wstring exe_path;
    std::wstring game_assets_dir;
    std::wstring extra_args;
    std::wstring dll_path;
    std::wstring instance_id;
    std::wstring pipe_name;
    std::wstring player_name;
    std::wstring persona_id;
    std::wstring user_id;
    std::wstring language;
    std::wstring license_cache_path;
    std::wstring ea_auth_path;
    std::wstring mods_dir_override;
    std::string  expect_exe_sha256;
    std::string  expect_dbdata_sha256;
    DWORD        stage0_timeout_ms = 15000;
    bool         force_launch = false;
    bool         dev_mode = false;
};

int cmd_launch(const LaunchOptions& opt) {
    std::error_code ec;
    std::filesystem::path exe_p = std::filesystem::weakly_canonical(std::filesystem::path(opt.exe_path), ec);
    if (ec) exe_p = std::filesystem::path(opt.exe_path);
    if (!std::filesystem::exists(exe_p, ec)) {
        std::cerr << "[ERROR] Target executable not found: " << wide_to_utf8(opt.exe_path) << "\n";
        return 1;
    }

    std::filesystem::path dll_p = std::filesystem::weakly_canonical(std::filesystem::path(opt.dll_path), ec);
    if (ec) dll_p = std::filesystem::path(opt.dll_path);
    if (!std::filesystem::exists(dll_p, ec)) {
        std::cerr << "[ERROR] Runtime DLL not found: " << wide_to_utf8(opt.dll_path) << "\n";
        return 1;
    }

    const std::wstring exe_name = exe_p.filename().wstring();
    const bool is_bf1_offline = iequals_w(exe_name, L"BF1OFFLINE.exe");

    // Pre-launch integrity check before Stage 0: verify datapack manifest & paired dbdata.dll
    if (is_bf1_offline) {
        std::string dp_err;
        if (!verify_datapack_prelaunch(exe_p, opt.expect_exe_sha256, opt.expect_dbdata_sha256, opt.dev_mode, dp_err)) {
            std::cerr << "[ERROR] [Stage=PreLaunch] Offline host integrity check failed: " << dp_err << "\n";
            return 4;
        }
    }

    // Pre-launch deterministic conflict & dependency verification (SSOT with WPF and fc_runtime)
    const auto plan = resolve_mods_prelaunch(dll_p.wstring(), opt.mods_dir_override, opt.force_launch);
    if (plan.has_fatal_errors()) {
        for (const auto& d : plan.diagnostics) {
            if (d.severity == fc::conflict::Severity::Fatal) {
                std::cerr << "[ERROR] Fatal mod dependency/order error (" << d.kind << "): " << d.message << "\n";
            }
        }
        return 2;
    }
    if (plan.has_semantic_conflicts() && !opt.force_launch) {
        for (const auto& d : plan.diagnostics) {
            if (d.severity == fc::conflict::Severity::Conflict) {
                std::cerr << "[ERROR] Mod exclusive conflict (" << d.kind << " on " << d.resource << "): " << d.message << "\n";
            }
        }
        std::cerr << "[ERROR] Launch blocked due to unwaived semantic conflicts. Pass --force-launch to override.\n";
        return 3;
    }
    if (plan.has_semantic_conflicts() && opt.force_launch) {
        std::cout << "[WARN] Force-launching despite unwaived semantic mod conflicts (--force-launch).\n";
    }

    // Prepare read-only NTFS junctions (Core / Data / Patch) in isolated datapack dir.
    std::filesystem::path work_dir = exe_p.parent_path();
    if (is_bf1_offline && !opt.game_assets_dir.empty()) {
        std::filesystem::path assets_p = std::filesystem::weakly_canonical(std::filesystem::path(opt.game_assets_dir), ec);
        if (ec) assets_p = std::filesystem::path(opt.game_assets_dir);
        if (!std::filesystem::exists(assets_p, ec) || !std::filesystem::is_directory(assets_p, ec)) {
            std::cerr << "[ERROR] [Stage=PreLaunch] Game assets directory not found: "
                      << wide_to_utf8(assets_p.wstring()) << "\n";
            return 4;
        }
        if (!iequals_w(exe_p.parent_path().wstring(), assets_p.wstring())) {
            for (const wchar_t* sub : {L"Core", L"Data", L"Patch"}) {
                std::string jerr;
                if (!ensure_readonly_junction(exe_p.parent_path() / sub, assets_p / sub, jerr)) {
                    std::cerr << "[ERROR] [Stage=PreLaunch] Layout junction setup failed: " << jerr << "\n";
                    return 4;
                }
            }
        }
        work_dir = assets_p;
    }

    // Instance-unique identity, Stage 0 sync event, and IPC pipe isolation.
    // When neither --instance-id nor --pipe is given, use \\.\pipe\FrostCompose if free,
    // or auto-isolate to \\.\pipe\FrostCompose_<inst_id> when another instance already owns it.
    const std::wstring inst_id = opt.instance_id.empty()
        ? (L"fc_" + std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(GetTickCount64()))
        : opt.instance_id;
    std::wstring pipe_name;
    if (!opt.pipe_name.empty()) {
        pipe_name = opt.pipe_name;
    } else if (!opt.instance_id.empty()) {
        pipe_name = std::wstring(kDefaultPipe) + L"_" + inst_id;
    } else {
        const BOOL default_busy = WaitNamedPipeW(kDefaultPipe, 1);
        const DWORD pipe_err = GetLastError();
        if (default_busy || pipe_err == ERROR_SEM_TIMEOUT || pipe_err == ERROR_ACCESS_DENIED) {
            pipe_name = std::wstring(kDefaultPipe) + L"_" + inst_id;
        } else {
            pipe_name = kDefaultPipe;
        }
    }
    const std::wstring ready_event_name =
        L"Local\\FC_Stage0Ready_" + inst_id + L"_" +
        std::to_wstring(GetCurrentProcessId()) + L"_" +
        std::to_wstring(GetTickCount64());

    HANDLE ready_ev = CreateEventW(nullptr, TRUE, FALSE, ready_event_name.c_str());
    if (!ready_ev) {
        std::cerr << "[ERROR] [instance=" << wide_to_utf8(inst_id)
                  << "][stage=Stage0] CreateEventW failed (err=" << GetLastError() << ")\n";
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(ready_ev);
        std::cerr << "[ERROR] [instance=" << wide_to_utf8(inst_id)
                  << "][stage=Stage0] Stage0Ready event collision (" << wide_to_utf8(ready_event_name) << ")\n";
        return 1;
    }

    std::vector<std::pair<std::wstring, std::wstring>> env_ov = {
        {L"FC_INSTANCE_ID", inst_id},
        {L"FC_STAGE0_READY_EVENT", ready_event_name},
        {L"FC_IPC_PIPE", pipe_name},
        {L"FC_FORCE_LAUNCH", opt.force_launch ? L"1" : L"0"},
    };
    if (is_bf1_offline) {
        env_ov.emplace_back(L"FC_OFFLINE_MODE", L"1");
        append_offline_origin_env_defaults(env_ov);
    }
    if (!opt.player_name.empty())        env_ov.emplace_back(L"FC_LSX_PLAYER_NAME", opt.player_name);
    std::wstring persona = opt.persona_id;
    if (is_bf1_offline) {
        // Resolve once before process creation so LSX and every child consumer see the same identity.
        if (persona.empty()) {
            if (const auto* inherited = _wgetenv(L"FC_LSX_PERSONA_ID")) persona = inherited;
        }
        if (persona.empty() || persona.find_first_not_of(L'0') == std::wstring::npos) {
            ULONG nonce = 0;
            if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&nonce), sizeof(nonce),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
                CloseHandle(ready_ev);
                std::cerr << "[ERROR] [stage=Stage0] Cannot generate offline persona_id\n";
                return 1;
            }
            persona = std::to_wstring(1201610000ULL + nonce % 890000ULL);
        }
    }
    if (!persona.empty()) env_ov.emplace_back(L"FC_LSX_PERSONA_ID", persona);
    if (!opt.user_id.empty())            env_ov.emplace_back(L"FC_LSX_USER_ID", opt.user_id);
    if (!opt.language.empty())           env_ov.emplace_back(L"FC_LSX_LANGUAGE", opt.language);
    if (!opt.license_cache_path.empty()) env_ov.emplace_back(L"FC_LICENSE_CACHE_PATH", opt.license_cache_path);
    if (!opt.ea_auth_path.empty())       env_ov.emplace_back(L"FC_EA_AUTH_PATH", opt.ea_auth_path);
    if (!opt.mods_dir_override.empty())  env_ov.emplace_back(L"FC_MODS_DIR", opt.mods_dir_override);

    std::wstring env_block = build_child_env_block(env_ov);

    std::wstring cmdline = L"\"" + exe_p.wstring() + L"\"";
    if (!opt.extra_args.empty()) {
        cmdline += L" " + opt.extra_args;
    }
    if (is_bf1_offline) {
        const std::wstring offline_args = build_offline_bf1_default_args(opt.extra_args);
        if (!offline_args.empty()) {
            cmdline += L" " + offline_args;
        }
    }
    std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
    cmd_buf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    LARGE_INTEGER qpc_freq{}, qpc_start{}, qpc_ready{};
    QueryPerformanceFrequency(&qpc_freq);
    QueryPerformanceCounter(&qpc_start);

    if (!CreateProcessW(exe_p.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                        env_block.data(), work_dir.empty() ? nullptr : work_dir.c_str(), &si, &pi)) {
        const DWORD err = GetLastError();
        CloseHandle(ready_ev);
        std::cerr << "[ERROR] [instance=" << wide_to_utf8(inst_id)
                  << "][stage=Stage0] CreateProcessW(CREATE_SUSPENDED) failed (err=" << err << ")\n";
        return 1;
    }

    auto fail_and_cleanup = [&](const char* reason, DWORD err_code) -> int {
        std::cerr << "[ERROR] [instance=" << wide_to_utf8(inst_id)
                  << "][pid=" << pi.dwProcessId
                  << "][stage=Stage0] " << reason << " (code=" << err_code << "); terminating suspended host\n";
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(ready_ev);
        return 5;
    };

    // Inject fc_runtime.dll while host main thread is SUSPENDED (zero race with dbdata.dll / Denuvo)
    const std::wstring dll_w = dll_p.wstring();
    const size_t bytes = (dll_w.size() + 1u) * sizeof(wchar_t);
    LPVOID remote_mem = VirtualAllocEx(pi.hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_mem) {
        return fail_and_cleanup("VirtualAllocEx failed", GetLastError());
    }
    SIZE_T written = 0;
    if (!WriteProcessMemory(pi.hProcess, remote_mem, dll_w.c_str(), bytes, &written) || written != bytes) {
        VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
        return fail_and_cleanup("WriteProcessMemory failed", GetLastError());
    }
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC load_lib_w = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryW") : nullptr;
    if (!load_lib_w) {
        VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
        return fail_and_cleanup("Resolve kernel32!LoadLibraryW failed", GetLastError());
    }
    HANDLE hInjThread = CreateRemoteThread(
        pi.hProcess, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<uintptr_t>(load_lib_w)),
        remote_mem, 0, nullptr);
    if (!hInjThread) {
        VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);
        return fail_and_cleanup("CreateRemoteThread(LoadLibraryW) failed", GetLastError());
    }

    // Wait strictly for THIS instance's Stage0Ready event (or early host crash) with explicit timeout
    HANDLE waits[2] = {ready_ev, pi.hProcess};
    const DWORD wr = WaitForMultipleObjects(2, waits, FALSE, opt.stage0_timeout_ms);
    QueryPerformanceCounter(&qpc_ready);

    WaitForSingleObject(hInjThread, 1000);
    CloseHandle(hInjThread);
    VirtualFreeEx(pi.hProcess, remote_mem, 0, MEM_RELEASE);

    if (wr == WAIT_TIMEOUT) {
        return fail_and_cleanup("Stage0Ready timed out before ResumeThread", opt.stage0_timeout_ms);
    }
    if (wr == WAIT_OBJECT_0 + 1) {
        DWORD exit_code = 0;
        GetExitCodeProcess(pi.hProcess, &exit_code);
        return fail_and_cleanup("Host process exited prematurely during Stage 0", exit_code);
    }
    if (wr != WAIT_OBJECT_0) {
        return fail_and_cleanup("WaitForMultipleObjects failed during Stage 0", GetLastError());
    }

    const double stage0_ms =
        static_cast<double>(qpc_ready.QuadPart - qpc_start.QuadPart) * 1000.0 /
        static_cast<double>(qpc_freq.QuadPart);

    // Stage 0 verified ready: release host main thread deterministically
    if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        return fail_and_cleanup("ResumeThread failed", GetLastError());
    }

    const DWORD pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(ready_ev);

    // Fail closed if the instance's IPC pipe is unreachable after Stage0Ready.
    if (!wait_for_ipc_ready(pipe_name, 3000)) {
        std::cerr << "[ERROR] [instance=" << wide_to_utf8(inst_id)
                  << "][pid=" << pid
                  << "][stage=Stage0] IPC pipe not reachable after Stage0Ready ("
                  << wide_to_utf8(pipe_name) << "); terminating host\n";
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hProcess);
        return 6;
    }

    CloseHandle(pi.hProcess);
    std::cout << "[OK] Launched PID " << pid
              << " instance=" << wide_to_utf8(inst_id)
              << " pipe=" << wide_to_utf8(pipe_name)
              << " stage0_ms=" << stage0_ms
              << " ipc=ready\n";
    return 0;
}

int cmd_fingerprint(const std::wstring& file_path) {
    HANDLE hFile = CreateFileW(file_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        std::cerr << "[ERROR] Cannot open file: " << wide_to_utf8(file_path) << "\n";
        return 1;
    }

    LARGE_INTEGER fsize{};
    GetFileSizeEx(hFile, &fsize);

    // Read headers
    std::vector<uint8_t> hdr(64 * 1024);
    DWORD hdr_read = 0;
    ReadFile(hFile, hdr.data(), static_cast<DWORD>(hdr.size()), &hdr_read, nullptr);

    uint32_t timestamp = 0;
    uint32_t size_of_image = 0;
    uint32_t ep_rva = 0;
    uint64_t image_base = 0;
    uint16_t num_sections = 0;

    if (hdr_read >= sizeof(IMAGE_DOS_HEADER)) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr.data());
        if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
            static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= hdr_read) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr.data() + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                timestamp = nt->FileHeader.TimeDateStamp;
                num_sections = nt->FileHeader.NumberOfSections;
                size_of_image = nt->OptionalHeader.SizeOfImage;
                ep_rva = nt->OptionalHeader.AddressOfEntryPoint;
                image_base = nt->OptionalHeader.ImageBase;
            }
        }
    }

    // Rewind and compute SHA-256
    LARGE_INTEGER zero{};
    SetFilePointerEx(hFile, zero, nullptr, FILE_BEGIN);

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string sha_hex;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD obj_size = 0, cb = 0;
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_size), sizeof(obj_size), &cb, 0) == 0) {
            std::vector<UCHAR> obj(obj_size);
            if (BCryptCreateHash(hAlg, &hHash, obj.data(), obj_size, nullptr, 0, 0) == 0) {
                std::vector<UCHAR> buf(1024 * 1024);
                DWORD got = 0;
                while (ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
                    BCryptHashData(hHash, buf.data(), got, 0);
                }
                UCHAR digest[32]{};
                if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                    char hex[65]{};
                    for (size_t i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02X", digest[i]);
                    sha_hex.assign(hex, 64);
                }
            }
        }
    }
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    CloseHandle(hFile);

    std::cout << "File:           " << wide_to_utf8(file_path) << "\n"
              << "Size:           " << fsize.QuadPart << " bytes\n"
              << "SHA-256:        " << sha_hex << "\n"
              << "TimeDateStamp:  0x" << std::hex << std::uppercase << timestamp << "\n"
              << "ImageBase:      0x" << image_base << "\n"
              << "SizeOfImage:    0x" << size_of_image << "\n"
              << "EntryPointRVA:  0x" << ep_rva << std::dec << "\n"
              << "Sections:       " << num_sections << "\n";
    return 0;
}

void print_usage() {
    std::cout << "Frost Compose Launcher (v0.2)\n"
              << "Usage:\n"
              << "  fc_launcher attach (--pid <pid> | --process <name.exe>) [--dll <path>]\n"
              << "  fc_launcher launch --exe <path> [--game-assets-dir <path>] [--args <args>] [--dll <path>]\n"
              << "                     [--instance-id <id>] [--pipe <name>] [--stage0-timeout-ms <ms>]\n"
              << "                     [--player-name <name>] [--persona-id <u64>] [--user-id <u64>]\n"
              << "                     [--language <locale>] [--license-cache <path>] [--mods-dir <path>]\n"
              << "                     [--expect-exe-sha256 <hex>] [--expect-dbdata-sha256 <hex>] [--force-launch] [--dev-mode]\n"
              << "  fc_launcher eject  (--pid <pid> | --process <name.exe>) [--dll-name <fc_runtime.dll>] [--pipe <name>]\n"
              << "  fc_launcher ipc <method> [--params <json>] [--pipe <name>]\n"
              << "  fc_launcher fingerprint <file_path>\n";
}

} // namespace

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (!wargv || wargc < 2) {
        if (wargv) LocalFree(wargv);
        print_usage();
        return 1;
    }

    bool global_dev_mode = false;
    std::vector<std::string> args_vec;
    args_vec.reserve(static_cast<size_t>(wargc));
    for (int i = 1; i < wargc; ++i) {
        std::string tok = wide_to_utf8(wargv[i]);
        if (tok == "--dev-mode" && args_vec.empty()) {
            global_dev_mode = true;
            continue;
        }
        args_vec.push_back(std::move(tok));
    }
    LocalFree(wargv);
    if (args_vec.empty()) {
        print_usage();
        return 1;
    }

    const std::string cmd = args_vec[0];
    auto arg_count = [&]() -> int { return static_cast<int>(args_vec.size()); };
    if (cmd == "attach") {
        DWORD pid = 0;
        std::wstring proc_name;
        std::wstring dll_path = default_runtime_dll_path();

        for (int i = 1; i < arg_count(); ++i) {
            const std::string& a = args_vec[static_cast<size_t>(i)];
            if (a == "--pid" && i + 1 < arg_count()) {
                pid = static_cast<DWORD>(std::stoul(args_vec[static_cast<size_t>(++i)]));
            } else if (a == "--process" && i + 1 < arg_count()) {
                proc_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--dll" && i + 1 < arg_count()) {
                dll_path = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            }
        }
        if (pid == 0 && !proc_name.empty()) {
            pid = find_process_by_name(proc_name);
            if (pid == 0) {
                std::cerr << "[ERROR] Running process not found: " << wide_to_utf8(proc_name)
                          << " (start the game first, or use 'fc_launcher launch --exe <path>')\n";
                return 1;
            }
        }
        if (pid == 0) {
            std::cerr << "[ERROR] Specify --pid or --process\n";
            return 1;
        }
        return cmd_attach(pid, dll_path);
    }

    if (cmd == "launch") {
        LaunchOptions opt{};
        opt.dll_path = default_runtime_dll_path();
        opt.dev_mode = global_dev_mode;

        for (int i = 1; i < arg_count(); ++i) {
            const std::string& a = args_vec[static_cast<size_t>(i)];
            if (a == "--exe" && i + 1 < arg_count()) {
                opt.exe_path = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--game-assets-dir" && i + 1 < arg_count()) {
                opt.game_assets_dir = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--args" && i + 1 < arg_count()) {
                opt.extra_args = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--dll" && i + 1 < arg_count()) {
                opt.dll_path = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--delay-ms" && i + 1 < arg_count()) {
                ++i; // legacy option accepted as no-op (CREATE_SUSPENDED Stage 0 barrier replaces fixed delays)
            } else if (a == "--early") {
                // default deterministic CREATE_SUSPENDED mode
            } else if (a == "--stage0-timeout-ms" && i + 1 < arg_count()) {
                opt.stage0_timeout_ms = static_cast<DWORD>(std::stoul(args_vec[static_cast<size_t>(++i)]));
            } else if (a == "--instance-id" && i + 1 < arg_count()) {
                opt.instance_id = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--pipe" && i + 1 < arg_count()) {
                opt.pipe_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--player-name" && i + 1 < arg_count()) {
                opt.player_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--persona-id" && i + 1 < arg_count()) {
                opt.persona_id = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--user-id" && i + 1 < arg_count()) {
                opt.user_id = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--language" && i + 1 < arg_count()) {
                opt.language = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--license-cache" && i + 1 < arg_count()) {
                opt.license_cache_path = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--ea-auth-file" && i + 1 < arg_count()) {
                opt.ea_auth_path = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--mods-dir" && i + 1 < arg_count()) {
                opt.mods_dir_override = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--expect-exe-sha256" && i + 1 < arg_count()) {
                opt.expect_exe_sha256 = args_vec[static_cast<size_t>(++i)];
            } else if (a == "--expect-dbdata-sha256" && i + 1 < arg_count()) {
                opt.expect_dbdata_sha256 = args_vec[static_cast<size_t>(++i)];
            } else if (a == "--force-launch") {
                opt.force_launch = true;
            } else if (a == "--dev-mode") {
                opt.dev_mode = true;
            }
        }
        if (opt.exe_path.empty()) {
            std::cerr << "[ERROR] Specify --exe\n";
            return 1;
        }
        return cmd_launch(opt);
    }

    if (cmd == "eject") {
        DWORD pid = 0;
        std::wstring proc_name;
        std::wstring dll_name = L"fc_runtime.dll";
        std::wstring pipe_name = kDefaultPipe;

        for (int i = 1; i < arg_count(); ++i) {
            const std::string& a = args_vec[static_cast<size_t>(i)];
            if (a == "--pid" && i + 1 < arg_count()) {
                pid = static_cast<DWORD>(std::stoul(args_vec[static_cast<size_t>(++i)]));
            } else if (a == "--process" && i + 1 < arg_count()) {
                proc_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--dll-name" && i + 1 < arg_count()) {
                dll_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            } else if (a == "--pipe" && i + 1 < arg_count()) {
                pipe_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            }
        }
        if (pid == 0 && !proc_name.empty()) {
            pid = find_process_by_name(proc_name);
            if (pid == 0) {
                std::cerr << "[ERROR] Running process not found: " << wide_to_utf8(proc_name)
                          << " (start the game first, or use 'fc_launcher launch --exe <path>')\n";
                return 1;
            }
        }
        if (pid == 0) {
            std::cerr << "[ERROR] Specify --pid or --process\n";
            return 1;
        }
        return cmd_eject(pid, dll_name, pipe_name);
    }

    if (cmd == "ipc") {
        if (arg_count() < 2) {
            std::cerr << "[ERROR] Specify IPC method name (e.g. ping, status, probe_rtti, dump_typeinfo, unload)\n";
            return 1;
        }
        const std::string method = args_vec[1];
        std::string params = "{}";
        std::wstring pipe_name = kDefaultPipe;

        for (int i = 2; i < arg_count(); ++i) {
            const std::string& a = args_vec[static_cast<size_t>(i)];
            if (a == "--params" && i + 1 < arg_count()) {
                params = args_vec[static_cast<size_t>(++i)];
            } else if (a == "--pipe" && i + 1 < arg_count()) {
                pipe_name = utf8_to_wide(args_vec[static_cast<size_t>(++i)]);
            }
        }

        const std::string req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method +
                                "\",\"params\":" + params + "}";
        std::string resp;
        if (!send_ipc(pipe_name, req, resp, 5000)) {
            std::cerr << "[ERROR] IPC call failed (is fc_runtime.dll attached?)\n";
            return 1;
        }
        std::cout << resp << "\n";
        return (resp.find("\"error\"") != std::string::npos) ? 2 : 0;
    }

    if (cmd == "fingerprint") {
        if (arg_count() < 2) {
            std::cerr << "[ERROR] Specify file path\n";
            return 1;
        }
        return cmd_fingerprint(utf8_to_wide(args_vec[1]));
    }

    print_usage();
    return 1;
}
