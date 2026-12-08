#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "bf1/lsx/native_lsx_server.hpp"
#include "bf1/lsx/lsx_crypto.hpp"
#include "core/log.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fc::bf1::lsx {

namespace {

constexpr size_t kMaxLsxFrameBytes = 256u * 1024u;

int64_t now_qpc() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

std::string xml_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (char c : s) {
        switch (c) {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string extract_xml_attr(const std::string& xml, const char* attr_name) {
    const std::string needle = std::string(attr_name) + "=";
    size_t pos = 0;
    while ((pos = xml.find(needle, pos)) != std::string::npos) {
        // Ensure attribute boundary (preceded by whitespace or '<')
        if (pos > 0) {
            const char prev = xml[pos - 1u];
            if (!std::isspace(static_cast<unsigned char>(prev)) && prev != '<') {
                pos += needle.size();
                continue;
            }
        }
        size_t val_start = pos + needle.size();
        if (val_start >= xml.size()) return {};
        const char quote = xml[val_start];
        if (quote != '"' && quote != '\'') {
            pos += needle.size();
            continue;
        }
        ++val_start;
        const size_t val_end = xml.find(quote, val_start);
        if (val_end == std::string::npos) return {};
        return xml.substr(val_start, val_end - val_start);
    }
    return {};
}

std::string trim_copy(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1u]))) --e;
    return s.substr(b, e - b);
}

std::string format_iso_utc_now() {
    std::time_t t = std::time(nullptr);
    std::tm tm_val{};
    localtime_s(&tm_val, &t);
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d",
                  tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                  tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
    return std::string(buf);
}

bool send_nul_frame(SOCKET sock, const std::string& payload) {
    std::string wire = payload;
    wire.push_back('\0');
    size_t sent = 0;
    while (sent < wire.size()) {
        const int n = send(sock, wire.data() + sent, static_cast<int>(wire.size() - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_nul_frame(SOCKET sock, std::string& carry_buf, std::string& out_frame) {
    while (true) {
        const size_t nul = carry_buf.find('\0');
        if (nul != std::string::npos) {
            out_frame = carry_buf.substr(0, nul);
            carry_buf.erase(0, nul + 1u);
            return true;
        }
        if (carry_buf.size() >= kMaxLsxFrameBytes) {
            return false;
        }
        char chunk[4096];
        const int n = recv(sock, chunk, sizeof(chunk), 0);
        if (n <= 0) return false;
        carry_buf.append(chunk, static_cast<size_t>(n));
    }
}

std::string make_get_config_response(const std::string& id, const std::string& sender) {
    return
        "<LSX><Response id=\"" + id + "\" sender=\"" + sender + "\">"
        "<GetConfigResponse>"
        "<Service Facility=\"SDK\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"PROFILE\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"PRESENCE\" Name=\"XMPP\" />"
        "<Service Facility=\"FRIENDS\" Name=\"XMPP\" />"
        "<Service Facility=\"COMMERCE\" Name=\"Commerce\" />"
        "<Service Facility=\"RECENTPLAYER\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"IGO\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"MISC\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"LOGIN\" Name=\"EALS\" />"
        "<Service Facility=\"UTILITY\" Name=\"Utility\" />"
        "<Service Facility=\"XMPP\" Name=\"XMPP\" />"
        "<Service Facility=\"CHAT\" Name=\"XMPP\" />"
        "<Service Facility=\"IGO_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"EALS_EVENTS\" Name=\"EALS\" />"
        "<Service Facility=\"LOGIN_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"INVITE_EVENT\" Name=\"XMPP\" />"
        "<Service Facility=\"PROFILE_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"PRESENCE_EVENT\" Name=\"XMPP\" />"
        "<Service Facility=\"FRIENDS_EVENT\" Name=\"XMPP\" />"
        "<Service Facility=\"COMMERCE_EVENT\" Name=\"Commerce\" />"
        "<Service Facility=\"CHAT_EVENT\" Name=\"XMPP\" />"
        "<Service Facility=\"DOWNLOAD_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"PERMISSION\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"RESOURCES\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"BLOCKED_USERS\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"BLOCKED_USER_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"GET_USERID\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"ONLINE_STATUS_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"ACHIEVEMENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"ACHIEVEMENT_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"BROADCAST_EVENT\" Name=\"EbisuSDK\" />"
        "<Service Facility=\"PROGRESSIVE_INSTALLATION\" Name=\"PI\" />"
        "<Service Facility=\"PROGRESSIVE_INSTALLATION_EVENT\" Name=\"PI\" />"
        "<Service Facility=\"CONTENT\" Name=\"EbisuSDK\" />"
        "</GetConfigResponse>"
        "</Response></LSX>";
}

} // namespace

NativeLsxServer::~NativeLsxServer() {
    stop();
}

std::wstring NativeLsxServer::default_license_cache_path(const std::string& content_id) {
    wchar_t buf[MAX_PATH * 2]{};
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, static_cast<DWORD>(std::size(buf)));
    std::filesystem::path base = (n > 0 && n < std::size(buf))
        ? std::filesystem::path(std::wstring(buf, n))
        : std::filesystem::temp_directory_path();
    const std::string cid = content_id.empty() ? "1026023" : content_id;
    return (base / L"FrostCompose" / L"licenses" / (std::wstring(cid.begin(), cid.end()) + L".lic")).wstring();
}

bool NativeLsxServer::load_cached_license_token(
    const std::wstring& path,
    const std::string& expected_content_id,
    std::string& out_token) {
    out_token.clear();
    if (path.empty()) return false;

    std::ifstream in(std::filesystem::path(path), std::ios::in);
    if (!in.is_open()) return false;

    std::string line;
    std::string fallback_token;
    while (std::getline(in, line)) {
        line = trim_copy(line);
        if (line.empty() || line[0] == '#') continue;

        const size_t sep = line.find("||");
        if (sep != std::string::npos) {
            const std::string cid = trim_copy(line.substr(0, sep));
            const std::string tok = trim_copy(line.substr(sep + 2u));
            if (tok.empty()) continue;
            if (expected_content_id.empty() || cid == expected_content_id) {
                out_token = tok;
                return true;
            }
            if (fallback_token.empty()) fallback_token = tok;
        } else {
            // Raw single-line token format
            out_token = line;
            return true;
        }
    }
    if (!fallback_token.empty()) {
        out_token = fallback_token;
        return true;
    }
    return false;
}

bool NativeLsxServer::start(const NativeLsxConfig& cfg, std::string& out_error) {
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }

    cfg_ = cfg;
    if (cfg_.player_name.empty()) cfg_.player_name = "FC_Player";
    if (cfg_.language.empty()) cfg_.language = "zh_CN";
    if (cfg_.content_id.empty()) cfg_.content_id = "1026023";
    if (cfg_.persona_id == 0) {
        const uint64_t pid = static_cast<uint64_t>(GetCurrentProcessId());
        cfg_.persona_id = 1201610000ULL + (pid % 890000ULL);
    }
    if (cfg_.user_id == 0) {
        const uint64_t pid = static_cast<uint64_t>(GetCurrentProcessId());
        cfg_.user_id = 1001006900000ULL + (pid % 90000ULL);
    }
    if (cfg_.license_cache_path.empty()) {
        cfg_.license_cache_path = default_license_cache_path(cfg_.content_id);
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        out_error = "WSAStartup failed";
        return false;
    }
    wsa_started_ = true;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        out_error = "socket() failed: wsa=" + std::to_string(WSAGetLastError());
        WSACleanup();
        wsa_started_ = false;
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // OS assigns an exclusive free ephemeral port on 127.0.0.1

    if (bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(sock, SOMAXCONN) != 0) {
        out_error = "bind/listen(127.0.0.1:0) failed: wsa=" + std::to_string(WSAGetLastError());
        closesocket(sock);
        WSACleanup();
        wsa_started_ = false;
        return false;
    }

    sockaddr_in bound{};
    int bound_len = sizeof(bound);
    if (getsockname(sock, reinterpret_cast<sockaddr*>(&bound), &bound_len) != 0 || bound.sin_port == 0) {
        out_error = "getsockname() failed: wsa=" + std::to_string(WSAGetLastError());
        closesocket(sock);
        WSACleanup();
        wsa_started_ = false;
        return false;
    }

    listen_sock_ = static_cast<uintptr_t>(sock);
    listen_port_.store(ntohs(bound.sin_port), std::memory_order_release);
    stop_requested_.store(false, std::memory_order_release);
    connections_accepted_.store(0, std::memory_order_release);
    requests_handled_.store(0, std::memory_order_release);
    first_accept_qpc_.store(0, std::memory_order_release);
    license_served_.store(false, std::memory_order_release);
    license_missing_.store(false, std::memory_order_release);
    ready_qpc_.store(now_qpc(), std::memory_order_release);
    running_.store(true, std::memory_order_release);

    accept_thread_ = std::thread(&NativeLsxServer::accept_loop, this);

    fc::log::info("lsx", "NativeLsxServer listening", {
        {"port", std::to_string(listen_port_.load())},
        {"player_name", cfg_.player_name},
        {"persona_id", std::to_string(cfg_.persona_id)},
        {"user_id", std::to_string(cfg_.user_id)}
    });
    return true;
}

void NativeLsxServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel) && !accept_thread_.joinable()) {
        return;
    }
    stop_requested_.store(true, std::memory_order_release);

    if (listen_sock_ != static_cast<uintptr_t>(~0ULL)) {
        closesocket(static_cast<SOCKET>(listen_sock_));
        listen_sock_ = static_cast<uintptr_t>(~0ULL);
    }

    {
        std::lock_guard<std::mutex> lk(clients_mtx_);
        for (uintptr_t raw : active_client_socks_) {
            shutdown(static_cast<SOCKET>(raw), SD_BOTH);
            closesocket(static_cast<SOCKET>(raw));
        }
        active_client_socks_.clear();
    }

    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }

    std::vector<std::thread> to_join;
    {
        std::lock_guard<std::mutex> lk(clients_mtx_);
        to_join.swap(client_threads_);
    }
    for (auto& t : to_join) {
        if (t.joinable()) t.join();
    }

    listen_port_.store(0, std::memory_order_release);
    if (wsa_started_) {
        WSACleanup();
        wsa_started_ = false;
    }
}

NativeLsxStats NativeLsxServer::stats() const {
    NativeLsxStats st{};
    st.running = running_.load(std::memory_order_acquire);
    st.listen_port = listen_port_.load(std::memory_order_acquire);
    st.connections_accepted = connections_accepted_.load(std::memory_order_acquire);
    st.requests_handled = requests_handled_.load(std::memory_order_acquire);
    st.ready_qpc = ready_qpc_.load(std::memory_order_acquire);
    st.first_accept_qpc = first_accept_qpc_.load(std::memory_order_acquire);
    st.license_served = license_served_.load(std::memory_order_acquire);
    st.license_missing = license_missing_.load(std::memory_order_acquire);
    st.persona_id = cfg_.persona_id;
    st.user_id = cfg_.user_id;
    st.player_name = cfg_.player_name;
    return st;
}

void NativeLsxServer::register_client_socket(uintptr_t sock_raw) {
    std::lock_guard<std::mutex> lk(clients_mtx_);
    active_client_socks_.push_back(sock_raw);
}

void NativeLsxServer::unregister_client_socket(uintptr_t sock_raw) {
    std::lock_guard<std::mutex> lk(clients_mtx_);
    active_client_socks_.erase(
        std::remove(active_client_socks_.begin(), active_client_socks_.end(), sock_raw),
        active_client_socks_.end());
}

void NativeLsxServer::accept_loop() {
    SOCKET lsock = static_cast<SOCKET>(listen_sock_);
    while (!stop_requested_.load(std::memory_order_acquire)) {
        sockaddr_in peer{};
        int peer_len = sizeof(peer);
        SOCKET client = accept(lsock, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (client == INVALID_SOCKET) {
            if (stop_requested_.load(std::memory_order_acquire)) break;
            Sleep(5);
            continue;
        }
        int64_t expected = 0;
        first_accept_qpc_.compare_exchange_strong(expected, now_qpc(), std::memory_order_acq_rel);
        connections_accepted_.fetch_add(1u, std::memory_order_relaxed);

        const uintptr_t raw = static_cast<uintptr_t>(client);
        register_client_socket(raw);
        std::lock_guard<std::mutex> lk(clients_mtx_);
        client_threads_.emplace_back(&NativeLsxServer::handle_client, this, raw);
    }
}

void NativeLsxServer::handle_client(uintptr_t client_sock_raw) {
    SOCKET sock = static_cast<SOCKET>(client_sock_raw);
    const std::string server_challenge_key = generate_random_hex_key();
    const std::string challenge_xml =
        "<LSX>\r\n"
        "    <Event sender=\"EALS\">\r\n"
        "        <Challenge build=\"release\" key=\"" + server_challenge_key + "\" version=\"10,5,30,15625\" />\r\n"
        "    </Event>\r\n"
        "</LSX>";

    if (!send_nul_frame(sock, challenge_xml)) {
        unregister_client_socket(client_sock_raw);
        closesocket(sock);
        return;
    }

    std::string carry;
    std::string frame;
    bool encrypted = false;
    std::array<uint8_t, 16> session_key{};

    while (!stop_requested_.load(std::memory_order_acquire)) {
        if (!recv_nul_frame(sock, carry, frame)) {
            break;
        }
        if (frame.empty()) continue;

        if (!encrypted) {
            if (frame.find("<ChallengeResponse") == std::string::npos) {
                fc::log::warn("lsx", "unexpected plaintext frame before ChallengeResponse");
                break;
            }
            const std::string req_id = extract_xml_attr(frame, "id");
            const std::string client_key = extract_xml_attr(frame, "key");
            if (client_key.empty()) {
                fc::log::warn("lsx", "ChallengeResponse missing client key");
                break;
            }
            std::string accepted_hex;
            if (!encrypt_lsx_hex(kHandshakeKey, client_key, accepted_hex) ||
                !derive_session_key_from_accepted_response(accepted_hex, session_key)) {
                fc::log::error("lsx", "failed to derive LSX session key");
                break;
            }
            const std::string accepted_xml =
                "<LSX>\r\n"
                "    <Response id=\"" + (req_id.empty() ? "1" : req_id) + "\" sender=\"EALS\">\r\n"
                "        <ChallengeAccepted response=\"" + accepted_hex + "\" />\r\n"
                "    </Response>\r\n"
                "</LSX>";
            if (!send_nul_frame(sock, accepted_xml)) break;
            encrypted = true;
            continue;
        }

        std::string request_xml;
        if (!decrypt_lsx_hex(session_key, frame, request_xml)) {
            fc::log::warn("lsx", "failed to decrypt LSX request frame", {
                {"len", std::to_string(frame.size())}
            });
            break;
        }

        requests_handled_.fetch_add(1u, std::memory_order_relaxed);
        const std::string response_xml = build_response_xml(request_xml);
        if (response_xml.empty()) continue;

        std::string resp_hex;
        if (!encrypt_lsx_hex(session_key, response_xml, resp_hex)) {
            fc::log::error("lsx", "failed to encrypt LSX response frame");
            break;
        }
        if (!send_nul_frame(sock, resp_hex)) {
            break;
        }
    }

    unregister_client_socket(client_sock_raw);
    closesocket(sock);
}

std::string NativeLsxServer::build_response_xml(const std::string& request_xml) {
    const std::string id = extract_xml_attr(request_xml, "id");
    const std::string recipient = extract_xml_attr(request_xml, "recipient");
    const std::string rid = id.empty() ? "0" : xml_escape(id);
    const std::string sender = recipient.empty() ? "EbisuSDK" : xml_escape(recipient);

    if (request_xml.find("<GetConfig") != std::string::npos) {
        return make_get_config_response(rid, sender);
    }

    if (request_xml.find("<GetProfile") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<GetProfileResponse PersonaId=\"" + std::to_string(cfg_.persona_id) +
            "\" Persona=\"" + xml_escape(cfg_.player_name) +
            "\" Country=\"US\" GeoCountry=\"US\" UserIndex=\"0\" IsTrialSubscriber=\"false\""
            " AvatarId=\"##AvatarId##\" IsUnderAge=\"false\" IsSubscriber=\"false\""
            " IsSteamSubscriber=\"false\" SubscriberLevel=\"2\" CommerceCurrency=\"USD\""
            " UserId=\"" + std::to_string(cfg_.user_id) + "\" CommerceCountry=\"US\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<GetSetting") != std::string::npos) {
        const std::string sid = extract_xml_attr(request_xml, "SettingId");
        std::string val = "false";
        if (sid == "ENVIRONMENT") {
            val = "production";
        } else if (sid == "IS_IGO_ENABLED" || sid == "IS_IGO_AVAILABLE") {
            val = "false";
        } else if (sid == "IS_IN_OFFLINE_MODE") {
            val = "true";
        }
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<GetSettingResponse Setting=\"" + xml_escape(val) + "\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<RequestLicense") != std::string::npos) {
        std::string token;
        if (load_cached_license_token(cfg_.license_cache_path, cfg_.content_id, token)) {
            license_served_.store(true, std::memory_order_release);
            return
                "<LSX><Response sender=\"" + sender + "\" id=\"" + rid + "\">"
                "<RequestLicenseResponse License=\"" + xml_escape(token) + "\" />"
                "</Response></LSX>";
        }
        license_missing_.store(true, std::memory_order_release);
        fc::log::error("lsx", "ERR_OFFLINE_LICENSE_MISSING: no cached machine license token found", {
            {"content_id", cfg_.content_id}
        });
        return
            "<LSX><Response sender=\"" + sender + "\" id=\"" + rid + "\">"
            "<ErrorSuccess Code=\"-1610612735\" Description=\"ERR_OFFLINE_LICENSE_MISSING\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<GetGameInfo") != std::string::npos) {
        const std::string gid = extract_xml_attr(request_xml, "GameInfoId");
        std::string val;
        if (gid == "FREETRIAL") {
            val = "false";
        } else if (gid == "LANGUAGES") {
            val = "ar_SA,en_US,ko_KR,zh_CN,zh_TW,de_DE,es_ES,es_MX,fr_FR,it_IT,ja_JP,pl_PL,pt_BR,ru_RU";
        } else if (gid == "DISPLAY_NAME") {
            val = "Battlefield 1";
        } else if (gid == "INSTALLED_LANGUAGE") {
            val = cfg_.language;
        } else if (gid == "MAX_GROUP_SIZE") {
            val = "16";
        } else if (gid == "FULL_GAME_PURCHASED" || gid == "FULL_GAME_RELEASED" || gid == "UP_TO_DATE") {
            val = "true";
        } else {
            val = "false";
        }
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<GetGameInfoResponse GameInfo=\"" + xml_escape(val) + "\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<GetAllGameInfo") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<GetAllGameInfoResponse InstalledVersion=\"1.0.0.0\""
            " Languages=\"en_US,zh_TW,de_DE,es_ES,es_MX,fr_FR,it_IT,ja_JP,pl_PL,pt_BR,ru_RU,zh_CN,zh_HK\""
            " SystemTime=\"" + format_iso_utc_now() + "\""
            " DisplayName=\"Battlefield 1\""
            " EntitlementSource=\"ORIGIN\" FullGameReleased=\"true\""
            " FullGameReleaseDate=\"2016-10-21T00:00:00\" Expiration=\"0000-00-00T00:00:00\""
            " MaxGroupSize=\"16\" FullGamePurchased=\"true\" AvailableVersion=\"1.0.0.0\" UpToDate=\"true\""
            " HasExpiration=\"false\" InstalledLanguage=\"" + xml_escape(cfg_.language) + "\" FreeTrial=\"false\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<IsProgressiveInstallationAvailable") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<IsProgressiveInstallationAvailableResponse Available=\"false\" ItemId=\"Origin.OFR.50.0001455\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<GetInternetConnectedState") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<InternetConnectedState connected=\"1\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<GetAuthCode") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<GetAuthCodeResponse AuthCode=\"FC_OFFLINE_LOCAL_AUTH\" />"
            "</Response></LSX>";
    }

    if (request_xml.find("<QueryEntitlements") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<QueryEntitlementsResponse />"
            "</Response></LSX>";
    }

    if (request_xml.find("<GetPresence") != std::string::npos) {
        return
            "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
            "<GetPresenceResponse UserId=\"" + std::to_string(cfg_.user_id) + "\" Presence=\"ONLINE\" />"
            "</Response></LSX>";
    }

    fc::log::debug("lsx", "generic OK fallback for LSX request", {
        {"id", rid},
        {"sender", sender}
    });
    return
        "<LSX><Response id=\"" + rid + "\" sender=\"" + sender + "\">"
        "<ErrorSuccess Code=\"0\" Description=\"OK\" />"
        "</Response></LSX>";
}

} // namespace fc::bf1::lsx
