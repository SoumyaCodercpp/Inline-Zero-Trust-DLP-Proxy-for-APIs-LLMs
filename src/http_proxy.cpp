#include "http_proxy.hpp"
#include "thread_pool.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <iostream>
#include <sstream>
#include <ws2tcpip.h>

using namespace std;

namespace dlp {

namespace {

class SocketGuard {
public:
    explicit SocketGuard(SOCKET s = INVALID_SOCKET) : sock_(s) {}
    ~SocketGuard() { reset(); }

    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;

    SOCKET get() const { return sock_; }
    bool valid() const { return sock_ != INVALID_SOCKET; }

    void reset(SOCKET s = INVALID_SOCKET) {
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
        }
        sock_ = s;
    }

private:
    SOCKET sock_;
};

string to_lower_ascii(string_view s) {
    string out(s);
    for (char& c : out) {
        c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

struct ParsedHeaders {
    string method;
    string path;
    size_t content_length = 0;
    bool valid_request_line = false;
    bool valid_content_length = true;
    string authorization;
    string api_token;
};

ParsedHeaders parse_headers(string_view headers) {
    ParsedHeaders parsed;
    size_t pos = 0;
    bool first_line = true;

    while (pos < headers.size()) {
        size_t line_end = headers.find("\r\n", pos);
        if (line_end == string_view::npos) {
            line_end = headers.size();
        }
        string_view line = headers.substr(pos, line_end - pos);
        if (first_line) {
            first_line = false;
            size_t sp1 = line.find(' ');
            if (sp1 != string_view::npos && sp1 > 0) {
                parsed.method = string(line.substr(0, sp1));
                size_t sp2 = line.find(' ', sp1 + 1);
                if (sp2 != string_view::npos && sp2 > sp1 + 1) {
                    parsed.path = string(line.substr(sp1 + 1, sp2 - sp1 - 1));
                    parsed.valid_request_line = true;
                }
            }
        } else {
            size_t colon = line.find(':');
            if (colon != string_view::npos) {
                string key = to_lower_ascii(line.substr(0, colon));
                string_view val = line.substr(colon + 1);
                size_t first_non_ws = val.find_first_not_of(" \t");
                if (first_non_ws != string_view::npos) {
                    val = val.substr(first_non_ws);
                } else {
                    val = "";
                }
                if (key == "content-length") {
                    if (val.empty()) {
                        parsed.valid_content_length = false;
                    } else {
                        for (char c : val) {
                            if (!isdigit(static_cast<unsigned char>(c))) {
                                parsed.valid_content_length = false;
                                break;
                            }
                        }
                    }
                    if (parsed.valid_content_length) {
                        try {
                            parsed.content_length = static_cast<size_t>(stoull(string(val)));
                        } catch (...) {
                            parsed.valid_content_length = false;
                        }
                    }
                } else if (key == "authorization") {
                    parsed.authorization = string(val);
                } else if (key == "x-api-token") {
                    parsed.api_token = string(val);
                }
            }
        }
        pos = line_end + 2;
    }
    return parsed;
}

bool send_all(SOCKET sock, string_view data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int n = send(sock, data.data() + sent, static_cast<int>(data.size() - sent), 0);
        if (n <= 0) {
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

enum class RecvStatus {
    Ok,
    Malformed,
    PayloadTooLarge,
    Timeout
};

RecvStatus recv_http_request(SOCKET sock, size_t max_header_bytes, size_t max_body_bytes,
                           string& out_headers, ParsedHeaders& out_meta, string& out_body) {
    string buffer;
    buffer.reserve(4096);
    char chunk[4096];

    size_t header_end = string::npos;
    while (header_end == string::npos) {
        int n = recv(sock, chunk, sizeof(chunk), 0);
        if (n < 0) {
            return (WSAGetLastError() == WSAETIMEDOUT) ? RecvStatus::Timeout : RecvStatus::Malformed;
        }
        if (n == 0) {
            return RecvStatus::Malformed;
        }
        buffer.append(chunk, static_cast<size_t>(n));
        header_end = buffer.find("\r\n\r\n");
        if (header_end != string::npos) {
            if (header_end > max_header_bytes) {
                return RecvStatus::PayloadTooLarge;
            }
            break;
        }
        if (buffer.size() > max_header_bytes) {
            return RecvStatus::PayloadTooLarge;
        }
    }

    out_headers = buffer.substr(0, header_end);
    out_meta = parse_headers(out_headers);
    if (!out_meta.valid_request_line || !out_meta.valid_content_length) {
        return RecvStatus::Malformed;
    }
    if (out_meta.content_length > max_body_bytes) {
        return RecvStatus::PayloadTooLarge;
    }

    const size_t body_start = header_end + 4;
    while (buffer.size() - body_start < out_meta.content_length) {
        int n = recv(sock, chunk, sizeof(chunk), 0);
        if (n < 0) {
            return (WSAGetLastError() == WSAETIMEDOUT) ? RecvStatus::Timeout : RecvStatus::Malformed;
        }
        if (n == 0) {
            return RecvStatus::Malformed;
        }
        buffer.append(chunk, static_cast<size_t>(n));
    }

    if (buffer.size() > body_start) {
        const size_t avail = min(out_meta.content_length, buffer.size() - body_start);
        out_body = buffer.substr(body_start, avail);
    }
    return RecvStatus::Ok;
}

string rebuild_http_request(string_view raw_headers, string_view body, string_view dlp_action,
                            string_view user, string_view role) {
    ostringstream out;
    size_t pos = 0;
    bool first_line = true;

    while (pos < raw_headers.size()) {
        size_t line_end = raw_headers.find("\r\n", pos);
        if (line_end == string_view::npos) {
            line_end = raw_headers.size();
        }
        string_view line = raw_headers.substr(pos, line_end - pos);
        if (first_line) {
            out << line << "\r\n";
            first_line = false;
        } else {
            size_t colon = line.find(':');
            string key = (colon != string_view::npos) ? to_lower_ascii(line.substr(0, colon)) : "";
            if (key != "content-length" && key != "connection" && key != "proxy-connection" &&
                key != "authorization" && key != "x-api-token") {
                out << line << "\r\n";
            }
        }
        pos = line_end + 2;
    }

    out << "Content-Length: " << body.size() << "\r\n";
    out << "Connection: close\r\n";
    out << "X-DLP-Action: " << dlp_action << "\r\n";
    out << "X-ZeroTrust-User: " << user << "\r\n";
    out << "X-ZeroTrust-Role: " << role << "\r\n\r\n";
    out << body;
    return out.str();
}

string make_json_response(int status_code, string_view status_text, string_view json_body) {
    ostringstream out;
    out << "HTTP/1.1 " << status_code << " " << status_text << "\r\n"
        << "Content-Type: application/json\r\n"
        << "Content-Length: " << json_body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << json_body;
    return out.str();
}

double elapsed_ms(chrono::steady_clock::time_point start) {
    return chrono::duration<double, milli>(chrono::steady_clock::now() - start).count();
}

}  // namespace

HttpProxy::HttpProxy(ProxyConfig config)
    : config_(move(config)),
      scanner_(config_.scanner_config),
      logger_(config_.audit_log_path) {
    WSADATA wsa_data{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0) {
        wsa_initialized_ = true;
    }
}

HttpProxy::~HttpProxy() {
    stop();
    if (wsa_initialized_) {
        WSACleanup();
    }
}

bool HttpProxy::run() {
    if (!wsa_initialized_) {
        cerr << "[proxy] WSAStartup failed\n";
        return false;
    }

    listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock_ == INVALID_SOCKET) {
        cerr << "[proxy] socket() failed: " << WSAGetLastError() << "\n";
        return false;
    }

    int opt = 1;
    setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(config_.listen_port);

    if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        cerr << "[proxy] bind() failed on port " << config_.listen_port
             << " (err=" << WSAGetLastError() << ")\n";
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }

    if (listen(listen_sock_, SOMAXCONN) == SOCKET_ERROR) {
        cerr << "[proxy] listen() failed: " << WSAGetLastError() << "\n";
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
        return false;
    }

    ThreadPool pool(config_.worker_threads, config_.max_queue_size);
    running_.store(true);

    cout << "[proxy] Listening on 127.0.0.1:" << config_.listen_port
         << " -> upstream " << config_.upstream_host << ":" << config_.upstream_port
         << " (workers=" << config_.worker_threads
         << ", max_queue=" << config_.max_queue_size
         << ", auth=" << (config_.require_auth ? "on" : "off")
         << ", log=" << config_.audit_log_path << ")\n" << flush;

    while (running_.load()) {
        SOCKET client_sock = accept(listen_sock_, nullptr, nullptr);
        if (client_sock == INVALID_SOCKET) {
            if (!running_.load()) {
                break;
            }
            continue;
        }
        if (!pool.submit([this, client_sock]() { handle_client(client_sock); })) {
            SocketGuard rejected(client_sock);
            const string resp = make_json_response(
                503, "Service Unavailable", R"({"error":"server_busy","reason":"queue_full"})");
            send_all(rejected.get(), resp);
        }
    }

    return true;
}

void HttpProxy::stop() {
    running_.store(false);
    if (listen_sock_ != INVALID_SOCKET) {
        closesocket(listen_sock_);
        listen_sock_ = INVALID_SOCKET;
    }
}

void HttpProxy::handle_client(SOCKET raw_client) {
    const auto req_start = chrono::steady_clock::now();
    SocketGuard client(raw_client);

    DWORD recv_timeout_ms = static_cast<DWORD>(config_.client_recv_timeout_ms);
    DWORD send_timeout_ms = static_cast<DWORD>(config_.client_send_timeout_ms);
    setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&recv_timeout_ms), sizeof(recv_timeout_ms));
    setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&send_timeout_ms), sizeof(send_timeout_ms));

    string headers;
    ParsedHeaders meta;
    string body;
    const RecvStatus recv_status = recv_http_request(
        client.get(), config_.max_header_bytes, config_.max_body_bytes, headers, meta, body);
    if (recv_status == RecvStatus::PayloadTooLarge) {
        const string resp = make_json_response(413, "Payload Too Large", R"({"error":"payload_too_large"})");
        send_all(client.get(), resp);
        return;
    }
    if (recv_status == RecvStatus::Timeout) {
        const string resp = make_json_response(400, "Bad Request", R"({"error":"request_timeout"})");
        send_all(client.get(), resp);
        return;
    }
    if (recv_status != RecvStatus::Ok) {
        const string resp = make_json_response(400, "Bad Request", R"({"error":"malformed_http_request"})");
        send_all(client.get(), resp);
        return;
    }

    // 1. Zero-Trust Identity & RBAC Policy Gate
    PolicyDecision pd;
    if (config_.require_auth) {
        pd = policy_.authorize(meta.authorization, meta.api_token, meta.path, config_.scanner_config.mode);
        if (!pd.allowed) {
            const string status_text = (pd.http_status == 401) ? "Unauthorized" : "Forbidden";
            const string decision_name = (pd.http_status == 401) ? "AUTH_DENIED" : "POLICY_DENIED";
            ostringstream json;
            json << R"({"error":")" << pd.reason << R"(","user":")" << pd.user
                 << R"(","role":")" << pd.role << R"(","path":")" << meta.path << R"("})";
            send_all(client.get(), make_json_response(pd.http_status, status_text, json.str()));
            logger_.log(AuditEvent{pd.user, pd.role, meta.method, meta.path, decision_name, {}, 0.0, elapsed_ms(req_start)});
            return;
        }
    } else {
        pd.user = "anonymous";
        pd.role = "bypass";
        pd.effective_mode = config_.scanner_config.mode;
    }

    // 2. Inline DLP Scan
    const ScanResult scan = scanner_.scan(body, pd.effective_mode);

    if (scan.decision == Decision::Block) {
        ostringstream json;
        json << R"({"error":"blocked_by_dlp","findings":)" << scan.findings.size()
             << R"(,"scan_time_us":)" << scan.scan_time_us << "}";
        send_all(client.get(), make_json_response(403, "Forbidden", json.str()));
        logger_.log(AuditEvent{pd.user, pd.role, meta.method, meta.path, "BLOCK", scan.findings,
                               scan.scan_time_us, elapsed_ms(req_start)});
        return;
    }

    // 3. Forward to Upstream
    const string action = (scan.decision == Decision::Redact) ? "REDACT" : "ALLOW";
    const string outbound = rebuild_http_request(headers, scan.sanitized_body, action, pd.user, pd.role);

    string upstream_resp;
    if (!forward_to_upstream(outbound, upstream_resp)) {
        send_all(client.get(), make_json_response(502, "Bad Gateway", R"({"error":"upstream_unreachable"})"));
        logger_.log(AuditEvent{pd.user, pd.role, meta.method, meta.path, "UPSTREAM_ERROR", scan.findings,
                               scan.scan_time_us, elapsed_ms(req_start)});
        return;
    }

    send_all(client.get(), upstream_resp);
    logger_.log(AuditEvent{pd.user, pd.role, meta.method, meta.path, action, scan.findings,
                           scan.scan_time_us, elapsed_ms(req_start)});
}

bool HttpProxy::forward_to_upstream(const string& raw_request, string& out_response) const {
    SocketGuard upstream(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!upstream.valid()) {
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.upstream_port);
    if (inet_pton(AF_INET, config_.upstream_host.c_str(), &addr.sin_addr) != 1) {
        return false;
    }

    // Non-blocking connect with select() timeout, then restore blocking mode for SO_RCVTIMEO/SO_SNDTIMEO.
    u_long non_blocking = 1;
    if (ioctlsocket(upstream.get(), FIONBIO, &non_blocking) != 0) {
        return false;
    }

    int conn_rc = connect(upstream.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (conn_rc == SOCKET_ERROR) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) {
            return false;
        }
        fd_set write_fds;
        FD_ZERO(&write_fds);
        FD_SET(upstream.get(), &write_fds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(config_.upstream_connect_timeout_ms / 1000);
        tv.tv_usec = static_cast<long>((config_.upstream_connect_timeout_ms % 1000) * 1000);
        int sel = select(0, nullptr, &write_fds, nullptr, &tv);
        if (sel <= 0) {
            return false;
        }
        int so_err = 0;
        int so_len = sizeof(so_err);
        if (getsockopt(upstream.get(), SOL_SOCKET, SO_ERROR,
                       reinterpret_cast<char*>(&so_err), &so_len) != 0 ||
            so_err != 0) {
            return false;
        }
    }

    u_long blocking = 0;
    if (ioctlsocket(upstream.get(), FIONBIO, &blocking) != 0) {
        return false;
    }

    DWORD io_timeout_ms = static_cast<DWORD>(config_.upstream_io_timeout_ms);
    setsockopt(upstream.get(), SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&io_timeout_ms), sizeof(io_timeout_ms));
    setsockopt(upstream.get(), SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char*>(&io_timeout_ms), sizeof(io_timeout_ms));

    if (!send_all(upstream.get(), raw_request)) {
        return false;
    }

    char chunk[4096];
    while (true) {
        int n = recv(upstream.get(), chunk, sizeof(chunk), 0);
        if (n <= 0) {
            break;
        }
        out_response.append(chunk, static_cast<size_t>(n));
    }
    return !out_response.empty();
}

}  // namespace dlp
