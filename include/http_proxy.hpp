#pragma once

#include "audit_logger.hpp"
#include "dlp_scanner.hpp"
#include "policy_engine.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <winsock2.h>

using namespace std;

namespace dlp {

struct ProxyConfig {
    uint16_t listen_port = 8080;
    string upstream_host = "127.0.0.1";
    uint16_t upstream_port = 9000;
    size_t worker_threads = 4;
    size_t max_queue_size = 1024;
    uint32_t client_recv_timeout_ms = 5000;
    uint32_t client_send_timeout_ms = 5000;
    uint32_t upstream_connect_timeout_ms = 3000;
    uint32_t upstream_io_timeout_ms = 5000;
    size_t max_header_bytes = 16 * 1024;
    size_t max_body_bytes = 1024 * 1024;
    bool require_auth = true;
    string audit_log_path = "audit.jsonl";
    ScannerConfig scanner_config{};
};

class HttpProxy {
public:
    explicit HttpProxy(ProxyConfig config);
    ~HttpProxy();

    HttpProxy(const HttpProxy&) = delete;
    HttpProxy& operator=(const HttpProxy&) = delete;

    // Starts the blocking accept loop; returns false if socket setup fails.
    bool run();

    // Signals the accept loop to stop and closes the listening socket.
    void stop();

private:
    void handle_client(SOCKET client_sock);
    bool forward_to_upstream(const string& raw_request, string& out_response) const;

    ProxyConfig config_;
    DlpScanner scanner_;
    PolicyEngine policy_;
    AuditLogger logger_;
    atomic<bool> running_{false};
    SOCKET listen_sock_ = INVALID_SOCKET;
    bool wsa_initialized_ = false;
};

}  // namespace dlp
