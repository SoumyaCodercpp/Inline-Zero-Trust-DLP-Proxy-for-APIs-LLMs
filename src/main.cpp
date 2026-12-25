#include "http_proxy.hpp"

#include <csignal>
#include <iostream>
#include <string>

using namespace std;
using namespace dlp;

namespace {

HttpProxy* g_proxy = nullptr;

void handle_signal(int) {
    if (g_proxy != nullptr) {
        g_proxy->stop();
    }
}

PolicyMode parse_mode(const string& s) {
    if (s == "block") return PolicyMode::Block;
    if (s == "allow") return PolicyMode::Allow;
    return PolicyMode::Redact;
}

}  // namespace

int main(int argc, char* argv[]) {
    ProxyConfig config;

    // Parse command-line arguments
    for (int i = 1; i < argc; ++i) {
        string flag = argv[i];
        if (flag == "--no-auth") {
            config.require_auth = false;
            continue;
        }
        if (i + 1 >= argc) {
            break;
        }
        string val = argv[i + 1];
        if (flag == "--port") {
            config.listen_port = static_cast<uint16_t>(stoi(val));
            ++i;
        } else if (flag == "--upstream-port") {
            config.upstream_port = static_cast<uint16_t>(stoi(val));
            ++i;
        } else if (flag == "--mode") {
            config.scanner_config.mode = parse_mode(val);
            ++i;
        } else if (flag == "--threads") {
            config.worker_threads = static_cast<size_t>(stoul(val));
            ++i;
        } else if (flag == "--max-queue") {
            config.max_queue_size = static_cast<size_t>(stoul(val));
            ++i;
        } else if (flag == "--client-timeout-ms") {
            uint32_t ms = static_cast<uint32_t>(stoul(val));
            config.client_recv_timeout_ms = ms;
            config.client_send_timeout_ms = ms;
            ++i;
        } else if (flag == "--upstream-timeout-ms") {
            uint32_t ms = static_cast<uint32_t>(stoul(val));
            config.upstream_connect_timeout_ms = ms;
            config.upstream_io_timeout_ms = ms;
            ++i;
        } else if (flag == "--max-header-bytes") {
            config.max_header_bytes = static_cast<size_t>(stoull(val));
            ++i;
        } else if (flag == "--max-body-bytes") {
            config.max_body_bytes = static_cast<size_t>(stoull(val));
            ++i;
        } else if (flag == "--log") {
            config.audit_log_path = val;
            ++i;
        }
    }

    HttpProxy proxy(config);
    g_proxy = &proxy;
    signal(SIGINT, handle_signal);

    if (!proxy.run()) {
        return 1;
    }
    return 0;
}
