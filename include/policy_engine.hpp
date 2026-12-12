#pragma once

#include "dlp_scanner.hpp"

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

using namespace std;

namespace dlp {

struct Identity {
    string user;
    string role;
    vector<string> allowed_prefixes;
    PolicyMode min_dlp_mode = PolicyMode::Redact;
};

struct PolicyDecision {
    bool allowed = false;
    int http_status = 403;
    string reason;
    string user = "anonymous";
    string role = "none";
    PolicyMode effective_mode = PolicyMode::Redact;
};

class PolicyEngine {
public:
    PolicyEngine();

    PolicyDecision authorize(string_view auth_header,
                             string_view api_token_header,
                             string_view path,
                             PolicyMode default_mode) const;

private:
    unordered_map<string, Identity> tokens_;
};

}  // namespace dlp
