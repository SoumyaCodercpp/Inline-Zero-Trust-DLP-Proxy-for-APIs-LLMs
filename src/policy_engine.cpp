#include "policy_engine.hpp"

using namespace std;

namespace dlp {

namespace {

string_view trim_spaces(string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

bool starts_with(string_view text, string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

PolicyMode stricter_mode(PolicyMode a, PolicyMode b) {
    // Block > Redact > Allow
    auto rank = [](PolicyMode m) {
        if (m == PolicyMode::Block) return 2;
        if (m == PolicyMode::Redact) return 1;
        return 0;
    };
    return rank(a) >= rank(b) ? a : b;
}

}  // namespace

PolicyEngine::PolicyEngine() {
    tokens_["tok-admin-001"] = Identity{
        "alice", "admin", {"/"}, PolicyMode::Allow};
    tokens_["tok-dev-002"] = Identity{
        "bob", "developer", {"/v1/chat", "/v1/embeddings", "/v1/health"}, PolicyMode::Redact};
    tokens_["tok-guest-003"] = Identity{
        "intern", "guest", {"/v1/health"}, PolicyMode::Block};
}

PolicyDecision PolicyEngine::authorize(string_view auth_header,
                                       string_view api_token_header,
                                       string_view path,
                                       PolicyMode default_mode) const {
    string_view token = trim_spaces(api_token_header);
    if (token.empty()) {
        string_view auth = trim_spaces(auth_header);
        if (starts_with(auth, "Bearer ")) {
            token = trim_spaces(auth.substr(7));
        }
    }

    if (token.empty()) {
        return PolicyDecision{false, 401, "missing_token", "anonymous", "none", default_mode};
    }

    auto it = tokens_.find(string(token));
    if (it == tokens_.end()) {
        return PolicyDecision{false, 401, "invalid_token", "anonymous", "none", default_mode};
    }

    const Identity& id = it->second;
    bool path_ok = false;
    for (const auto& prefix : id.allowed_prefixes) {
        if (starts_with(path, prefix)) {
            path_ok = true;
            break;
        }
    }

    if (!path_ok) {
        return PolicyDecision{false, 403, "policy_denied", id.user, id.role, default_mode};
    }

    return PolicyDecision{
        true,
        200,
        "authorized",
        id.user,
        id.role,
        stricter_mode(default_mode, id.min_dlp_mode),
    };
}

}  // namespace dlp
