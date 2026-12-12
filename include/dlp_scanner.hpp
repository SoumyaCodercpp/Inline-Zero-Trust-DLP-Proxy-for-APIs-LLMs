#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

using namespace std;

namespace dlp {

enum class PolicyMode {
    Allow,   // Log findings only, forward original payload
    Redact,  // Replace detected secrets with [REDACTED:<RULE>]
    Block    // Reject request if any secret is detected
};

enum class Decision {
    Allow,
    Redact,
    Block
};

struct Finding {
    string rule_name;
    size_t start = 0;
    size_t end = 0;
};

struct ScanResult {
    Decision decision = Decision::Allow;
    string sanitized_body;
    vector<Finding> findings;
    double scan_time_us = 0.0;
};

struct ScannerConfig {
    PolicyMode mode = PolicyMode::Redact;
    double entropy_threshold = 4.3;
    size_t min_entropy_token_len = 20;
};

class DlpScanner {
public:
    explicit DlpScanner(ScannerConfig config = {});

    ScanResult scan(string_view payload) const;
    ScanResult scan(string_view payload, PolicyMode mode_override) const;

    static double shannon_entropy(string_view token);
    static bool passes_luhn(string_view digits_or_formatted);

private:
    ScannerConfig config_;

    void find_pattern_matches(string_view payload, vector<Finding>& out) const;
    void find_entropy_matches(string_view payload, vector<Finding>& out) const;
};

}  // namespace dlp
