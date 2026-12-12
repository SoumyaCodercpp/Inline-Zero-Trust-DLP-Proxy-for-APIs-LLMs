#include "dlp_scanner.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>

using namespace std;

namespace dlp {

namespace {

bool is_alnum_char(char c) {
    return isalnum(static_cast<unsigned char>(c)) != 0;
}

bool is_digit_char(char c) {
    return isdigit(static_cast<unsigned char>(c)) != 0;
}

bool is_upper_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z');
}

bool is_url_safe_char(char c) {
    return is_alnum_char(c) || c == '_' || c == '-';
}

bool is_token_char(char c) {
    return is_alnum_char(c) || c == '_' || c == '-' || c == '+' || c == '/';
}

bool is_github_prefix(string_view s, size_t pos) {
    if (pos + 4 > s.size() || s[pos] != 'g' || s[pos + 1] != 'h' || s[pos + 3] != '_') {
        return false;
    }
    char kind = s[pos + 2];
    return kind == 'p' || kind == 'o' || kind == 'u' || kind == 's' || kind == 'r';
}

bool overlaps_existing(const vector<Finding>& findings, size_t start, size_t end) {
    for (const auto& f : findings) {
        if (start < f.end && end > f.start) {
            return true;
        }
    }
    return false;
}

void add_if_no_overlap(vector<Finding>& out, const char* rule, size_t start, size_t end) {
    if (!overlaps_existing(out, start, end)) {
        out.push_back(Finding{rule, start, end});
    }
}

size_t match_jwt(string_view s, size_t pos) {
    if (s.substr(pos, 3) != "eyJ") {
        return 0;
    }
    size_t cur = pos;
    for (int part = 0; part < 3; ++part) {
        if (part == 1 && s.substr(cur, 3) != "eyJ") {
            return 0;
        }
        size_t start = cur;
        while (cur < s.size() && is_url_safe_char(s[cur])) {
            cur++;
        }
        if (cur - start < 10) {
            return 0;
        }
        if (part < 2) {
            if (cur >= s.size() || s[cur] != '.') {
                return 0;
            }
            cur++;
        }
    }
    return cur - pos;
}

size_t match_ssn(string_view s, size_t pos) {
    if (pos + 11 > s.size()) {
        return 0;
    }
    if (pos > 0 && is_digit_char(s[pos - 1])) {
        return 0;
    }
    if (pos + 11 < s.size() && is_digit_char(s[pos + 11])) {
        return 0;
    }
    if (s[pos + 3] != '-' || s[pos + 6] != '-') {
        return 0;
    }
    for (int offset : {0, 1, 2, 4, 5, 7, 8, 9, 10}) {
        if (!is_digit_char(s[pos + offset])) {
            return 0;
        }
    }
    return 11;
}

size_t match_credit_card(string_view s, size_t pos) {
    if (!is_digit_char(s[pos])) {
        return 0;
    }
    if (pos > 0 && is_digit_char(s[pos - 1])) {
        return 0;
    }
    size_t cur = pos;
    int digits = 0;
    while (cur < s.size()) {
        if (is_digit_char(s[cur])) {
            digits++;
            cur++;
            if (digits > 16) {
                return 0;
            }
        } else if ((s[cur] == ' ' || s[cur] == '-') && cur + 1 < s.size() && is_digit_char(s[cur + 1])) {
            cur++;
        } else {
            break;
        }
    }
    if (digits < 13 || digits > 16) {
        return 0;
    }
    if (!DlpScanner::passes_luhn(s.substr(pos, cur - pos))) {
        return 0;
    }
    return cur - pos;
}

}  // namespace

DlpScanner::DlpScanner(ScannerConfig config) : config_(config) {}

double DlpScanner::shannon_entropy(string_view token) {
    if (token.empty()) {
        return 0.0;
    }
    array<size_t, 256> counts{};
    for (unsigned char c : token) {
        counts[c]++;
    }
    double entropy = 0.0;
    const double len = static_cast<double>(token.size());
    for (size_t count : counts) {
        if (count == 0) {
            continue;
        }
        const double p = static_cast<double>(count) / len;
        entropy -= p * log2(p);
    }
    return entropy;
}

bool DlpScanner::passes_luhn(string_view text) {
    int sum = 0;
    bool double_digit = false;
    int digit_count = 0;

    for (auto it = text.rbegin(); it != text.rend(); ++it) {
        if (*it < '0' || *it > '9') {
            continue;
        }
        int d = *it - '0';
        if (double_digit) {
            d *= 2;
            if (d > 9) {
                d -= 9;
            }
        }
        sum += d;
        double_digit = !double_digit;
        digit_count++;
    }
    return digit_count >= 13 && digit_count <= 16 && (sum % 10 == 0);
}

void DlpScanner::find_pattern_matches(string_view payload, vector<Finding>& out) const {
    size_t i = 0;
    while (i < payload.size()) {
        // 1. OpenAI key: sk-[A-Za-z0-9_-]{20,}
        if (payload.substr(i, 3) == "sk-") {
            size_t j = i + 3;
            while (j < payload.size() && is_url_safe_char(payload[j])) {
                j++;
            }
            if (j - (i + 3) >= 20) {
                add_if_no_overlap(out, "OPENAI_KEY", i, j);
                i = j;
                continue;
            }
        }

        // 2. AWS access key: AKIA[0-9A-Z]{16}
        if (payload.substr(i, 4) == "AKIA" && i + 20 <= payload.size()) {
            bool ok = true;
            for (size_t k = 0; k < 16; ++k) {
                if (!is_upper_alnum(payload[i + 4 + k])) {
                    ok = false;
                    break;
                }
            }
            if (ok && (i + 20 == payload.size() || !is_upper_alnum(payload[i + 20]))) {
                add_if_no_overlap(out, "AWS_ACCESS_KEY", i, i + 20);
                i += 20;
                continue;
            }
        }

        // 3. GitHub token: gh[pousr]_[A-Za-z0-9]{20,}
        if (is_github_prefix(payload, i)) {
            size_t j = i + 4;
            while (j < payload.size() && is_alnum_char(payload[j])) {
                j++;
            }
            if (j - (i + 4) >= 20) {
                add_if_no_overlap(out, "GITHUB_TOKEN", i, j);
                i = j;
                continue;
            }
        }

        // 4. JWT: eyJ... . eyJ... . ...
        if (size_t jwt_len = match_jwt(payload, i); jwt_len > 0) {
            add_if_no_overlap(out, "JWT_TOKEN", i, i + jwt_len);
            i += jwt_len;
            continue;
        }

        // 5. SSN: ddd-dd-dddd
        if (size_t ssn_len = match_ssn(payload, i); ssn_len > 0) {
            add_if_no_overlap(out, "SSN", i, i + ssn_len);
            i += ssn_len;
            continue;
        }

        // 6. Credit card (13-16 digits + Luhn check)
        if (size_t cc_len = match_credit_card(payload, i); cc_len > 0) {
            add_if_no_overlap(out, "CREDIT_CARD", i, i + cc_len);
            i += cc_len;
            continue;
        }

        i++;
    }
}

void DlpScanner::find_entropy_matches(string_view payload, vector<Finding>& out) const {
    size_t i = 0;
    while (i < payload.size()) {
        if (!is_token_char(payload[i])) {
            i++;
            continue;
        }
        size_t j = i;
        while (j < payload.size() && is_token_char(payload[j])) {
            j++;
        }
        const size_t len = j - i;
        const string_view token = payload.substr(i, len);

        // Skip file paths / URL fragments with multiple slashes to reduce false positives.
        const auto slash_count = count(token.begin(), token.end(), '/');
        if (len >= config_.min_entropy_token_len && slash_count <= 1 &&
            !overlaps_existing(out, i, j) &&
            shannon_entropy(token) >= config_.entropy_threshold) {
            out.push_back(Finding{"HIGH_ENTROPY_SECRET", i, j});
        }
        i = j;
    }
}

ScanResult DlpScanner::scan(string_view payload) const {
    return scan(payload, config_.mode);
}

ScanResult DlpScanner::scan(string_view payload, PolicyMode mode_override) const {
    const auto t0 = chrono::steady_clock::now();

    ScanResult result;
    find_pattern_matches(payload, result.findings);
    find_entropy_matches(payload, result.findings);

    sort(result.findings.begin(), result.findings.end(),
         [](const Finding& a, const Finding& b) { return a.start < b.start; });

    if (result.findings.empty() || mode_override == PolicyMode::Allow) {
        result.decision = Decision::Allow;
        result.sanitized_body.assign(payload);
    } else if (mode_override == PolicyMode::Block) {
        result.decision = Decision::Block;
    } else {
        result.decision = Decision::Redact;
        string redacted;
        redacted.reserve(payload.size());
        size_t cursor = 0;
        for (const auto& f : result.findings) {
            if (f.start > cursor) {
                redacted.append(payload.substr(cursor, f.start - cursor));
            }
            redacted.append("[REDACTED:");
            redacted.append(f.rule_name);
            redacted.append("]");
            cursor = f.end;
        }
        if (cursor < payload.size()) {
            redacted.append(payload.substr(cursor));
        }
        result.sanitized_body = move(redacted);
    }

    const auto t1 = chrono::steady_clock::now();
    result.scan_time_us =
        chrono::duration<double, micro>(t1 - t0).count();
    return result;
}

}  // namespace dlp
