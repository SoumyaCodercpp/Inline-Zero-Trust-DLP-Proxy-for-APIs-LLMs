#include "dlp_scanner.hpp"

#include <cassert>
#include <iostream>

using namespace std;
using dlp::Decision;
using dlp::DlpScanner;
using dlp::PolicyMode;
using dlp::ScannerConfig;

namespace {

void test_clean_payload_allowed() {
    DlpScanner scanner(ScannerConfig{PolicyMode::Redact});
    const auto res = scanner.scan(R"({"prompt": "Explain TCP congestion control in simple terms."})");
    assert(res.decision == Decision::Allow);
    assert(res.findings.empty());
    assert(res.sanitized_body == R"({"prompt": "Explain TCP congestion control in simple terms."})");
}

void test_redacts_openai_and_aws_keys() {
    DlpScanner scanner(ScannerConfig{PolicyMode::Redact});
    const string input =
        "Use key sk-proj1234567890abcdefGHIJKL and aws AKIAIOSFODNN7EXAMPLE please.";
    const auto res = scanner.scan(input);

    assert(res.decision == Decision::Redact);
    assert(res.findings.size() == 2);
    assert(res.findings[0].rule_name == "OPENAI_KEY");
    assert(res.findings[1].rule_name == "AWS_ACCESS_KEY");
    assert(res.sanitized_body ==
           "Use key [REDACTED:OPENAI_KEY] and aws [REDACTED:AWS_ACCESS_KEY] please.");
}

void test_block_mode_rejects_ssn() {
    DlpScanner scanner(ScannerConfig{PolicyMode::Block});
    const auto res = scanner.scan("Customer SSN is 123-45-6789.");
    assert(res.decision == Decision::Block);
    assert(res.findings.size() == 1);
    assert(res.findings[0].rule_name == "SSN");
    assert(res.sanitized_body.empty());
}

void test_high_entropy_unknown_secret_detected() {
    DlpScanner scanner(ScannerConfig{PolicyMode::Redact, 4.2, 20});
    const auto res = scanner.scan("secret=9fK2mP8qLx7vR4zW1nB6yT3cH5jD0sA");
    assert(res.decision == Decision::Redact);
    assert(res.findings.size() == 1);
    assert(res.findings[0].rule_name == "HIGH_ENTROPY_SECRET");
    assert(res.sanitized_body == "secret=[REDACTED:HIGH_ENTROPY_SECRET]");
}

void test_luhn_filters_random_digits() {
    DlpScanner scanner(ScannerConfig{PolicyMode::Redact});
    const auto non_card = scanner.scan("order_id=1111222233334445");
    assert(non_card.decision == Decision::Allow);
    assert(non_card.findings.empty());

    const auto card = scanner.scan("card=4111111111111111");
    assert(card.decision == Decision::Redact);
    assert(card.findings.size() == 1);
    assert(card.findings[0].rule_name == "CREDIT_CARD");
}

}  // namespace

int main() {
    test_clean_payload_allowed();
    test_redacts_openai_and_aws_keys();
    test_block_mode_rejects_ssn();
    test_high_entropy_unknown_secret_detected();
    test_luhn_filters_random_digits();

    cout << "All Milestone 1 DLP scanner tests passed!\n";
    return 0;
}
