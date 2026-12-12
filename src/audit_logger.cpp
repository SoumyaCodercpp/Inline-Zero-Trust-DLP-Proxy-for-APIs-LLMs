#include "audit_logger.hpp"

#include <chrono>
#include <iomanip>
#include <sstream>

using namespace std;

namespace dlp {

namespace {

string escape_json(string_view s) {
    string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(c);
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else {
            out.push_back(c);
        }
    }
    return out;
}

}  // namespace

AuditLogger::AuditLogger(const string& file_path)
    : file_path_(file_path), stream_(file_path, ios::app) {}

void AuditLogger::log(const AuditEvent& event) {
    const auto now_ms = chrono::duration_cast<chrono::milliseconds>(
                            chrono::system_clock::now().time_since_epoch())
                            .count();

    ostringstream line;
    line << fixed << setprecision(3);
    line << "{\"ts_ms\":" << now_ms
         << ",\"user\":\"" << escape_json(event.user) << "\""
         << ",\"role\":\"" << escape_json(event.role) << "\""
         << ",\"method\":\"" << escape_json(event.method) << "\""
         << ",\"path\":\"" << escape_json(event.path) << "\""
         << ",\"decision\":\"" << escape_json(event.decision) << "\""
         << ",\"findings\":[";

    for (size_t i = 0; i < event.findings.size(); ++i) {
        if (i > 0) line << ",";
        line << "\"" << escape_json(event.findings[i].rule_name) << "\"";
    }
    line << "]"
         << ",\"scan_us\":" << event.scan_us
         << ",\"total_ms\":" << event.total_ms
         << "}\n";

    lock_guard<mutex> lock(mutex_);
    if (stream_.is_open()) {
        stream_ << line.str();
        stream_.flush();
    }
}

}  // namespace dlp
