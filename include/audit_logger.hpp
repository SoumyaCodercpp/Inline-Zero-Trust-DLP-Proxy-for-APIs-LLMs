#pragma once

#include "dlp_scanner.hpp"

#include <fstream>
#include <mutex>
#include <string>
#include <vector>

using namespace std;

namespace dlp {

struct AuditEvent {
    string user;
    string role;
    string method;
    string path;
    string decision;
    vector<Finding> findings;
    double scan_us = 0.0;
    double total_ms = 0.0;
};

class AuditLogger {
public:
    explicit AuditLogger(const string& file_path);

    void log(const AuditEvent& event);

private:
    string file_path_;
    ofstream stream_;
    mutex mutex_;
};

}  // namespace dlp
