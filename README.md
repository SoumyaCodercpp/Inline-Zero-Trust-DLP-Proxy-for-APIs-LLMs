# SentinelGate (ZeroTrust-DLP-Proxy)

An inline **Zero-Trust & Data Loss Prevention (DLP) HTTP Proxy** built from scratch in **C++17** (WinSock2 + OS thread pool) that inspects outbound API/LLM payloads in real time to detect, redact, or block leaked secrets and PII with microsecond scan overhead.

## Tech Stack
- **Language:** C++17 (WinLibs GCC 16.2.0, `-static` standalone binaries)
- **Networking:** Windows Sockets 2 (`WinSock2` / `ws2_32`, raw TCP + HTTP/1.1 framing, configurable socket timeouts, HTTP request-size limits)
- **OS & Concurrency:** `std::thread`, `std::mutex`, `std::condition_variable`, bounded task queue with backpressure, RAII socket management
- **DLP & Security:** Single-pass `std::string_view` pattern matching, Luhn checksum validation, Shannon entropy scoring, Zero-Trust Bearer/API-token RBAC
- **Observability:** Thread-safe structured JSONL audit logging (`audit_logger`)
- **Build & Test:** CMake + Ninja, C++ unit tests, Python 3.12 mock upstream, smoke tests, and concurrent load benchmark

## Architecture
1. **Zero-Trust Identity & RBAC Gate (`policy_engine`)**: Validates `Authorization: Bearer <token>` / `X-API-Token` (`401` on missing/invalid) and enforces per-role route prefixes + minimum DLP strictness (`403` on policy deny).
2. **Single-Pass DLP Scanner (`dlp_scanner`)**: Regex-free `std::string_view` scanner detecting OpenAI keys, AWS access keys, GitHub tokens, JWTs, SSNs, Luhn-validated credit cards, and unknown high-entropy secrets via **Shannon entropy**.
3. **Multi-Threaded WinSock2 Proxy (`http_proxy`, `thread_pool`)**: Fixed OS worker pool backed by a bounded task queue (default capacity `1024`) that immediately rejects overflow connections with `HTTP 503 Service Unavailable`, enforces client/upstream socket timeouts and configurable HTTP header/body size limits, safely rejects malformed, incomplete, or oversized requests, and uses RAII socket management with `ALLOW` / `REDACT` / `BLOCK` enforcement.
4. **Thread-Safe JSONL Audit Logger (`audit_logger`)**: Records `ts_ms`, `user`, `role`, `method`, `path`, `decision`, `findings`, `scan_us`, and `total_ms`.

## Build & Run (Windows)
```powershell
cmake -S . -B build -G Ninja
cmake --build build
```

Run unit tests:
```powershell
.\build\dlp_tests.exe
.\build\thread_pool_tests.exe
```

Run end-to-end Zero-Trust + DLP + Audit smoke tests:
```powershell
python tests\smoke_test.py
```

Run network reliability tests (timeouts, oversized headers/bodies, malformed/incomplete requests):
```powershell
python tests\test_network_reliability.py
```

Run concurrent traffic benchmark (200 requests, 16 concurrent clients):
```powershell
python tests\benchmark.py
```

## Measured Benchmark (Local Windows, 8 Worker Threads, 16 Concurrent Clients)
- **Requests:** 200/200 matched expected status (`50 ALLOW`, `50 REDACT`, `50 POLICY_DENIED`, `50 AUTH_DENIED`)
- **Throughput:** `678.7 req/s` (`0.295s` wall time)
- **DLP Scan Overhead:** `p50 = 17.30 us`, `p95 = 19.70 us`, `p99 = 37.50 us`
- **Client End-to-End Latency:** `p50 = 7.93 ms`, `p95 = 21.65 ms`, `p99 = 168.67 ms`

## Reliability & Overload Handling
- **Bounded Queue & Backpressure:** `ThreadPool` enforces a configurable maximum queue capacity (default `1024`) to prevent unbounded memory growth under traffic spikes.
- **Immediate Rejection:** When the queue is full or shutdown has started, `submit()` immediately returns `false` without blocking the accept loop.
- **Safe Socket Cleanup:** Rejected connections receive `HTTP/1.1 503 Service Unavailable` (`{"error":"server_busy","reason":"queue_full"}`) and are closed once by an RAII `SocketGuard` in the accept loop; accepted connections are closed by the worker's `SocketGuard`.
- **Graceful Shutdown:** `shutdown()` sets `stop_`, rejects new submissions, wakes all workers, drains remaining queued tasks, and joins all worker threads.
- **Socket Timeouts:** Client receive/send timeouts default to `5000 ms`; upstream connect timeout defaults to `3000 ms` and upstream I/O timeouts default to `5000 ms`.
- **Request-Size Limits & Error Responses:** Enforces `16384` bytes max headers and `1048576` bytes max body; returns `HTTP 413 Payload Too Large` for oversized requests, `HTTP 400 Bad Request` for malformed/incomplete requests or client timeouts, and `HTTP 502 Bad Gateway` for upstream failures/timeouts.

## Configuration (`ProxyConfig` & CLI Flags)
- `--port <n>` (default `8080`), `--upstream-port <n>` (default `9000`), `--mode <redact|block|allow>` (default `redact`), `--threads <n>` (default `4`), `--max-queue <n>` (default `1024`)
- `--client-timeout-ms <ms>` (sets client recv/send timeouts, default `5000`), `--upstream-timeout-ms <ms>` (sets upstream connect/I/O timeouts, defaults `3000` / `5000`)
- `--max-header-bytes <n>` (default `16384`), `--max-body-bytes <n>` (default `1048576`), `--log <path>` (default `audit.jsonl`), `--no-auth`
