import concurrent.futures
import json
import os
import statistics
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    idx = int((pct / 100.0) * (len(sorted_vals) - 1))
    return sorted_vals[idx]


def send_one(idx):
    kind = idx % 4
    headers = {"Content-Type": "application/json"}
    if kind == 0:
        # Clean developer request -> 200 ALLOW
        headers["Authorization"] = "Bearer tok-dev-002"
        body = b'{"prompt":"Summarize OS virtual memory paging"}'
        expected = 200
    elif kind == 1:
        # Secret leak -> 200 REDACT
        headers["Authorization"] = "Bearer tok-dev-002"
        body = b'{"prompt":"debug with key sk-proj1234567890abcdefGHIJKL"}'
        expected = 200
    elif kind == 2:
        # Guest hitting /v1/chat -> 403 POLICY_DENIED
        headers["Authorization"] = "Bearer tok-guest-003"
        body = b'{"prompt":"hello"}'
        expected = 403
    else:
        # Missing token -> 401 AUTH_DENIED
        body = b'{"prompt":"hello"}'
        expected = 401

    req = urllib.request.Request(
        "http://127.0.0.1:8080/v1/chat",
        data=body,
        headers=headers,
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as e:
        e.read()
        status = e.code
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return status == expected, dt_ms


def main():
    total_requests = 200
    concurrency = 16
    log_path = os.path.join(tempfile.gettempdir(), "dlp_bench_audit.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    upstream = subprocess.Popen(["python", os.path.join(ROOT, "tests", "mock_upstream.py"), "9000"])
    proxy = subprocess.Popen([
        os.path.join(ROOT, "build", "dlp_proxy.exe"),
        "--port", "8080", "--upstream-port", "9000", "--mode", "redact",
        "--threads", "8", "--log", log_path,
    ])

    try:
        time.sleep(0.8)
        t_start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
            results = list(ex.map(send_one, range(total_requests)))
        wall_sec = time.perf_counter() - t_start

        passed = sum(1 for ok, _ in results if ok)
        latencies = sorted(ms for _, ms in results)

        time.sleep(0.2)
        with open(log_path, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]

        scan_us = sorted(ev["scan_us"] for ev in events if ev["decision"] in ("ALLOW", "REDACT", "BLOCK"))
        counts = {}
        for ev in events:
            counts[ev["decision"]] = counts.get(ev["decision"], 0) + 1

        print(f"Requests: {passed}/{total_requests} matched expected status (concurrency={concurrency})")
        print(f"Wall time: {wall_sec:.3f}s | Throughput: {total_requests / wall_sec:.1f} req/s")
        print(
            f"Client e2e latency (ms): p50={percentile(latencies, 50):.2f}, "
            f"p95={percentile(latencies, 95):.2f}, p99={percentile(latencies, 99):.2f}"
        )
        print(
            f"DLP scan overhead (us):  p50={percentile(scan_us, 50):.2f}, "
            f"p95={percentile(scan_us, 95):.2f}, p99={percentile(scan_us, 99):.2f}"
        )
        print("Audit breakdown:", counts)
        assert passed == total_requests, f"Only {passed}/{total_requests} passed"
        assert len(events) == total_requests, f"Expected {total_requests} audit rows, got {len(events)}"
    finally:
        for proc in (proxy, upstream):
            proc.terminate()
            proc.wait(timeout=3)


if __name__ == "__main__":
    main()
