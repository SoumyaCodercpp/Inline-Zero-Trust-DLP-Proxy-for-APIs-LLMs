import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    log_path = os.path.join(tempfile.gettempdir(), "dlp_smoke_audit.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    upstream = subprocess.Popen(["python", os.path.join(ROOT, "tests", "mock_upstream.py"), "9000"])
    proxy_redact = subprocess.Popen([
        os.path.join(ROOT, "build", "dlp_proxy.exe"),
        "--port", "8080", "--upstream-port", "9000", "--mode", "redact", "--log", log_path,
    ])
    proxy_block = subprocess.Popen([
        os.path.join(ROOT, "build", "dlp_proxy.exe"),
        "--port", "8081", "--upstream-port", "9000", "--mode", "block", "--log", log_path,
    ])

    try:
        time.sleep(0.8)

        # 1. Missing token -> 401 Unauthorized
        req_no_auth = urllib.request.Request(
            "http://127.0.0.1:8080/v1/chat",
            data=b'{"prompt":"hello"}',
            method="POST",
        )
        try:
            urllib.request.urlopen(req_no_auth, timeout=3)
            raise AssertionError("Expected 401")
        except urllib.error.HTTPError as e:
            assert e.code == 401
            print("[PASS] Zero-Trust missing token -> 401")

        # 2. Guest token hitting /v1/chat -> 403 policy_denied
        req_guest = urllib.request.Request(
            "http://127.0.0.1:8080/v1/chat",
            data=b'{"prompt":"hello"}',
            headers={"Authorization": "Bearer tok-guest-003"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req_guest, timeout=3)
            raise AssertionError("Expected 403 policy_denied")
        except urllib.error.HTTPError as e:
            assert e.code == 403
            d_guest = json.loads(e.read().decode())
            assert d_guest["error"] == "policy_denied"
            print("[PASS] Zero-Trust RBAC denied guest -> 403:", d_guest)

        # 3. Developer token + clean request -> 200 ALLOW (and Authorization stripped)
        req_clean = urllib.request.Request(
            "http://127.0.0.1:8080/v1/chat",
            data=b'{"prompt":"hello"}',
            headers={
                "Authorization": "Bearer tok-dev-002",
                "X-Custom-App": "sentinel-demo",
            },
            method="POST",
        )
        with urllib.request.urlopen(req_clean, timeout=3) as r1:
            d1 = json.loads(r1.read().decode())
            assert r1.status == 200
            assert d1["dlp_action_header"] == "ALLOW"
            assert "authorization" not in d1["received_headers"]
            assert d1["received_headers"].get("x-custom-app") == "sentinel-demo"
            print("[PASS] Clean request (auth stripped, custom header preserved):", d1["dlp_action_header"])

        # 4. Developer token + OpenAI key -> 200 REDACT (and X-API-Token stripped)
        req_redact = urllib.request.Request(
            "http://127.0.0.1:8080/v1/chat",
            data=b"key=sk-proj1234567890abcdefGHIJKL",
            headers={
                "X-API-Token": "tok-dev-002",
                "X-Custom-App": "sentinel-demo",
            },
            method="POST",
        )
        with urllib.request.urlopen(req_redact, timeout=3) as r2:
            d2 = json.loads(r2.read().decode())
            assert r2.status == 200
            assert d2["dlp_action_header"] == "REDACT"
            assert d2["received_body"] == "key=[REDACTED:OPENAI_KEY]"
            assert "x-api-token" not in d2["received_headers"]
            assert d2["received_headers"].get("x-custom-app") == "sentinel-demo"
            print("[PASS] Redact mode (X-API-Token stripped):", d2["received_body"])

        # 5. Admin token + SSN in BLOCK mode -> 403 blocked_by_dlp
        req_block = urllib.request.Request(
            "http://127.0.0.1:8081/v1/chat",
            data=b"ssn=123-45-6789",
            headers={"Authorization": "Bearer tok-admin-001"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req_block, timeout=3)
            raise AssertionError("Expected 403 blocked_by_dlp")
        except urllib.error.HTTPError as e:
            assert e.code == 403
            d3 = json.loads(e.read().decode())
            assert d3["error"] == "blocked_by_dlp"
            print("[PASS] Block mode:", d3)

        # 6. Verify structured JSONL audit log
        time.sleep(0.2)
        with open(log_path, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]
        assert len(events) == 5, f"Expected 5 audit events, got {len(events)}"
        decisions = {ev["decision"] for ev in events}
        assert decisions == {"AUTH_DENIED", "POLICY_DENIED", "ALLOW", "REDACT", "BLOCK"}
        print(f"[PASS] Audit log verified ({len(events)} JSONL events):", sorted(decisions))

        print("All Milestone 3 Zero-Trust + DLP + Audit tests passed!")
    finally:
        for proc in (proxy_redact, proxy_block, upstream):
            proc.terminate()
            proc.wait(timeout=3)


if __name__ == "__main__":
    main()
