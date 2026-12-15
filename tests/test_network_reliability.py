import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def start_slow_upstream(port, delay_sec):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                conn.recv(4096)
                time.sleep(delay_sec)
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv


def raw_exchange(port, chunks, close_write=False):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        for data, delay in chunks:
            if data:
                s.sendall(data)
            if delay > 0:
                time.sleep(delay)
        if close_write:
            s.shutdown(socket.SHUT_WR)
        resp = b""
        while True:
            part = s.recv(4096)
            if not part:
                break
            resp += part
        return resp.decode("utf-8", errors="replace")
    finally:
        s.close()


def main():
    log_path = os.path.join(tempfile.gettempdir(), "dlp_reliability_audit.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    slow_srv = start_slow_upstream(9001, delay_sec=1.2)
    proxy = subprocess.Popen([
        os.path.join(ROOT, "build", "dlp_proxy.exe"),
        "--port", "8082",
        "--upstream-port", "9001",
        "--client-timeout-ms", "300",
        "--upstream-timeout-ms", "300",
        "--max-header-bytes", "512",
        "--max-body-bytes", "64",
        "--log", log_path,
    ])

    try:
        time.sleep(0.8)

        # 1. Client receive timeout
        r_timeout = raw_exchange(8082, [(b"POST /v1/chat HTTP/1.1\r\n", 0.5)])
        assert "400 Bad Request" in r_timeout and "request_timeout" in r_timeout, r_timeout
        print("[PASS] Client timeout -> 400 request_timeout")

        # 2. Oversized headers (> 512 bytes)
        big_hdr = b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + (b"A" * 600) + b"\r\n\r\n"
        r_big_hdr = raw_exchange(8082, [(big_hdr, 0)])
        assert "413 Payload Too Large" in r_big_hdr and "payload_too_large" in r_big_hdr, r_big_hdr
        print("[PASS] Oversized headers -> 413 Payload Too Large")

        # 3. Oversized body (> 64 bytes)
        big_body = (
            b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer tok-dev-002\r\nContent-Length: 100\r\n\r\n" + (b"B" * 100)
        )
        r_big_body = raw_exchange(8082, [(big_body, 0)])
        assert "413 Payload Too Large" in r_big_body and "payload_too_large" in r_big_body, r_big_body
        print("[PASS] Oversized body -> 413 Payload Too Large")

        # 4. Malformed request (invalid request line / Content-Length)
        r_malformed = raw_exchange(8082, [(b"BADREQUESTLINE\r\nContent-Length: abc\r\n\r\n", 0)])
        assert "400 Bad Request" in r_malformed and "malformed_http_request" in r_malformed, r_malformed
        print("[PASS] Malformed request -> 400 Bad Request")

        # 5. Incomplete request (client closes before Content-Length body arrives)
        incomplete = (
            b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer tok-dev-002\r\nContent-Length: 20\r\n\r\nhi"
        )
        r_incomplete = raw_exchange(8082, [(incomplete, 0)], close_write=True)
        assert "400 Bad Request" in r_incomplete and "malformed_http_request" in r_incomplete, r_incomplete
        print("[PASS] Incomplete request -> 400 Bad Request")

        # 6. Upstream response timeout -> 502 Bad Gateway
        valid_req = (
            b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer tok-dev-002\r\nContent-Length: 16\r\n\r\n{\"prompt\":\"hi!\"}"
        )
        r_up_timeout = raw_exchange(8082, [(valid_req, 0)])
        assert "502 Bad Gateway" in r_up_timeout and "upstream_unreachable" in r_up_timeout, r_up_timeout
        print("[PASS] Upstream timeout -> 502 Bad Gateway")

        # 7. Verify incomplete/malformed/oversized requests never reached auth/DLP audit log
        time.sleep(0.1)
        with open(log_path, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]
        assert len(events) == 1 and events[0]["decision"] == "UPSTREAM_ERROR", events
        print("[PASS] Incomplete/oversized requests bypassed auth/DLP/upstream cleanly")

        print("All network-level reliability tests passed!")
    finally:
        proxy.terminate()
        proxy.wait(timeout=3)
        slow_srv.close()


if __name__ == "__main__":
    main()
