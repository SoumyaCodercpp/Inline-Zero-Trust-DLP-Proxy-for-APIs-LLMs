import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys


class EchoHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        payload = {
            "upstream_received_path": self.path,
            "dlp_action_header": self.headers.get("X-DLP-Action", "NONE"),
            "received_headers": {k.lower(): v for k, v in self.headers.items()},
            "received_body": body,
        }
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
    server = ThreadingHTTPServer(("127.0.0.1", port), EchoHandler)
    print(f"[mock-upstream] Listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()
