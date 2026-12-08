"""A stand-in for an OpenAI-compatible model: answers every chat completion with the last user text, echoed.

Used by sealwing_e2e.sh: a Sealwing started for the tests gets this as its model server.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    """Answers POST /v1/chat/completions; anything else is 404."""

    def do_POST(self):  # noqa: N802 (name set by BaseHTTPRequestHandler)
        """One fixed-shape answer: the last user message, with "echo: " in front."""
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        last = ""
        for message in body.get("messages", []):
            if message.get("role") == "user":
                content = message.get("content")
                last = content if isinstance(content, str) else json.dumps(content)[:200]
        answer = json.dumps({"choices": [{"message": {"role": "assistant", "content": f"echo: {last}"},
                                          "finish_reason": "stop"}]}).encode()
        self.send_response(200 if self.path.endswith("/chat/completions") else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        """No request log."""


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
