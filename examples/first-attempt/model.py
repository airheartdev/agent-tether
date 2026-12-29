#!/usr/bin/env python3
"""A stand-in model endpoint for the README's first attempt.

It calls no provider: it asks for one lookup, then answers from its result.
A real endpoint sends the conversation to a provider with your credentials.
"""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Model(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        history = body.get("History") or []
        if history:
            answer = {"Text": "Summary: " + history[-1]["Result"]["Text"]}
        else:
            answer = {"Call": {"id": "call_1", "name": "lookup", "arguments": {"topic": "Example"}}}
        reply = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18080), Model).serve_forever()
