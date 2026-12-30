"""DMZ server. Holds the last status the monitor pushed; it cannot ask the plant for anything."""
import http.server

from common import key_ok

state = {"body": b"{}"}


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(state["body"])))
        self.end_headers()
        self.wfile.write(state["body"])

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok = key_ok(self.headers)
        if ok:
            state["body"] = body
        self.send_response(204 if ok else 403)
        self.end_headers()

    def log_message(self, *_):
        pass


http.server.ThreadingHTTPServer(("", 8080), H).serve_forever()
