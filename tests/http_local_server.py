from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.reply(False)

    def do_HEAD(self):
        self.reply(True)

    def reply(self, head):
        if self.path == "/ok":
            status, body = 200, b"local fixture"
        elif self.path == "/redirect":
            status, body = 302, b"redirect only"
        elif self.path == "/landing":
            status, body = 200, b"followed redirect"
        elif self.path == "/large":
            status, body = 200, b"x" * 128
        elif self.path == "/large-header":
            status, body = 200, b"ok"
        else:
            status, body = 404, b"missing"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        if status == 302:
            self.send_header("Location", "/landing")
        if self.path == "/large-header":
            self.send_header("X-Too-Large", "x" * 20000)
        self.end_headers()
        if not head:
            self.wfile.write(body)


try:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
except PermissionError:
    print("SKIP", flush=True)
    sys.exit(77)

print(server.server_port, flush=True)
server.serve_forever()
