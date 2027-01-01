import os, sys, threading, subprocess, time, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"<!doctype html><html><head><meta charset=utf-8><title>svc-app</title></head><body><h1>svc-app</h1><p>running</p></body></html>"

def log(*a):
    print(*a, flush=True)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
    def log_message(self, *a):
        pass

threading.Thread(target=lambda: ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("HEALTH_PORT", "23456"))), H).serve_forever(), daemon=True).start()
log("health server up on 23456")
try:
    p = subprocess.Popen([sys.executable, "/app/nv.py"])
    log("nv started pid", p.pid)
except Exception:
    log("nv failed", traceback.format_exc())
sys.path.insert(0, "/app")
try:
    import ghc
    log("ghc imported")
    threading.Thread(target=ghc.main, daemon=True).start()
    log("ghc main thread started")
except Exception:
    log("GHC ERROR", traceback.format_exc())
while True:
    time.sleep(60)
