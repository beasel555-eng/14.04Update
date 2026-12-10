# Serve this folder to the console. Windows twin of serve.sh:
#
#   serve.bat              double-click, port 8000
#   serve.bat 8080         another port
#
# Same rules as serve.sh:
#   * code (html/js/css/bin/manifest) revalidates every load, so a corrected
#     module or payload always arrives; images are cached outright
#   * text/javascript for .js so the ES modules load as modules, and
#     text/cache-manifest for .appcache or the offline cache never fills
#   * loghook.js POSTs the on-screen console text to /log; this server
#     appends it to
#         logs/console-<YYYYmmdd-HHMMSS>.log   (one file per run)
#         logs/latest.log                      (same stream, easy to open)
#     and echoes the same lines into this window.
#
# There is no command channel and no auto-run endpoint: the pages are plain
# static files, and the run starts from a link on index.html.

import os
import socket
import sys
import threading
from datetime import datetime
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

try:
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")
except Exception:
    pass

os.chdir(os.path.dirname(os.path.abspath(__file__)))

LOGDIR = os.path.join(os.getcwd(), "logs")
lock = threading.Lock()
session_path = None
latest_path = os.path.join(LOGDIR, "latest.log")


def session_file():
    global session_path
    if session_path is None:
        os.makedirs(LOGDIR, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        session_path = os.path.join(LOGDIR, "console-%s.log" % ts)
        with open(latest_path, "w", encoding="utf-8") as f:
            f.write("# serve.py session %s -- mirrors logs/%s\n"
                    % (ts, os.path.basename(session_path)))
    return session_path


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".js": "text/javascript",
        ".css": "text/css",
        ".bin": "application/octet-stream",
        # Without this the manifest arrives as a download and the browser
        # ignores it, so the offline cache never fills.
        ".appcache": "text/cache-manifest",
    }

    CACHEABLE = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico")

    # Short links so the console URL is easy to type on the PS4 pad.
    SHORT = {
        "/a": "jb.html?log=1&afterglow=run&fw=14.04&ag=aio",
        "/r": "jb.html?log=1&afterglow=run&fw=14.04&mode=kpstep&g=drain:16&g=drainsz:0x4000&route=dce",
        "/rp": "jb.html?log=1&afterglow=run&fw=14.04&mode=kpstep&g=drain:16&g=drainsz:0x4000&route=pipe",
        "/rd": "jb.html?log=1&afterglow=run&fw=14.04&mode=kpstep&g=drain:16&g=drainsz:0x4000&route=dce",
        "/p": "jb.html?log=1&afterglow=probe&fw=14.04",
        "/l": "jb.html?log=1&afterglow=lab&fw=14.04",
        "/d": "jb.html?log=1&afterglow=dceprobe&fw=14.04",
        "/t": "jb.html?log=1&afterglow=tester&fw=14.04",
    }

    def do_GET(self):
        raw = self.path
        path = raw.split("?")[0].rstrip("/") or "/"
        target = self.SHORT.get(path)
        if target:
            qs = raw.split("?", 1)[1] if "?" in raw else ""
            if qs:
                target += ("&" if "?" in target else "?") + qs
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        super().do_GET()

    def end_headers(self):
        p = self.path.split("?")[0].lower()
        if p.endswith(self.CACHEABLE):
            self.send_header("Cache-Control", "public, max-age=604800")
        else:
            # no-cache, not no-store: the file may be KEPT, but has to be
            # revalidated before it is used. A corrected module or payload
            # still arrives immediately, while an unchanged 500 KB payload
            # costs a 304 instead of a full download.
            self.send_header("Cache-Control", "no-cache, must-revalidate")
        super().end_headers()

    def do_POST(self):
        path, _, qs = self.path.partition("?")
        if path != "/log":
            self.send_response(404)
            self.end_headers()
            return
        # ?sink=name sends one machine's stream to its own file, so a second
        # console's run never lands in the host's latest.log.
        sink = ""
        if qs:
            for pair in qs.split("&"):
                k, _, v = pair.partition("=")
                if k in ("sink", "as"):
                    sink = v.strip().lower()
        sink = "".join(ch for ch in sink if ch.isalnum() or ch in "_-")[:24]
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n > 1024 * 1024:
            self.send_response(413)
            self.end_headers()
            return
        data = self.rfile.read(n) if n > 0 else b""
        try:
            text = data.decode("utf-8", "replace")
        except Exception:
            text = ""
        if text:
            if sink:
                fn = os.path.join(LOGDIR, "remote-%s.log" % sink)
                if os.path.getsize(fn) < 16 * 1024 * 1024 if os.path.exists(fn) else True:
                    with lock:
                        os.makedirs(LOGDIR, exist_ok=True)
                        with open(fn, "a", encoding="utf-8") as f:
                            f.write(text)
                    sys.stdout.write("[%s] %s" % (sink, text))
                    sys.stdout.flush()
            else:
                with lock:
                    fn = session_file()
                    with open(fn, "a", encoding="utf-8") as f:
                        f.write(text)
                    with open(latest_path, "a", encoding="utf-8") as f:
                        f.write(text)
                sys.stdout.write(text)
                sys.stdout.flush()
        self.send_response(204)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            ips.append(ip)
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except OSError:
        pass
    return ips


port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("AFTERGLOW_PORT") or 8000)


def port_in_use(p):
    # Windows lets a second listener share a bound port (SO_REUSEADDR), and
    # the two servers then split requests and their logs. Refuse the twin.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.4)
    try:
        s.connect(("127.0.0.1", p))
        return True
    except OSError:
        return False
    finally:
        s.close()


if port_in_use(port):
    print("port %d is already serving -- close the other server window, or run: serve.bat <other-port>" % port)
    sys.exit(1)

try:
    server = ThreadingHTTPServer(("0.0.0.0", port), partial(Handler, directory="."))
except OSError as e:
    print("could not bind port %d (%s) -- another server is already running?" % (port, e))
    sys.exit(1)

print("DM14.04 server on port %d" % port)
print("  this PC:  http://127.0.0.1:%d/" % port)
for ip in lan_ips():
    print("  PS4:      http://%s:%d/" % (ip, port))
print("console log sink: POST /log -> logs/console-<session>.log + logs/latest.log")
print("ctrl-c to stop", flush=True)

try:
    server.serve_forever()
except KeyboardInterrupt:
    pass
