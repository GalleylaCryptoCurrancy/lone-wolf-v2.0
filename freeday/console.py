"""Phase 3 console: a small phone-friendly dashboard (stdlib only).

Read-only views of the store: counts, asset graph, findings, intents.
Access is token-gated (?key=... or X-Freeday-Key header) and the server
binds to 127.0.0.1 by default — expose it only through your own tunnel.
"""
from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .store import Store

PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Freeday The Faunder — Console</title>
<style>body{{font-family:system-ui;margin:16px;background:#0b0e14;color:#e6e6e6}}
h1{{font-size:20px}} .card{{background:#151a24;border-radius:10px;padding:12px;margin:10px 0}}
table{{width:100%;border-collapse:collapse;font-size:13px}} td,th{{padding:4px 6px;border-bottom:1px solid #263}}
.sev-critical{{color:#ff5f56}}.sev-high{{color:#ff9f43}}.sev-medium{{color:#ffd32a}}
a{{color:#7dd3fc}}</style></head><body>
<h1>⚡ Freeday The Faunder</h1>
<div class="card"><b>Assets:</b> {assets} · <b>Intents:</b> {intents} ·
<b>Findings:</b> {findings} (leads {leads}, verified {verified})</div>
<div class="card"><h3>Findings</h3><table>{finding_rows}</table></div>
<div class="card"><h3>Assets</h3><table>{asset_rows}</table></div>
<div class="card"><h3>Latest intents</h3><table>{intent_rows}</table></div>
</body></html>"""


def _rows(items, cols):
    out = []
    for it in items:
        cells = "".join(f"<td>{html.escape(str(it.get(c, '')))}</td>" for c in cols)
        out.append(f"<tr>{cells}</tr>")
    return "".join(out) or "<tr><td>—</td></tr>"


def make_handler(store: Store, key: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _auth(self) -> bool:
            q = parse_qs(urlparse(self.path).query)
            return self.headers.get("X-Freeday-Key") == key or q.get("key", [""])[0] == key

        def do_GET(self):
            if not self._auth():
                self.send_response(403); self.end_headers(); self.wfile.write(b"forbidden")
                return
            path = urlparse(self.path).path
            if path == "/api/state":
                body = store.dump_json().encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.end_headers(); self.wfile.write(body); return
            c = store.counts()
            body = PAGE.format(
                assets=c["assets"], intents=c["intents"], findings=c["findings"],
                leads=c["leads"], verified=c["verified"],
                finding_rows=_rows(store.findings(), ["id", "severity", "status", "title"]),
                asset_rows=_rows(store.assets(), ["kind", "value"]),
                intent_rows=_rows(store.intents()[:50], ["step", "tool", "status", "target"]),
            ).encode()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers(); self.wfile.write(body)

    return Handler


def serve(store: Store, key: str, host: str = "127.0.0.1", port: int = 8899) -> None:
    srv = ThreadingHTTPServer((host, port), make_handler(store, key))
    print(f"Freeday console on http://{host}:{port}/?key={key}")
    srv.serve_forever()
