"""A small web interface for saved runs (Task 8). Standard library only.

    python3 -m app.ui                 # opens http://127.0.0.1:8765 in the browser
    python3 -m app.ui --port 9000 --no-browser

- Home page: every saved run, newest first. Click one to select it.
- Run page: the incident timeline (one bar per incident on a shared time axis,
  colored by severity), the incident table with its transfers, and the text report.
- Download report.txt or incidents.json, or save both into a folder (default saved-reports/).

The server listens on 127.0.0.1 only, so other computers cannot open it. Every
value from the data (file names, endpoints) is HTML-escaped before it is shown,
because a transfer log could contain text like <script>.
"""
import argparse
from datetime import datetime, timezone
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import sys
from urllib.parse import unquote
import webbrowser

from history import runs as saved_runs
from .reporter import format_bytes

DEFAULT_RUNS_DIR = Path(".transfer-analysis") / "runs"
DEFAULT_SAVE_DIR = Path("saved-reports")
SEVERITY_COLORS = {"HIGH": "#c62828", "MEDIUM": "#ef8f00", "LOW": "#2e7d32"}

STYLE = """
body { font-family: system-ui, sans-serif; margin: 24px; color: #1d1d1f; max-width: 1100px; }
a { color: #0b57d0; } table { border-collapse: collapse; width: 100%; margin: 12px 0; }
th, td { border-bottom: 1px solid #ddd; padding: 6px 8px; text-align: left; font-size: 14px; vertical-align: top; }
th { background: #f4f4f6; } pre { background: #f6f6f8; padding: 12px; overflow-x: auto; font-size: 13px; }
.buttons a, .buttons button { display: inline-block; margin-right: 8px; padding: 6px 12px; border: 1px solid #888;
  border-radius: 6px; background: #fff; color: #1d1d1f; text-decoration: none; font-size: 14px; cursor: pointer; }
.note { background: #e8f5e9; padding: 8px 12px; border-radius: 6px; }
.error { background: #fdecea; padding: 8px 12px; border-radius: 6px; }
.muted { color: #666; font-size: 13px; }
"""


def format_time(value):
    return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def page(title, body):
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{escape(title)}</title>"
            f"<style>{STYLE}</style></head><body>{body}</body></html>")


def runs_page(runs):
    if not runs:
        rows = "<p>No saved runs yet. Run <code>bash analyze.sh FILE</code> first.</p>"
    else:
        rows = ["<table><tr><th>Run</th><th>Input</th><th>Baseline</th><th>Transfers</th>"
                "<th>Suspicious</th><th>Incidents</th></tr>"]
        for meta in runs:
            run_id = escape(meta["run_id"])
            rows.append(f"<tr><td><a href='/run/{run_id}'>{run_id}</a><div class='muted'>{escape(meta['created_at'])}"
                        f"</div></td><td>{escape(Path(meta['input']).name)}<div class='muted'>{escape(meta['input'])}"
                        f"</div></td><td>{escape(str(meta['baseline']))}</td><td>{meta['valid_transfers']}</td>"
                        f"<td>{meta['suspicious_transfers']}</td><td>{meta['detected_incidents']}</td></tr>")
        rows.append("</table>")
        rows = "".join(rows)
    return page("Transfer analysis runs", f"<h1>Transfer analysis runs</h1><p>Select a run.</p>{rows}")


def timeline_svg(incidents):
    """One bar per incident on a shared time axis; a single-moment incident gets a thin bar."""
    if not incidents:
        return "<p>No incidents in this run.</p>"
    first = min(item["start_time"] for item in incidents)
    last = max(item["end_time"] for item in incidents)
    span = max(last - first, 1)
    left, width, row_height = 190, 760, 26
    height = row_height * len(incidents) + 40
    parts = [f"<svg width='{left + width + 20}' height='{height}' role='img' aria-label='Incident timeline'>"]
    for index, item in enumerate(sorted(incidents, key=lambda i: (i["start_time"], i["incident_id"]))):
        y = 10 + index * row_height
        x = left + (item["start_time"] - first) / span * width
        bar = max((item["end_time"] - item["start_time"]) / span * width, 4)
        color = SEVERITY_COLORS.get(item.get("severity_level"), "#555")
        label = f"#{item['incident_id']} {item['source']} -> {item['destination']}"
        tip = (f"{label} | {format_time(item['start_time'])} - {format_time(item['end_time'])} | "
               f"{item['transfer_count']} transfers, {format_bytes(item['total_bytes'])} | "
               f"{item.get('severity_level')} | {', '.join(item['types'])}")
        parts.append(f"<text x='0' y='{y + 15}' font-size='12'>{escape(label[:30])}</text>"
                     f"<a href='#incident-{item['incident_id']}'><rect x='{x:.1f}' y='{y}' width='{bar:.1f}' "
                     f"height='18' rx='3' fill='{color}'><title>{escape(tip)}</title></rect></a>")
    axis = height - 22
    parts.append(f"<line x1='{left}' y1='{axis}' x2='{left + width}' y2='{axis}' stroke='#999'/>"
                 f"<text x='{left}' y='{axis + 16}' font-size='11'>{escape(format_time(first))}</text>"
                 f"<text x='{left + width}' y='{axis + 16}' font-size='11' text-anchor='end'>"
                 f"{escape(format_time(last))}</text></svg>")
    legend = " ".join(f"<span style='color:{color}'>&#9632; {level}</span>" for level, color in SEVERITY_COLORS.items())
    return "".join(parts) + f"<p class='muted'>{legend}. Hover a bar for details; click it to jump to the incident.</p>"


def incidents_table(incidents):
    if not incidents:
        return ""
    rows = ["<table><tr><th>#</th><th>Direction</th><th>Time</th><th>Types</th><th>Severity</th>"
            "<th>Transfers</th></tr>"]
    for item in incidents:
        transfers = "".join(f"<tr><td>{transfer['id']}</td><td>{escape(format_time(transfer['timestamp']))}</td>"
                            f"<td>{escape(format_bytes(transfer['size_bytes']))}</td></tr>"
                            for transfer in item["transfers"])
        rows.append(f"<tr id='incident-{item['incident_id']}'><td>{item['incident_id']}</td>"
                    f"<td>{escape(item['source'])} &rarr; {escape(item['destination'])}</td>"
                    f"<td>{escape(format_time(item['start_time']))}<br>{escape(format_time(item['end_time']))}"
                    f"<div class='muted'>{item['duration_seconds']} seconds</div></td>"
                    f"<td>{escape(', '.join(item['types']))}<div class='muted'>{escape(', '.join(item['reasons']))}"
                    f"</div></td><td>{escape(str(item['severity_level']))} ({escape(str(item['severity_score']))})</td>"
                    f"<td><details><summary>{item['transfer_count']} transfer{'' if item['transfer_count'] == 1 else 's'}, "
                    f"{escape(format_bytes(item['total_bytes']))}</summary><table><tr><th>Row</th><th>Time</th>"
                    f"<th>Size</th></tr>{transfers}</table></details></td></tr>")
    rows.append("</table>")
    return "".join(rows)


def run_page(meta, report, exported, message=""):
    run_id = escape(meta["run_id"])
    incidents = exported["incidents"]
    body = (f"<p><a href='/'>&larr; All runs</a></p><h1>Run {run_id}</h1>{message}"
            f"<p>Input: <b>{escape(meta['input'])}</b><br>Baseline: {escape(str(meta['baseline']))}<br>"
            f"Valid transfers: {meta['valid_transfers']} &middot; Suspicious transfers: {meta['suspicious_transfers']}"
            f" &middot; Incidents: {meta['detected_incidents']} (shown {meta['shown_incidents']})</p>"
            f"<div class='buttons'><a href='/run/{run_id}/report.txt'>Download report.txt</a>"
            f"<a href='/run/{run_id}/incidents.json'>Download incidents.json</a>"
            f"<form method='post' action='/run/{run_id}/save' style='display:inline'>"
            f"<button type='submit'>Save to folder</button></form></div>"
            f"<h2>Incident timeline</h2>{timeline_svg(incidents)}"
            f"<h2>Incidents</h2>{incidents_table(incidents)}"
            f"<h2>Report</h2><pre>{escape(report)}</pre>")
    return page(f"Run {meta['run_id']}", body)


def save_report(runs_dir, save_dir, run_id):
    """Copy report.txt and incidents.json of a run into save_dir/<run id>/."""
    target = Path(save_dir) / saved_runs.check_run_id(run_id)
    target.mkdir(parents=True, exist_ok=True)
    for name in ("report.txt", "incidents.json"):
        shutil.copyfile(saved_runs.run_file(runs_dir, run_id, name), target / name)
    return target


def make_handler(runs_dir, save_dir):
    class Handler(BaseHTTPRequestHandler):
        def send_body(self, body, content_type="text/html; charset=utf-8", status=HTTPStatus.OK, filename=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)

        def not_found(self, text="Not found"):
            self.send_body(page("Not found", f"<p class='error'>{escape(text)}</p><p><a href='/'>All runs</a></p>"),
                           status=HTTPStatus.NOT_FOUND)

        def route(self):
            parts = [unquote(part) for part in self.path.split("?")[0].strip("/").split("/") if part]
            return parts

        def do_GET(self):
            parts = self.route()
            try:
                if not parts:
                    return self.send_body(runs_page(saved_runs.list_runs(runs_dir)))
                if parts[0] == "run" and len(parts) == 2:
                    return self.send_body(run_page(*saved_runs.load_run(runs_dir, parts[1])))
                if parts[0] == "run" and len(parts) == 3 and parts[2] in ("report.txt", "incidents.json"):
                    path = saved_runs.run_file(runs_dir, parts[1], parts[2])
                    kind = "text/plain; charset=utf-8" if parts[2].endswith(".txt") else "application/json"
                    return self.send_body(path.read_bytes(), kind, filename=f"{parts[1]}-{parts[2]}")
            except ValueError as exc:
                return self.not_found(str(exc))
            return self.not_found()

        def do_POST(self):
            parts = self.route()
            if len(parts) != 3 or parts[0] != "run" or parts[2] != "save":
                return self.not_found()
            try:
                target = save_report(runs_dir, save_dir, parts[1])
                message = f"<p class='note'>Saved report.txt and incidents.json to {escape(str(target.resolve()))}</p>"
                return self.send_body(run_page(*saved_runs.load_run(runs_dir, parts[1]), message=message))
            except ValueError as exc:
                return self.not_found(str(exc))

        def log_message(self, *args):
            pass  # keep the terminal quiet

    return Handler


def make_server(runs_dir=DEFAULT_RUNS_DIR, save_dir=DEFAULT_SAVE_DIR, port=8765):
    # 127.0.0.1 only: the runs hold private transfer data.
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(Path(runs_dir), Path(save_dir)))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Browse saved transfer analysis runs")
    parser.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS_DIR, help=f"default {DEFAULT_RUNS_DIR}")
    parser.add_argument("--save-dir", type=Path, default=DEFAULT_SAVE_DIR, help=f"default {DEFAULT_SAVE_DIR}")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser")
    args = parser.parse_args(argv)
    try:
        server = make_server(args.runs_dir, args.save_dir, args.port)
    except OSError as exc:
        print(f"Error: cannot listen on port {args.port}: {exc}", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Transfer analysis interface: {url} (Ctrl+C to stop)")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
