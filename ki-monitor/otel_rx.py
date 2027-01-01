#!/usr/bin/env python3
"""ki-otel: nimmt OTLP/HTTP-Logs (JSON) von Claude Code und Codex auf 127.0.0.1:4318 an.
Eingaben werden nur gezaehlt und auf Muster geprueft, ihr Text wird nicht gespeichert."""
import datetime, json, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, '/opt/ki-monitor')
import kimon_detect as D

OUT = '/var/log/ki-otel/events.jsonl'
lock = threading.Lock()


def val(v):
    for k in ('stringValue', 'intValue', 'doubleValue', 'boolValue'):
        if k in v:
            return v[k]
    return json.dumps(v)[:2000]


def attrs(lst):
    return {a.get('key'): val(a.get('value', {})) for a in lst or []}


def convert(a, service):
    name = str(a.get('event.name') or a.get('name') or '').split('.')[-1]
    tool = 'ice-chat' if 'codex' in service.lower() else 'ice-ki'
    ev = {'app': 'ki-otel', 'tool': tool, 'session': str(a.get('session.id') or a.get('conversation.id') or '')[:40]}
    if name == 'user_prompt':
        text = str(a.get('prompt', ''))
        ev.update(event='prompt', chars=len(text) or a.get('prompt_length'),
                  hits=','.join(D.secrets(text) + D.injection(text)))
    elif name in ('tool_result', 'tool_decision'):
        params = ' '.join(str(a.get(k, '')) for k in ('tool_parameters', 'tool_input', 'arguments'))
        cmd = params
        try:
            p = json.loads(a.get('tool_parameters') or a.get('tool_input') or a.get('arguments') or '{}')
            cmd = p.get('full_command') or p.get('bash_command') or p.get('command') or p.get('cmd') or p.get('file_path') or p.get('query') or params
            if isinstance(cmd, list):
                cmd = ' '.join(map(str, cmd))
        except (ValueError, AttributeError):
            pass
        ev.update(event='tool' if name == 'tool_result' else 'decision',
                  werkzeug=str(a.get('tool_name', ''))[:60], cmd=D.redact(str(cmd))[:600],
                  success=str(a.get('success', '')), decision=str(a.get('decision') or a.get('decision_type') or ''),
                  hits=','.join(D.command(str(cmd)) + D.secrets(str(cmd))))
    else:
        return None
    return ev


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        if not 0 < n <= 4 * 1024 * 1024:
            self.send_response(413); self.send_header('Content-Length', '0'); self.end_headers(); return
        raw = self.rfile.read(n)
        try:
            data = json.loads(raw) if self.path == '/v1/logs' else {}
            for rl in data.get('resourceLogs', []):
                service = str(attrs(rl.get('resource', {}).get('attributes')).get('service.name', ''))
                for sl in rl.get('scopeLogs', []):
                    for rec in sl.get('logRecords', []):
                        a = attrs(rec.get('attributes'))
                        if os.environ.get('KIOTEL_DEBUG'):
                            print('ATTR', service, sorted(a), flush=True)
                        ev = convert(a, service)
                        if ev:
                            ev['ts'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                            with lock, open(OUT, 'a') as f:
                                f.write(json.dumps(ev, ensure_ascii=False) + '\n')
        except Exception as e:
            print('Fehler:', type(e).__name__, e, file=sys.stderr, flush=True)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *a):
        pass


if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', 4318), H).serve_forever()
