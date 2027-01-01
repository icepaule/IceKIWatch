#!/usr/bin/env python3
"""LLM-Logging-Proxy: transparenter Reverse-Proxy vor Ollama (nur Stdlib).

Reicht jede Anfrage unveraendert (inkl. Streaming) an Ollama durch und erfasst
NUR Metadaten (keine Prompts/Antworten): Client-IP, Modell, Pfad, Status,
Dauer, Queue-Wartezeit, Ladezeit (Reload-Erkennung), Tokens, Tokens/s,
num_ctx/keep_alive der Anfrage. Bricht der Client ab, wird auch die Upstream-
Verbindung geschlossen (Ollama bricht dann ebenfalls ab, wie ohne Proxy).

Ports (per Env): PROXY_PORT (Default 11436), STATS_PORT (9102), UPSTREAM_PORT (11434).
  GET :STATS_PORT/stats    JSON fuer Home Assistant
  GET :STATS_PORT/metrics  Prometheus-Text
Log: $LOGS_DIRECTORY/requests-YYYYMMDD.jsonl (14 Tage).
"""
import collections
import datetime
import glob
import http.client
import json
import os
import re
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import kimon_detect as D
except ImportError:
    D = None
SCAN_MAX = 200_000


def _text(x):
    if isinstance(x, str):
        return x
    if isinstance(x, list):
        return " ".join(_text(i) for i in x)
    if isinstance(x, dict):
        return " ".join(_text(x[k]) for k in ("text", "content", "output") if k in x)
    return ""


def scan_request(j):
    """Nur die neuen Teile nach der letzten Antwort des Modells pruefen (sonst Alarme je Runde)."""
    msgs = j.get("messages") or j.get("input")
    if isinstance(msgs, list):
        new = []
        for m in reversed(msgs):
            if not isinstance(m, dict):
                new.append(_text(m))
                continue
            if m.get("role") == "assistant" or m.get("type") in ("function_call", "reasoning"):
                break
            if m.get("role") not in ("system", "developer"):
                new.append(_text(m))
        text = " ".join(new)
    else:
        text = _text(msgs) or _text(j.get("prompt"))
    return text[-SCAN_MAX:]


def scan_response(raw):
    """Antworttext und Werkzeugnamen aus JSON, NDJSON oder SSE einsammeln."""
    out, tools = [], []

    def walk(o):
        if isinstance(o, dict):
            if o.get("type") in ("tool_use", "function_call") and o.get("name"):
                tools.append(o["name"])
                out.append(str(o.get("arguments") or ""))
            f = o.get("function")
            if isinstance(f, dict) and f.get("name"):
                tools.append(f["name"])
                out.append(str(f.get("arguments") or ""))
            for k, v in o.items():
                if k in ("content", "text", "response", "delta", "partial_json", "thinking") and isinstance(v, str):
                    out.append(v)
                elif isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(o, list):
            for i in o:
                walk(i)

    for line in raw.split("\n"):
        line = line[5:].strip() if line.startswith("data:") else line.strip()
        if line.startswith("{"):
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if not str(o.get("type", "")).endswith((".done", ".completed")):
                walk(o)
    return "".join(out), sorted(set(tools))

UPSTREAM = ("127.0.0.1", int(os.environ.get("UPSTREAM_PORT", "11434")))
LISTEN = ("0.0.0.0", int(os.environ.get("PROXY_PORT", "11436")))
STATS = (os.environ.get("STATS_HOST", "127.0.0.1"), int(os.environ.get("STATS_PORT", "9102")))
LOGDIR = os.environ.get("LOGS_DIRECTORY", "/var/log/llm-proxy")
KEEP_DAYS = 14
WINDOW_S = 24 * 3600
HEALTH = {"/", "/api/tags", "/api/ps", "/api/version", "/v1/analytics/codex/turn-costs"}
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "proxy-connection"}
NAMES = json.loads(os.environ.get("CLIENT_NAMES", "{}"))  # {"IP": "Anzeigename"}

_lock = threading.Lock()
_recs = collections.deque()          # Records der letzten 24 h
_cum = collections.Counter()         # kumulativ seit Start (Prometheus)
_inflight = 0
_started = time.time()
_logf = {"day": None, "fh": None}

RE_NUM = {k: re.compile(r'"%s":\s*(\d+)' % k) for k in
          ("prompt_eval_count", "eval_count", "total_duration", "load_duration", "eval_duration",
           "prompt_tokens", "completion_tokens")}


def last_num(tail, key):
    m = RE_NUM[key].findall(tail)
    return int(m[-1]) if m else None


def client_name(ip):
    return NAMES.get(ip, ip)


def write_log(rec):
    day = time.strftime("%Y%m%d")
    with _lock:
        if _logf["day"] != day:
            if _logf["fh"]:
                _logf["fh"].close()
            os.makedirs(LOGDIR, exist_ok=True)
            _logf["fh"] = open(os.path.join(LOGDIR, "requests-%s.jsonl" % day), "a", buffering=1)
            _logf["day"] = day
            cutoff = time.time() - KEEP_DAYS * 86400
            for f in glob.glob(os.path.join(LOGDIR, "requests-*.jsonl")):
                if os.path.getmtime(f) < cutoff:
                    os.remove(f)
        _logf["fh"].write(json.dumps(rec, separators=(",", ":")) + "\n")


def add_record(rec):
    with _lock:
        _recs.append(rec)
        now = time.time()
        while _recs and _recs[0]["ts"] < now - WINDOW_S:
            _recs.popleft()
        key = (client_name(rec["ip"]), rec["model"] or "-", rec["path"])
        _cum[("req",) + key + (str(rec["status"]),)] += 1
        _cum[("ptok", key[0], key[1])] += rec["pt"] or 0
        _cum[("ctok", key[0], key[1])] += rec["ct"] or 0
        _cum[("dur", key[0], key[1])] += rec["dur"]
        _cum[("durn", key[0], key[1])] += 1
        if rec["load_s"] and rec["load_s"] > 5:
            _cum[("reload", key[0], key[1])] += 1
    write_log(rec)


def load_history():
    cutoff = time.time() - WINDOW_S
    for f in sorted(glob.glob(os.path.join(LOGDIR, "requests-*.jsonl"))):
        try:
            for line in open(f):
                r = json.loads(line)
                if r["ts"] >= cutoff:
                    _recs.append(r)
        except Exception:  # noqa: BLE001
            pass


def aggregate(recs):
    def blank(name=""):
        return {"name": name, "requests": 0, "errors": 0, "aborted": 0, "prompt_tokens": 0,
                "completion_tokens": 0, "_dur": 0.0, "max_s": 0.0, "_wait": 0.0, "max_wait_s": 0.0,
                "_gen_tok": 0, "_gen_s": 0.0, "reloads": 0}
    tot, cl, mo, pa = blank(), {}, {}, {}
    ctx_diff = {}
    for r in recs:
        ip = r["ip"]
        for d in (tot, cl.setdefault(client_name(ip), blank(client_name(ip))),
                  mo.setdefault(r["model"] or "-", blank(r["model"] or "-")),
                  pa.setdefault(r["path"], blank(r["path"]))):
            d["requests"] += 1
            d["errors"] += 1 if r["status"] >= 400 or r["aborted"] else 0
            d["aborted"] += 1 if r["aborted"] else 0
            d["prompt_tokens"] += r["pt"] or 0
            d["completion_tokens"] += r["ct"] or 0
            d["_dur"] += r["dur"]
            d["max_s"] = max(d["max_s"], r["dur"])
            d["_wait"] += r["wait"] or 0
            d["max_wait_s"] = max(d["max_wait_s"], r["wait"] or 0)
            if r["ct"] and r["tps"]:
                d["_gen_tok"] += r["ct"]
                d["_gen_s"] += r["ct"] / r["tps"]
            if r["load_s"] and r["load_s"] > 5:
                d["reloads"] += 1
        if r.get("num_ctx"):
            k = "%s|%s|%s" % (client_name(ip), r["model"], r["num_ctx"])
            ctx_diff[k] = ctx_diff.get(k, 0) + 1

    def fin(d):
        n = d["requests"] or 1
        d["avg_s"] = round(d.pop("_dur") / n, 1)
        d["avg_wait_s"] = round(d.pop("_wait") / n, 1)
        g, gs = d.pop("_gen_tok"), d.pop("_gen_s")
        d["avg_tok_s"] = round(g / gs, 1) if gs else None
        d["total_tokens"] = d["prompt_tokens"] + d["completion_tokens"]
        d["max_s"], d["max_wait_s"] = round(d["max_s"], 1), round(d["max_wait_s"], 1)
        return d
    out = fin(tot)
    out["by_client"] = {k: fin(v) for k, v in cl.items()}
    out["by_model"] = {k: fin(v) for k, v in mo.items()}
    out["by_path"] = {k: fin(v) for k, v in pa.items()}
    out["num_ctx_requests"] = ctx_diff   # "Client|Modell|num_ctx" -> Anzahl
    return out


def stats():
    now = time.time()
    with _lock:
        recs = list(_recs)
        infl = _inflight
    d = {"ts": int(now), "proxy_up": True, "inflight": infl, "uptime_h": round((now - _started) / 3600, 2)}
    for label, secs in (("1h", 3600), ("24h", 86400)):
        d["w" + label] = aggregate([r for r in recs if r["ts"] >= now - secs])
    for label in ("1h", "24h"):          # flache Felder fuer HA-Sensoren
        w = d["w" + label]
        for k in ("requests", "errors", "prompt_tokens", "completion_tokens", "total_tokens",
                  "avg_tok_s", "avg_wait_s", "max_wait_s", "reloads"):
            d["%s_%s" % (k, label)] = w[k]
    return d


def metrics():
    lines, esc = [], lambda s: str(s).replace("\\", "\\\\").replace('"', '\\"')
    with _lock:
        cum, infl = dict(_cum), _inflight
    lines += ["# TYPE llm_proxy_inflight gauge", "llm_proxy_inflight %d" % infl]
    names = {"req": "llm_proxy_requests_total", "ptok": "llm_proxy_prompt_tokens_total",
             "ctok": "llm_proxy_completion_tokens_total", "dur": "llm_proxy_request_seconds_sum",
             "durn": "llm_proxy_request_seconds_count", "reload": "llm_proxy_model_reloads_total"}
    for k, v in sorted(cum.items()):
        kind = k[0]
        if kind == "req":
            lab = 'client="%s",model="%s",path="%s",status="%s"' % tuple(esc(x) for x in k[1:5])
        else:
            lab = 'client="%s",model="%s"' % (esc(k[1]), esc(k[2]))
        lines.append("%s{%s} %s" % (names[kind], lab, round(v, 3)))
    return "\n".join(lines) + "\n"


# Modelle mit serverseitig fester Kontextgroesse (kommagetrennt): num_ctx der Anfrage wird entfernt
FIXED_CTX_MODELS = set(filter(None, os.environ.get("FIXED_CTX_MODELS", "").split(",")))

def hangup(sock):
    """conn.close() allein schliesst nicht, solange ein Thread noch auf die Antwort wartet:
    Ollama rechnet dann verwaiste Anfragen weiter. shutdown() trennt sofort."""
    if sock:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "llm-proxy"

    def log_message(self, *a):
        pass

    def read_body(self):
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            buf = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline().strip():
                        pass
                    return buf
                buf += self.rfile.read(size)
                self.rfile.readline()
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def client_gone(self):
        try:
            r, _, _ = select.select([self.connection], [], [], 0)
            return bool(r) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True

    def handle_any(self):
        global _inflight
        t0 = time.time()
        ip = self.client_address[0]
        body = self.read_body()
        path = self.path
        bare = path.split("?")[0]
        model = stream = num_ctx = keep = None
        scan_in, raw_out, scan = "", [], D is not None and "embed" not in bare
        if body and body[:1] == b"{":
            try:
                j = json.loads(body)
                model = j.get("model")
                stream = j.get("stream")
                num_ctx = (j.get("options") or {}).get("num_ctx")
                keep = j.get("keep_alive")
                # Kontextgroesse legt der Server fest: abweichendes num_ctx wuerde
                # das Modell bei jedem Wechsel neu laden (Original bleibt im Log).
                if num_ctx and str(model).removesuffix(":latest") in FIXED_CTX_MODELS:
                    j["options"].pop("num_ctx", None)
                    body = json.dumps(j).encode()
                if scan:
                    try:
                        scan_in = scan_request(j)
                    except Exception:  # noqa: BLE001
                        pass
            except ValueError:
                pass
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP and k.lower() != "host"}
        hdrs["Host"] = "%s:%d" % UPSTREAM
        if body:
            # Schreibweise egal: sonst bleibt die alte Laenge des Clients daneben stehen
            for k in [k for k in hdrs if k.lower() == "content-length"]:
                del hdrs[k]
            hdrs["Content-Length"] = str(len(body))
        conn = http.client.HTTPConnection(UPSTREAM[0], UPSTREAM[1], timeout=None)
        health = bare in HEALTH
        if not health:
            with _lock:
                _inflight += 1
        status, tail, nbytes, aborted, resp = 502, "", 0, False, None
        try:
            holder = {}

            def call():
                try:
                    conn.request(self.command, path, body=body or None, headers=hdrs)
                    holder["sock"] = conn.sock
                    holder["resp"] = conn.getresponse()
                except Exception as e:  # noqa: BLE001
                    holder["err"] = e
            th = threading.Thread(target=call, daemon=True)
            th.start()
            while th.is_alive():
                th.join(1.0)
                if th.is_alive() and self.client_gone():
                    aborted = True
                    hangup(holder.get("sock"))   # Upstream abbrechen wie ohne Proxy
                    break
            if aborted or "resp" not in holder:
                status = 499 if aborted else 502
                if not aborted:
                    self.send_error(502, "upstream error")
                return
            resp = holder["resp"]
            status = resp.status
            self.send_response_only(status)
            chunked = resp.getheader("Content-Length") is None and self.command != "HEAD"
            for k, v in resp.getheaders():
                if k.lower() not in HOP and not (chunked and k.lower() == "content-length"):
                    self.send_header(k, v)
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                while True:
                    data = resp.read1(65536)
                    if not data:
                        break
                    nbytes += len(data)
                    if scan and nbytes <= SCAN_MAX * 8:
                        raw_out.append(data)
                    tail = (tail + data.decode("utf-8", "ignore"))[-16384:]
                    if chunked:
                        self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
                    else:
                        self.wfile.write(data)
                    self.wfile.flush()
                if chunked:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                aborted = True
                self.close_connection = True
        except (BrokenPipeError, ConnectionResetError):
            aborted = True
            self.close_connection = True
        finally:
            if aborted:
                hangup(holder.get("sock"))
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
            if aborted:
                self.close_connection = True
            if not health:
                with _lock:
                    _inflight -= 1
                dur = time.time() - t0
                pt = last_num(tail, "prompt_eval_count") or last_num(tail, "prompt_tokens")
                ct = last_num(tail, "eval_count") or last_num(tail, "completion_tokens")
                td, ld, ed = (last_num(tail, k) for k in ("total_duration", "load_duration", "eval_duration"))
                extra = {"app": "llm-proxy"}
                if scan:
                    try:
                        text, tools = scan_response(b"".join(raw_out).decode("utf-8", "ignore"))
                        hin = D.secrets(scan_in) + D.injection(scan_in)
                        hout = D.secrets(text[-SCAN_MAX:]) + D.command(text[-SCAN_MAX:])
                        extra.update(in_chars=len(scan_in), out_chars=len(text), tools=",".join(tools)[:200],
                                     hits_in=",".join(hin), hits_out=",".join(hout))
                    except Exception:  # noqa: BLE001
                        extra["scan_error"] = True
                add_record({**extra, "ts": int(t0), "ip": ip, "ua": (self.headers.get("User-Agent") or "")[:40],
                            "method": self.command, "path": bare, "status": status, "model": model,
                            "stream": stream, "num_ctx": num_ctx, "keep_alive": keep,
                            "dur": round(dur, 2),
                            "wait": round(max(0.0, dur - td / 1e9), 2) if td else None,
                            "load_s": round(ld / 1e9, 2) if ld else None, "pt": pt, "ct": ct,
                            "tps": round(ct / (ed / 1e9), 2) if ct and ed else None,
                            "bytes": nbytes, "aborted": aborted})

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = handle_any


class StatsH(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        p = self.path.split("?")[0]
        if p in ("/", "/stats"):
            body, ctype = json.dumps(stats()).encode(), "application/json"
        elif p == "/metrics":
            body, ctype = metrics().encode(), "text/plain; version=0.0.4"
        elif p == "/healthz":
            body, ctype = b"ok\n", "text/plain"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Srv(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


if __name__ == "__main__":
    os.makedirs(LOGDIR, exist_ok=True)
    load_history()
    threading.Thread(target=Srv(STATS, StatsH).serve_forever, daemon=True).start()
    Srv(LISTEN, Proxy).serve_forever()
