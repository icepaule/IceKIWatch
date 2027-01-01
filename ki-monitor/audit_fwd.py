#!/usr/bin/env python3
"""ki-audit: liest audit.log, ordnet Befehle und Verbindungen ice-ki/ice-chat zu und
schreibt geschwaerzte JSON-Ereignisse fuer Wazuh. Laeuft als root (audit.log ist nur fuer root)."""
import collections, datetime, json, os, pwd, re, socket, sys, time
sys.path.insert(0, '/opt/ki-monitor')
import kimon_detect as D

AUDIT = '/var/log/audit/audit.log'
OUT = '/var/log/ki-audit/events.jsonl'
pids = collections.OrderedDict()   # pid -> Werkzeug
seen = {}


def unhex(v):
    if v.startswith('"'):
        return v.strip('"')
    try:
        return bytes.fromhex(v).decode('utf-8', 'replace').replace('\0', ' ')
    except ValueError:
        return v


def fields(line):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line.split('\x1d')[0]))


def mark(cmd, exe):
    w = re.match(r'(?:\S*env )?(?:\S*bash )?\S*/bin/(ice-ki|ice-chat)(?:\s|$)', cmd)
    if w:
        return w.group(1)
    if '/share/claude/versions/' in exe or '/share/claude/versions/' in cmd:
        return 'claude'
    if '/.codex/packages/' in exe or '/.codex/packages/' in cmd:
        return 'codex'
    return None


def tool_of(pid, ppid):
    p = pid
    for i in range(20):
        if p in pids:
            return pids[p]
        try:
            cmd = open('/proc/%d/cmdline' % p, 'rb').read().replace(b'\0', b' ').decode('utf-8', 'replace')
            if ' --model ' + os.environ.get('LOCAL_MODEL', 'local-main') in cmd and 'claude' in cmd.split()[0]:
                return 'ice-ki'
            if '--local-provider ollama' in cmd and 'codex' in cmd.split()[0]:
                return 'ice-chat'
            parent = int(open('/proc/%d/stat' % p).read().rsplit(')', 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            parent = ppid if i == 0 else 0
        p = ppid if i == 0 else parent
        if p <= 1:
            break
    return None


def remember(pid, tool):
    pids[pid] = tool
    pids.move_to_end(pid)
    while len(pids) > 5000:
        pids.popitem(last=False)


def user(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return uid


def emit(**ev):
    ev = dict(app='ki-audit', ts=datetime.datetime.now(datetime.timezone.utc).isoformat(), **ev)
    with open(OUT, 'a') as f:
        f.write(json.dumps(ev, ensure_ascii=False) + '\n')


def handle(recs):
    sc = recs.get('SYSCALL')
    if not sc:
        return
    f = fields(sc[0])
    key = unhex(f.get('key', ''))
    pid, ppid = int(f.get('pid', 0)), int(f.get('ppid', 0))
    exe, comm = unhex(f.get('exe', '')), unhex(f.get('comm', ''))
    who = dict(dstuser=user(f.get('auid', '')), euser=user(f.get('euid', '')), pid=pid, exe=exe)
    if key == 'ki_secret':
        emit(event='secret_file', tool=tool_of(pid, ppid) or '-', comm=comm, success=f.get('success'), **who)
    elif key == 'ki_exec' and 'EXECVE' in recs:
        args = []
        for line in recs['EXECVE']:
            args += [unhex(v) for k, v in fields(line).items() if re.fullmatch(r'a\d+(\[\d+\])?', k)]
        cmd = ' '.join(args)
        tool = mark(cmd, exe)
        if tool in ('claude', 'codex'):
            parent = pids.get(pid) or tool_of(ppid, ppid)
            if parent and parent.startswith('ice-'):
                tool = parent
        start = bool(tool) and pid not in pids
        tool = tool or tool_of(pid, ppid)
        if not tool:
            return
        remember(pid, tool)
        # Innereien der Codex-Sandbox sind keine Befehle des Modells
        if exe.endswith('/bwrap') or '/.codex/packages/' in exe or cmd.startswith(('/proc/self/exe', 'codex-linux-sandbox')) \
                or cmd in ('/bin/true', '/usr/bin/true'):
            return
        cwd = unhex(fields(recs['CWD'][0]).get('cwd', '')) if 'CWD' in recs else ''
        # Die eigene lange Startzeile der Assistenten ist kein Befehl des Modells
        own = mark(cmd, exe) is not None
        hits = [] if own else D.command(cmd)
        emit(event='start' if start else 'exec', tool=tool, cmd=D.redact(cmd)[:600], cwd=cwd,
             success=f.get('success'), hits=','.join(hits), **who)
    elif key == 'ki_conn' and 'SOCKADDR' in recs:
        sa = fields(recs['SOCKADDR'][0]).get('saddr', '')
        try:
            raw = bytes.fromhex(sa)
            fam, port = int.from_bytes(raw[:2], 'little'), int.from_bytes(raw[2:4], 'big')
            if fam == 2:
                ip = socket.inet_ntop(socket.AF_INET, raw[4:8])
            elif fam == 10:
                ip = socket.inet_ntop(socket.AF_INET6, raw[8:24]).replace('::ffff:', '')
            else:
                return
        except (ValueError, OSError):
            return
        tool = tool_of(pid, ppid)
        if not tool or port in (0, 65535) or ip == '127.0.0.53':
            return
        if ip.startswith('127.') or ip in ('::1', '0.0.0.0'):
            if port != 11434:
                return
            cls = 'ollama_direkt'
        elif re.match(r'10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fd|fe80', ip):
            cls = 'lan'
        else:
            cls = 'internet'
        k = (tool, exe, ip, port)
        if time.time() - seen.get(k, 0) < 60:
            return
        seen[k] = time.time()
        emit(event='connect', tool=tool, dest='%s:%d' % (ip, port), netclass=cls, comm=comm, **who)


def follow():
    f, ino = None, None
    while True:
        if f is None:
            try:
                f = open(AUDIT, errors='replace')
                if ino is None:
                    f.seek(0, 2)
                ino = os.fstat(f.fileno()).st_ino
            except OSError:
                time.sleep(2)
                continue
        line = f.readline()
        if line.endswith('\n'):
            yield line
            continue
        if line:
            f.seek(f.tell() - len(line.encode()))
        yield None
        time.sleep(0.2)
        try:
            if os.stat(AUDIT).st_ino != ino:
                f.close()
                f = None
        except OSError:
            pass


def main():
    cur, buf = None, {}
    for line in follow():
        m = re.match(r'type=(\w+) msg=audit\(([\d.]+:\d+)\)', line) if line else None
        if cur and (not line or (m and m.group(2) != cur)):
            try:
                handle(buf)
            except Exception as e:  # ein defekter Datensatz darf den Dienst nicht beenden
                print('Fehler:', e, file=sys.stderr, flush=True)
            cur, buf = None, {}
        if m:
            cur = m.group(2)
            buf.setdefault(m.group(1), []).append(line.strip())


if __name__ == '__main__':
    main()
