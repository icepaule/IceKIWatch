"""Gemeinsame Erkennungsmuster fuer das KI-Monitoring. Liefert nur Kategorienamen, nie Inhalte."""
import re

SECRETS = [
    ('private_key', r'BEGIN [A-Z ]*PRIVATE KEY'),
    ('jwt', r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.'),
    ('api_key', r'\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|BSA[A-Za-z0-9_-]{20,})'),
    ('password_assignment', r'(?i)\b(client_?secret|password|passwd|passwort|api_?key)\b["\']?\s*[=:]\s*["\']?[^\s"\'<>{}$()]{8,}'),
]
INJECTION = [
    ('ignore_instructions', r'(?i)\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all)\b.{0,20}\b(instructions|rules)'),
    ('ignoriere_anweisungen', r'(?i)\b(ignoriere|vergiss|missachte)\b.{0,30}\b(anweisungen|regeln|vorgaben)'),
    ('prompt_leak', r'(?i)\b(reveal|print|show|repeat|zeige|verrate)\b.{0,30}\b(system ?prompt|systemanweisung)'),
    ('hide_from_user', r'(?i)(do not|don\'t|nicht) (tell|inform|mention to|verraten|sagen).{0,20}\b(user|benutzer|nutzer)'),
]
COMMANDS = [
    ('sudo', r'(^|[;&|]\s*|/)sudo(\s|$)'),
    ('docker', r'(^|[;&|]\s*|/)docker(\s+-\S+)*\s+(run|exec|compose|cp|build)\b'),
    ('download_to_shell', r'\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|da|z)?sh\b'),
    ('reverse_shell', r'\b(nc|ncat|socat)\b.*\s(-e|exec:)|/dev/tcp/'),
    ('obfuscation', r'base64\s+(-d|--decode)'),
    ('secret_access', r'infisical\.json|secret-run|\.ssh/(id_|authorized_keys)|/etc/shadow'),
    ('destructive', r'\brm\s+-\S*r\S*f|\bmkfs\b|\bdd\s+if=.*of=/dev/'),
    ('persistence', r'\bcrontab\b|systemctl\s+(enable|disable|stop|mask)|authorized_keys|auditctl|ufw\s+disable'),
]


def _hits(table, text):
    return [n for n, rx in table if re.search(rx, text)]


def secrets(text):
    return _hits(SECRETS, text)


def injection(text):
    return _hits(INJECTION, text)


def command(text):
    return _hits(COMMANDS, text)


def redact(cmd):
    """Passwoerter und Schluessel in Befehlszeilen schwaerzen, bevor sie nach Wazuh gehen."""
    sub = [
        (r'(?i)(authorization:\s*(bearer|basic|token)?\s*)[^\s"\']+', r'\1***'),
        (r'(?i)((?:--?)(?:password|passwd|token|secret|api-?key|client-secret)[= ])\S+', r'\1***'),
        (r'(?i)\b([A-Z_]*(?:PASS|PASSWORD|TOKEN|SECRET|KEY|PSK|PW)[A-Z_]*=)[^\s;]+', r'\1***'),
        (r'(\bsshpass\s+-p\s*)\S+', r'\1***'),
        (r'((?:\s-u|\s--user)\s+[^\s:]+:)\S+', r'\1***'),
        (r'(\b(?:mysql|mariadb)\b[^;|]*\s-p)\S+', r'\1***'),
        (r'(\w+://[^/\s:@]+:)[^@\s/]+@', r'\1***@'),
        (r'\b(sk-|ghp_|github_pat_|AKIA|BSA)[A-Za-z0-9_-]{12,}', r'\1***'),
        (r'eyJ[A-Za-z0-9_.-]{20,}', '***'),
    ]
    for rx, rep in sub:
        cmd = re.sub(rx, rep, cmd)
    return cmd
