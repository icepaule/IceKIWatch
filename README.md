# IceKIWatch

Wer überwacht eigentlich Deine KI? Protokolliert, was lokale KI-Agenten ausführen und wohin sie sich verbinden, und meldet Geheimnisse, Prompt-Injection und riskante Befehle an Wazuh.

```mermaid
flowchart LR
  A[KI-Agenten] -->|Modellanfragen| P[LLM-Proxy] --> O[Ollama]
  A -->|OTLP| T[otel_rx]
  A -->|Prozesse, Verbindungen| AU[auditd] --> F[audit_fwd]
  P --> D{{Mustererkennung}}
  T --> D
  F --> D
  D -->|JSON| W[Wazuh-Regeln]
```

| Teil | Aufgabe |
|---|---|
| `llm-proxy/proxy.py` | Reverse-Proxy vor Ollama, erfasst nur Metadaten und Treffer-Kategorien |
| `ki-monitor/audit_fwd.py` | ordnet auditd-Ereignisse den Agenten zu, schwärzt Passwörter in Befehlen |
| `ki-monitor/otel_rx.py` | nimmt Telemetrie von Claude Code und Codex an |
| `ki-monitor/kimon_detect.py` | Muster für Geheimnisse, Injection und riskante Befehle |

## Einrichtung
- Code nach `/opt/ki-monitor` bzw. `/opt/llm-proxy`, Units aus `systemd/` (der Proxy braucht `kimon_detect.py` im `PYTHONPATH`)
- `audit/ki.rules` nach `/etc/audit/rules.d/`, Benutzer-ID anpassen
- `wazuh/ki_monitor_rules.xml` nach `/var/ossec/etc/rules/`, die JSON-Logs als `localfile` einlesen

Die Werkzeugnamen `ice-ki` und `ice-chat` in `audit_fwd.py` sind meine lokalen Starter; passe `mark()` an Deine an.

## Grenzen
Die Erkennung arbeitet mit Mustern. Sie findet Offensichtliches und ersetzt keine Sandbox und keine Rechtebegrenzung.

## Lizenz
MIT
