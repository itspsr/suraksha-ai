# Module API contracts

Every agent reports **signals**; only the Brain decides. No agent blocks,
deletes or quarantines on its own.

## Signal (agent → Brain)

```ts
interface Signal {
  agent: "scan" | "realtime" | "firewall" | "web" | "ai";
  kind: string;          // e.g. "hash_match", "yara_match", "mass_rename"
  severity: number;      // 0..100, agent's own confidence-weighted severity
  confidence: number;    // 0..1
  evidence: string;      // human-readable, no raw personal content
  target?: string;       // file path / URL / process, for display only
}
```

## RiskAssessment (Brain → UI / action layer)

```ts
interface RiskAssessment {
  score: number;                       // 0..100
  verdict: "Safe" | "Suspicious" | "Dangerous";
  action: "allow" | "warn" | "block" | "quarantine";
  reasons: string[];                   // plain language, strongest first
  signals: Signal[];
}
```

### Scoring (v1, explainable — same code in Rust core and TS mirror)

- Each signal contributes `severity × confidence`.
- Score = `100 × (1 − Π(1 − contribution/100))` — independent-evidence
  combination: many weak signals add up, one certain signal dominates,
  score can never exceed 100.
- Hard floor: a confirmed known-malware hash match (severity ≥ 95,
  confidence ≥ 0.99) forces score ≥ 95.
- Verdicts: `< 30 Safe`, `30–69 Suspicious`, `≥ 70 Dangerous`.
- Actions: Safe → allow; Suspicious → warn (user decides);
  Dangerous → quarantine for files, block for network/web targets.
  Quarantine/block always surface a user-visible notice with Undo/Restore.

## IPC (UI ↔ core, Tauri commands in Phase 1)

| Command | Args | Returns | Phase |
|---|---|---|---|
| `get_app_status` | — | `{ version, os, arch, core_modules_active: string[] }` | 1 |
| `evaluate_risk` | `{ signals: Signal[] }` | `RiskAssessment` | 1 |
| `start_scan` / `cancel_scan` | scan type, paths | scan id / ack, progress via events | 2 |
| `quarantine_list/restore/delete` | item id | ack (delete needs confirmation token) | 2 |
| `firewall_rules`, `connections` | — | rules / live connections | 4 |
| `check_url`, `check_text` | url / text | `RiskAssessment` | 5 |

All IPC is authenticated (per-user token over named pipe once the service
split lands); the UI never gets raw filesystem or firewall handles.
