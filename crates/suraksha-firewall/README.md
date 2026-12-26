# suraksha-firewall

SurakshaAI Firewall & Network agent (Agent 3). Feeds `Signal`s to the Brain
(`suraksha-core::evaluate_risk`); never blocks/deletes on its own.

## What it does

- **Rules** (`rules`): per-app allow/block, in/out, optional protocol/ports/
  remote address/profile; JSON persistence (`RuleStore`); pure generation of
  `netsh advfirewall` argv; execution Windows-only + elevation, honest
  `Unsupported { command }` elsewhere, `AdminRequired` when netsh says so.
  Safe defaults (inbound block / outbound allow) are described, never
  silently applied machine-wide.
- **Blocklist** (`blocklist`): exact-IP, IPv4-CIDR and domain-suffix matching;
  abuse.ch Feodo Tracker JSON parser (online C2s only, no API key,
  `DEFAULT_FEED_URL`); plain-text/hosts-style lists; TTL cache
  (`BlocklistCache`, default 6 h) that stays usable offline when stale.
  Fetch uses system `curl` (ships with Windows 10 1803+ / Linux) instead of
  an HTTP/TLS crate — parser and cache logic are pure and offline-testable.
- **Connections** (`connections`): parsers for Windows `netstat -ano` and
  Linux `ss -tunap`/`ss -tuna` → `Connection { proto, local, remote, state,
  pid, process }`; per-OS runner `list_connections()`.
- **Exposure** (`exposure`): listening sockets on risky ports (21, 23, 135,
  139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017)
  → findings/signals, severity scaled by bind (wildcard full, specific −15,
  loopback 12).
- **Wi-Fi** (`wifi`): `netsh wlan show interfaces` and `nmcli` parsers;
  Open/WEP = dangerous signal, WPA = warning, WPA2/WPA3 = no signal,
  unavailable source = honest `Unavailable`, never "safe".

## Honest limits (v1)

- **No WFP kernel callouts / driver.** Enforcement is Windows Defender
  Firewall via `netsh`; no per-packet inspection, no prompt-on-new-app.
- Windows execution paths (`netsh` apply/delete, `netstat`, WLAN) are
  compile-gated `cfg(windows)` and **untested on Windows** — developed and
  tested on Linux with realistic fixtures. First Windows run should verify
  an add/delete rule round-trip as admin and as non-admin.
- `ss -p` without root only names your own processes; `netstat -ano` gives
  PIDs, not exe names (PID → exe mapping is the realtime agent's job).
- IPv4 CIDR matching only (exact IPv6/domain still work via domain entries);
  Feodo feed is IPv4 C2s.
- Blocklist is only as good as the feed; stale cache is used offline and
  flagged via `is_stale()`, not hidden.

## Test

```sh
cargo test   # 35 tests, all parsers fixture-tested
```
