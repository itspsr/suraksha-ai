# SurakshaAI Link Guard (browser extension)

Warns before look-alike bank/UPI scam pages and checks pasted links,
messages, and UPI QR text — **entirely on-device**. It is the browser arm of
SurakshaAI Agent 4 (Web & Scam); rules mirror `src/lib/risk.ts` and
`crates/suraksha-web`.

## What it does

- **Page warning interstitial** (`content.js`): if the page you opened looks
  like a look-alike brand domain (e.g. `sbi-kyc-update.xyz`), a raw IP host, a
  punycode (`xn--`) domain, an `@`-trick URL, or a non-HTTPS bank/login-ish
  host, a full-screen warning explains why in plain Hinglish, with
  "Wapas jao (safe)" and an explicit "risk samajh kar aage badho" option
  (remembered for that tab session only).
- **Popup checker** (`popup.html`): paste any link, suspicious message
  (OTP / digital-arrest / courier-customs / job-task / investment-group /
  UPI-collect patterns), or a `upi://pay?…` QR payload (payee name vs VPA
  mismatch, prefilled amount, refund/collect language). The popup also
  pre-checks the current tab's URL.

## Install (developer / load-unpacked)

Not on the Chrome Web Store yet — install manually:

1. Open `chrome://extensions` (Chrome/Edge/Brave; Firefox: `about:debugging`
   → "This Firefox" → "Load Temporary Add-on", pick `manifest.json`).
2. Turn on **Developer mode**.
3. **Load unpacked** → select this `extension/` folder.
4. Pin "SurakshaAI Link Guard" and click it on any page, or just browse —
   the warning appears by itself on risky pages.

## Permissions — and why

- `activeTab`: only to read the current tab's URL when you open the popup.
- `storage`: reserved for future allow-list settings (not used to collect
  anything today; the per-session dismissal uses `sessionStorage`).
- Content-script matches `http://*/*` + `https://*/*`: the script must run on
  a page to warn about its domain. It reads **only `location.href`** — never
  page content, form fields, passwords, or browsing history — and makes
  **zero network requests**. There are no `host_permissions` and no
  background worker.

## Honest limits

- Local heuristics only: it cannot know about a brand-new scam domain that
  uses none of these tells, and "Safe" means "no local signal found", not
  "proven genuine". Always open your bank via its official app/site.
- No Google Safe Browsing / VirusTotal lookup in the extension yet (the
  desktop `suraksha-web` crate has those, behind user-supplied API keys).
- The warning can be dismissed by the user; it never blocks permanently.
- Not yet published on the Chrome Web Store / Firefox Add-ons, so updates
  are manual (re-load the folder after pulling new code).

## Support

Free and open source. If it saved you from a scam, consider
[sponsoring on GitHub](https://github.com/sponsors/itspsr) ·
[Source: github.com/itspsr/suraksha-ai](https://github.com/itspsr/suraksha-ai)
