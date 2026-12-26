# Extension Store Listing Pack (Feature 15)

> **Status:** ready-to-submit copy for Chrome Web Store, Microsoft Edge
> Add-ons, and Firefox Add-ons (AMO). **Not submitted yet** — submission
> needs developer accounts (Chrome Web Store: one-time US$5 registration;
> Edge Add-ons: free with a Microsoft account; AMO: free). Build the zip
> with `scripts/package-extension.sh`; privacy text is in
> `extension/STORE_PRIVACY.md` (host it at a public URL — stores require a
> privacy-policy link; the GitHub blob URL or the project website both work).

## Name

**SurakshaAI Link Guard — Scam Link & UPI Checker**

(Chrome name field limit is generous; keep manifest `name` as
"SurakshaAI Link Guard" — store title can be longer than manifest name on
Chrome/Edge; AMO uses the manifest name, so keep it clean there.)

## Short description (≤132 chars, Chrome)

> Warns before look-alike bank/UPI scam pages. Checks links, messages &
> UPI QR text locally. No history collected.

## Detailed description (Chrome / Edge / AMO body)

```
SurakshaAI Link Guard protects you from the scams Indians actually face —
fake bank KYC pages, UPI collect-request fraud, digital-arrest threats,
courier-customs messages, and job/investment lures — in plain Hinglish,
entirely on your device.

WHAT IT DOES
• Page warning: open a look-alike domain (sbi-kyc-update.xyz), a raw-IP
  host, a punycode (xn--) domain, an @-trick URL, or a non-HTTPS
  bank/login page, and a full-screen warning explains the risk before you
  type anything. You can go back (safe) or explicitly continue.
• Popup checker: paste any suspicious link, SMS/WhatsApp message, or
  upi:// QR payload and get a risk score with reasons — OTP/KYC bait,
  digital-arrest scripts, prefilled-amount QRs, payee-name vs VPA
  mismatch, refund/collect language.
• The popup also pre-checks the tab you are on.

PRIVACY — NOTHING LEAVES YOUR BROWSER
• Zero network requests. No analytics, no ads, no accounts.
• The content script reads only the page URL (location.href) — never page
  content, form fields, passwords, or browsing history.
• Open source (MIT): github.com/itspsr/suraksha-ai

HONEST LIMITS
Local heuristics only — a brand-new scam domain with no known tells can
slip through, and "Safe" means "no local signal found", not "proven
genuine". Always open your bank via its official app/site. Never share
OTP/PIN/CVV. Money gone? Call 1930 (cyber fraud helpline) immediately.

Free forever. Part of SurakshaAI, the open-source scam & malware
protection project for India. Core safety features are never paywalled.
```

## Category & tags

- Chrome: **Tools** (or Productivity) · Language: English (India) + Hindi
- Edge: **Productivity** / Security
- AMO: **Privacy & Security**
- Keywords: scam checker, phishing, UPI fraud, KYC scam, digital arrest,
  fake bank website, link checker, India, Hinglish

## Permissions justification (paste into store review forms)

Manifest permissions are deliberately minimal: `activeTab`, `storage`,
plus content-script matches. No `host_permissions`, no background worker,
no `tabs`, no `history`, no `cookies`, no `webRequest`.

| Permission | Justification (reviewer-facing) |
|---|---|
| Content scripts on `http://*/*`, `https://*/*` | The core feature is warning *on the scam page itself*, before the user enters credentials. The script reads only `location.href`, compares it to local heuristic rules (look-alike brand domains, raw IPs, punycode, `@`-trick, non-HTTPS login pages), and shows a warning interstitial when matched. It does not read page content/DOM text, form values, or keystrokes, stores nothing, and makes no network requests. Narrower match patterns cannot work: scam domains are new and unpredictable, so the check must run on any page to catch them. |
| `activeTab` | Only so the popup, when the user clicks the toolbar icon, can read the current tab's URL and pre-check it locally. No access without the user's click. |
| `storage` | Reserved for a future user allow-list setting. Currently no personal data is written; warning dismissals use per-tab `sessionStorage` only. Declared now to avoid a permission-change re-review later; can be removed if reviewers prefer. |
| Remote code | **None.** All code is in the package; no `eval`, no remote scripts, no remotely hosted rules. |
| Data collection declaration | **No data collected or shared.** No analytics/ads SDKs, no network calls. (Chrome "Privacy practices" + AMO data-consent: declare no collection.) |

### Single-purpose statement (Chrome)

> SurakshaAI Link Guard has one purpose: warning users about scam/phishing
> web pages and checking user-pasted links, messages, and UPI QR text for
> fraud patterns, entirely locally.

## Assets checklist (per store)

- [ ] Icon 128×128 PNG (from project icon; Chrome also 16/32/48 in package
      if added to manifest — currently no `icons` key, add before submit)
- [ ] Screenshots 1280×800 (Chrome/Edge): warning interstitial, popup link
      check, popup message check, UPI QR check — use obviously-fake demo
      domains, never a real bank page
- [ ] Small promo tile 440×280 (Chrome, optional but recommended)
- [ ] Privacy policy URL (host `extension/STORE_PRIVACY.md`)
- [ ] Support email / homepage URL: https://itspsr.github.io/suraksha-ai/
- [ ] AMO: source-code note — package is unminified plain JS, no build
      step; state that in the AMO submission notes to skip source upload
- [ ] Firefox manifest note: MV3 supported; if AMO review asks, add
      `browser_specific_settings.gecko.id` in a Firefox-specific build

## Review-risk notes (be ready)

- **Broad content-script matches** are the #1 review question for security
  extensions — the justification above + open-source code + zero network
  calls is the answer. Do not add `host_permissions` "just in case".
- **Brand names** (SBI etc.) appear in rules/description to describe
  impersonation detection — nominative use, no logos, no claim of
  affiliation. Keep the "not affiliated with any bank" line if a reviewer
  asks.
- **No misleading claims:** never write "blocks all scams" / "100% safe" /
  "antivirus" in listing copy. Honest-limits section stays.
