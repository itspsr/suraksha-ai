# SurakshaAI Link Guard — Privacy Policy (extension)

_Last updated: 2026-12-27 · Applies to: SurakshaAI Link Guard browser
extension (Chrome / Edge / Firefox), version 0.1.0_

## The short version

**This extension collects nothing, sends nothing, and tracks nobody.**
Every check runs locally in your browser. There are no servers, no
analytics, no ads, no accounts.

## What the extension accesses, and why

| Access | Why | What happens to it |
|---|---|---|
| The URL of the page you open (content script on `http://*/*` + `https://*/*`) | To warn you *before* you interact with a look-alike bank/UPI scam page, a raw-IP host, a punycode domain, or an `@`-trick URL | Compared against local heuristic rules in memory. Only `location.href` is read — never page content, form fields, passwords, or keystrokes. Not stored, not transmitted. |
| The current tab's URL when you open the popup (`activeTab`) | So the popup can pre-check the page you are on | Read only on your click, checked locally, not stored or transmitted. |
| Extension storage (`storage`) | Reserved for a future allow-list setting | No personal data is written today. Dismissing a warning is remembered only for that tab session (`sessionStorage`) and is gone when the tab closes. |
| Text you paste into the popup (link / message / UPI QR text) | To check it for scam patterns | Checked locally in the popup. Never sent anywhere; closing the popup discards it. |

## What the extension never does

- No network requests of any kind (no telemetry, no remote rule updates,
  no Safe Browsing/VirusTotal lookups in this version).
- No browsing-history collection, no cookies read or set, no fingerprinting.
- No selling/sharing of data — there is no data to sell or share.
- No remote code: all logic ships inside the extension package and is
  open source (MIT) at https://github.com/itspsr/suraksha-ai

## Honest limits

Local heuristics can miss brand-new scam sites and can occasionally warn
on a legitimate page. "Safe" means *no local scam signal was found*, not
*proven genuine*. Always open your bank through its official app/website,
never share OTP/PIN/CVV, and call **1930** (India cyber fraud helpline)
if money has already gone.

## Contact

Questions or a false-positive report: open an issue at
https://github.com/itspsr/suraksha-ai/issues

## Changes

If a future version ever adds a network feature (e.g. optional domain
reputation lookup), this policy, the store listing, and the extension's
permission prompts will be updated **before** that version ships, and the
feature will be opt-in.
