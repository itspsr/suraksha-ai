# School / Society Pack (Feature 49)

Free awareness kit for schools, housing societies, RWAs, mohalla groups,
and shopkeeper associations. Everything here is printable/shareable
without an account or payment. Poster + workshop + checklist data live in
code (`src/lib/features-pro.ts`: `generatePosterHtml`, `WORKSHOP_OUTLINE`,
`GROUP_CHECKLIST`) so the app/website can render the same content.

## 1. Poster (print & pin)

Generate the printable A4 poster from the app (School/Society pack →
Poster) or `generatePosterHtml({ orgName, date, venue, contact })`.
Print in colour if possible; B/W photocopies still work (big type, high
contrast). Pin at: notice board, lift lobby, society gate, school
entrance, dukaan counter.

Poster ke main sandesh (Hinglish, jaisa poster par hai):

- **OTP / PIN / CVV kisi ko mat do** — bank kabhi nahi maangta.
- **Video call par "police" paisa maange = 100% fake.** Phone kaato,
  ghar walo ko batao.
- **QR scan karne se paisa jata hai, aata nahi.** Refund ke liye QR kabhi
  scan mat karo.
- **Screenshot = payment nahi.** Bank app me paisa dikhe tabhi samaan do.
- **"Pehle paisa do, phir job/investment double" = lalach wala jaal.**
- Shak wala link/message pehle **check** karo, click baad me.
- **Paise chale gaye to turant 1930 par call karo** ·
  Complaint: cybercrime.gov.in

## 2. Workshop outline (45–65 minutes)

| # | Session | Time | Kiske liye |
|---|---|---|---|
| 1 | Scam pehchano (OTP / KYC / bank call) — live checker demo | 15 min | Sab |
| 2 | Digital arrest aur courier scam — code-word, AI voice clone | 15 min | Buzurg + parents |
| 3 | UPI aur QR ke jhooth — fake screenshot, sound-box, dukaan mode | 10 min | Dukaandaar + sab |
| 4 | Job / investment / lottery lalach | 10 min | Students + yuva |
| 5 | Apne phone ki suraksha (hands-on) — lock, updates, passwords, Family Shield | 15 min | Sab |

Full session points are in `WORKSHOP_OUTLINE` (code) so slides/handouts
stay in sync. Facilitator tips:

- **Live demo zaroor karo:** ek fake KYC SMS aur ek fake payment
  screenshot pehle se taiyaar rakho (asli kisi ka data nahi), checker me
  daal kar dikhao. Log demo yaad rakhte hain, lecture nahi.
- Buzurgon ke liye alag, dheere wala session rakho; badi font wali
  handout (poster ka print) do.
- Kisi se OTP/password kabhi mat maango demo ke naam par bhi — yahi to
  sikhana hai.
- Ant me sab ke phone me **1930** save karwao aur checker link bhej do.

## 3. Group checklist

`GROUP_CHECKLIST` in code; tick off per society/school:

- [ ] **Poster lagaya** — notice board / lift / dukaan par
- [ ] **1930 sab ke phone me save** — cyber fraud helpline
- [ ] **Har ghar ka code-word set** — AI voice clone / fake emergency se bachav
- [ ] **Checker link group me pin** — shak wala message pehle check
- [ ] **Workshop ki date fix** — buzurgon ke liye alag samay
- [ ] **Dukaandaaron ko dukaan mode bataya** — fake screenshot log + bank-app rule
- [ ] **Report karna sikhaya** — 1930 + cybercrime.gov.in, screenshot sambhal kar
- [ ] **Ek mahine baad follow-up** — kitne scam pakde, naye tarike share karo

## 4. WhatsApp-forward text (copy-paste ready)

```
🛡️ Scam se bacho — 5 baatein yaad rakho:
1) OTP/PIN/CVV kisi ko mat do. Bank kabhi nahi maangta.
2) Video call par "police" paisa maange = 100% fake. Phone kaato.
3) QR scan = paisa JATA hai. Refund ke liye QR scan mat karo.
4) Screenshot = payment nahi. Bank app me paisa dekho.
5) Paise gaye to turant 1930 par call karo.
Shak wala link/message yahan free check karo (phone par hi chalta hai):
https://itspsr.github.io/suraksha-ai/#checker
```

## Honest limits

Awareness kam karta hai, khatam nahi karta. Ye pack koi guarantee nahi
deta ki koi scam nahi hoga — maksad hai pehchan + turant report ki aadat.
SurakshaAI checker heuristic hai; shak ho to bank/police se seedha
sampark karo, kisi forwarded number par nahi.
