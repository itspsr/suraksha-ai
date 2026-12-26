/**
 * Emergency mode logic (v0.3.0): complaint draft generator + checklists.
 * Pure functions, offline. The draft is generated on-device from what the
 * user types — nothing is sent anywhere; the user copies/shares it and
 * files it themselves on cybercrime.gov.in / 1930.
 */

export interface ComplaintFields {
  name: string;
  phone?: string;
  fraudType: string; // e.g. "Digital arrest call", "UPI fraud"
  amount?: string; // INR as typed
  dateTime?: string;
  bank?: string;
  utr?: string;
  fraudsterDetail?: string; // number / UPI ID / link
  description?: string;
  language: "hinglish" | "english";
}

export function complaintDraft(f: ComplaintFields): { text: string; missing: string[] } {
  const missing: string[] = [];
  if (!f.name.trim()) missing.push("Naam");
  if (!f.fraudType.trim()) missing.push("Fraud ka prakar");
  if (!f.dateTime?.trim()) missing.push("Tareekh/samay");
  if (!f.fraudsterDetail?.trim()) missing.push("Thag ka number/UPI ID/link");

  const amountLine = f.amount?.trim() ? `₹${f.amount.trim()}` : "(amount likho)";
  const lines: string[] = [];
  if (f.language === "english") {
    lines.push("Subject: Cyber fraud complaint — request for urgent action and amount freeze");
    lines.push("");
    lines.push("Respected Sir/Madam,");
    lines.push(
      `I, ${f.name.trim() || "(your name)"}${f.phone?.trim() ? ` (mobile: ${f.phone.trim()})` : ""}, ` +
        `wish to report a ${f.fraudType.trim() || "cyber fraud"} that happened on ${f.dateTime?.trim() || "(date & time)"}.`,
    );
    if (f.fraudsterDetail?.trim())
      lines.push(`Fraudster detail (number/UPI ID/link): ${f.fraudsterDetail.trim()}`);
    if (f.amount?.trim())
      lines.push(`Amount lost: ${amountLine}${f.bank?.trim() ? ` from my ${f.bank.trim()} account` : ""}.`);
    if (f.utr?.trim()) lines.push(`UTR/transaction ID: ${f.utr.trim()}`);
    if (f.description?.trim()) lines.push(`What happened: ${f.description.trim()}`);
    lines.push(
      "I request you to kindly register my complaint, help freeze the transferred amount, and take action against the fraudster. " +
        "I have also reported / will report on the 1930 helpline and cybercrime.gov.in.",
    );
    lines.push("");
    lines.push("Thank you.");
  } else {
    lines.push("Vishay: Cyber fraud ki shikayat — turant karyawahi aur amount freeze ki request");
    lines.push("");
    lines.push("Mahoday/Mahodaya,");
    lines.push(
      `Main, ${f.name.trim() || "(apna naam)"}${f.phone?.trim() ? ` (mobile: ${f.phone.trim()})` : ""}, ` +
        `batana chahta/chahti hoon ki mere saath ${f.dateTime?.trim() || "(tareekh aur samay)"} ko ` +
        `${f.fraudType.trim() || "cyber fraud"} hua hai.`,
    );
    if (f.fraudsterDetail?.trim())
      lines.push(`Thag ki jaankari (number/UPI ID/link): ${f.fraudsterDetail.trim()}`);
    if (f.amount?.trim())
      lines.push(`Nuksan ki rakam: ${amountLine}${f.bank?.trim() ? `, mere ${f.bank.trim()} account se` : ""}.`);
    if (f.utr?.trim()) lines.push(`UTR/transaction ID: ${f.utr.trim()}`);
    if (f.description?.trim()) lines.push(`Kya hua tha: ${f.description.trim()}`);
    lines.push(
      "Kripya meri shikayat darj karke bheji gayi rakam freeze karne me madad karein aur thag par karyawahi karein. " +
        "Maine 1930 helpline aur cybercrime.gov.in par bhi report kiya hai / kar raha hoon.",
    );
    lines.push("");
    lines.push("Dhanyavaad.");
  }
  return { text: lines.join("\n"), missing };
}

export const BANK_FREEZE_CHECKLIST: { id: string; label: string }[] = [
  { id: "1930", label: "1930 par call kiya aur complaint number note kiya" },
  { id: "bank-call", label: "Bank ke official number (card ke peeche wala) par call karke account/card freeze ki request ki" },
  { id: "upi-block", label: "UPI app me us number/ID ko block aur report kiya" },
  { id: "passwords", label: "Bank/UPI/email ke password badle, dusre devices se logout kiya" },
  { id: "evidence", label: "Screenshot, number, UTR, chat — sab saboot save kiye (delete mat karo)" },
  { id: "portal", label: "cybercrime.gov.in par online complaint darj ki" },
  { id: "chakshu", label: "Thag ka number Chakshu (sancharsaathi.gov.in) par report kiya" },
];

export const EMERGENCY_LINKS = [
  { label: "📞 1930 — Cyber fraud helpline (turant call)", href: "tel:1930" },
  { label: "🌐 cybercrime.gov.in — online complaint", href: "https://cybercrime.gov.in" },
  { label: "📱 Chakshu (sancharsaathi.gov.in) — shak wala number report", href: "https://sancharsaathi.gov.in" },
];
