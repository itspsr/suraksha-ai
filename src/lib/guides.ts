/**
 * Live scam guides + app-permission audit data (v0.3.0).
 * Static, offline-capable Hinglish content — no network needed, which is
 * the point: these guides must work mid-scam, mid-call.
 */

export interface ScamGuide {
  id: string;
  title: string;
  emoji: string;
  /** Kya ho raha hai — what is actually happening. */
  kyaHoRahaHai: string;
  /** Abhi kya karo — do this right now, in order. */
  abhiKyaKaro: string[];
  /** Kya mat karo — never do this. */
  kyaMatKaro: string[];
  report: string;
}

export const SCAM_GUIDES: ScamGuide[] = [
  {
    id: "digital-arrest",
    title: "Digital Arrest / CBI-Police call",
    emoji: "🚨",
    kyaHoRahaHai:
      "Koi khud ko CBI/police/customs officer batakar video call par 'digital arrest' ki dhamki de raha hai, parcel/drugs/money-laundering ka case batakar paise maang raha hai. Sach: 'digital arrest' kanoon me hota hi nahi. Asli police video call par giraftar nahi karti aur kabhi paise transfer nahi karwati.",
    abhiKyaKaro: [
      "Call turant kaato — behes mat karo, video band karo.",
      "Ghar walo/dost ko batao (akela rakhna hi unki chaal hai).",
      "1930 par call karke report karo, number note kar lo.",
      "Paise bhej diye hain to turant bank ko call karke freeze ki request karo, phir cybercrime.gov.in par complaint karo.",
    ],
    kyaMatKaro: [
      "Call par bane mat raho, camera on mat rakho.",
      "'Verification' ke naam par kisi account me paise mat bhejo.",
      "Aadhaar, bank details, OTP, screen-share bilkul mat do.",
      "Unke bheje 'warrant'/ID card par bharosa mat karo — nakli bante hain.",
    ],
    report: "1930 (cyber fraud helpline) · cybercrime.gov.in · number ko Chakshu (sancharsaathi.gov.in) par bhi report karo.",
  },
  {
    id: "courier-customs",
    title: "Courier / Customs parcel scam",
    emoji: "📦",
    kyaHoRahaHai:
      "Call/message aaya ki tumhare naam ka parcel customs me ruka hai, usme drugs/illegal cheez hai, ya clearance fee deni hai. Sach: customs/courier company phone par fee nahi maangti aur Aadhaar se parcel jodkar dhamki nahi deti.",
    abhiKyaKaro: [
      "Call kaato. Parcel asal me bheja tha to courier ki official website/app par khud tracking check karo.",
      "Number aur message ka screenshot rakho.",
      "1930 par report karo.",
    ],
    kyaMatKaro: [
      "Fee/customs duty ke naam par UPI/link se paise mat bhejo.",
      "Aadhaar number ya OTP mat do.",
      "Unke diye number par 'officer' se baat karne mat jao — wo bhi unhi ka aadmi hota hai.",
    ],
    report: "1930 · cybercrime.gov.in · Chakshu (sancharsaathi.gov.in) par number report karo.",
  },
  {
    id: "trai-sim",
    title: "TRAI / SIM band hone ki dhamki",
    emoji: "📱",
    kyaHoRahaHai:
      "Call aaya ki tumhara number/SIM 2 ghante me band ho jayega, TRAI se hai, 9 dabao ya officer se baat karo. Sach: TRAI aam logo ko SIM band karne ki call nahi karta. Ye tumhe darakar bank details/OTP nikalwane ki chaal hai.",
    abhiKyaKaro: [
      "Call kaato, koi number mat dabao.",
      "Shak ho to apne telecom operator ki official app/number par khud check karo.",
      "Number ko Chakshu (sancharsaathi.gov.in) par report karo — yehi iske liye bana hai.",
    ],
    kyaMatKaro: [
      "'Officer' ko bank details, OTP ya Aadhaar mat do.",
      "Koi app (AnyDesk wagera) install mat karo.",
      "Call forward karne wala code (*21*...) bilkul mat dalo.",
    ],
    report: "Chakshu: sancharsaathi.gov.in · paise gaye hon to 1930.",
  },
  {
    id: "bank-officer",
    title: "Bank officer / KYC update call",
    emoji: "🏦",
    kyaHoRahaHai:
      "Khud ko bank officer batakar KYC update, account band, card block ya reward points ke naam par OTP/card details maange ja rahe hain. Sach: bank kabhi phone par OTP, PIN, CVV ya pura card number nahi maangta — kabhi nahi.",
    abhiKyaKaro: [
      "Call kaato. Bank se baat karni hai to card ke peeche likhe official number par khud call karo.",
      "OTP de diya hai to turant bank ko call karke card/account freeze karwao.",
      "1930 par report karo.",
    ],
    kyaMatKaro: [
      "OTP/PIN/CVV kisi ko mat do, chahe wo kitna bhi 'official' lage.",
      "Message me aaya link kholkar login mat karo.",
      "Screen-share app install mat karo.",
    ],
    report: "Bank ka official number (card ke peeche) · 1930 · cybercrime.gov.in.",
  },
  {
    id: "relative-emergency",
    title: "Rishtedaar ki emergency / awaaz clone",
    emoji: "👨‍👩‍👧",
    kyaHoRahaHai:
      "Beta/beti/dost ki awaaz me call aaya — accident ho gaya, police pakad liya, turant paise bhejo, kisi ko mat batao. Sach: AI se awaaz ki nakal (voice clone) ab aasan hai. Jaldi + chhupane ko kehna hi sabse bada ishara hai.",
    abhiKyaKaro: [
      "Call kaato aur usi rishtedaar ke asal number par khud call karke confirm karo.",
      "Family ka secret code-word poochho (Family Shield me set karo).",
      "Dusre ghar wale ko bhi batao, akele faisla mat lo.",
    ],
    kyaMatKaro: [
      "Bina confirm kiye paise mat bhejo, chahe awaaz bilkul asli lage.",
      "'Kisi ko mat batao' wali baat kabhi mat maano.",
    ],
    report: "1930 · cybercrime.gov.in.",
  },
];

/* ---------------- app permission audit ---------------- */

export interface PermissionGuide {
  os: string;
  label: string;
  locations: { what: string; where: string }[];
}

export const PERMISSION_GUIDES: PermissionGuide[] = [
  {
    os: "windows",
    label: "Windows",
    locations: [
      { what: "Camera", where: "Settings → Privacy & security → Camera" },
      { what: "Microphone", where: "Settings → Privacy & security → Microphone" },
      { what: "Location", where: "Settings → Privacy & security → Location" },
      { what: "Saari app permissions", where: "Settings → Privacy & security → App permissions" },
      { what: "Startup apps", where: "Settings → Apps → Startup (anjaan app OFF karo)" },
    ],
  },
  {
    os: "macos",
    label: "macOS",
    locations: [
      { what: "Camera / Mic / Screen", where: "System Settings → Privacy & Security → Camera / Microphone / Screen Recording" },
      { what: "Full Disk Access", where: "System Settings → Privacy & Security → Full Disk Access (sirf bharosemand apps)" },
      { what: "Location", where: "System Settings → Privacy & Security → Location Services" },
      { what: "Login items", where: "System Settings → General → Login Items" },
    ],
  },
  {
    os: "linux",
    label: "Linux",
    locations: [
      { what: "Camera/Mic (Flatpak apps)", where: "Settings → Applications → app chuno → permissions (GNOME), ya Flatseal app" },
      { what: "Location", where: "Settings → Privacy → Location Services" },
      { what: "Startup apps", where: "Tweaks / 'Startup Applications' me anjaan entry band karo" },
    ],
  },
  {
    os: "android",
    label: "Android",
    locations: [
      { what: "Camera/Mic/Location", where: "Settings → Privacy → Permission manager" },
      { what: "SMS/Call log", where: "Settings → Privacy → Permission manager → SMS / Call logs (sirf zaruri apps)" },
      { what: "Accessibility", where: "Settings → Accessibility → Installed apps (anjaan app ON hai to turant band — ye sabse khatarnak permission hai)" },
      { what: "Device admin", where: "Settings → Security → Device admin apps" },
    ],
  },
  {
    os: "ios",
    label: "iPhone (iOS)",
    locations: [
      { what: "Camera/Mic/Location", where: "Settings → Privacy & Security → Camera / Microphone / Location Services" },
      { what: "Photos", where: "Settings → Privacy & Security → Photos ('Limited Access' behtar hai)" },
      { what: "Tracking", where: "Settings → Privacy & Security → Tracking (band rakho)" },
    ],
  },
];

export const PERMISSION_CHECKLIST: { id: string; label: string }[] = [
  { id: "camera", label: "Camera permission sirf un apps ko hai jinhe sach me chahiye" },
  { id: "mic", label: "Microphone permission ki list check ki, anjaan app hataya" },
  { id: "location", label: "Location 'hamesha' (always) wali apps kam ki — 'use karte time' rakha" },
  { id: "sms-accessibility", label: "SMS/Accessibility/Device-admin jaisi khatarnak permission anjaan app ke paas nahi hai" },
  { id: "startup", label: "Startup/login par khud chalne wali anjaan apps band ki" },
  { id: "unused", label: "Jo apps 3 mahine se use nahi hue, wo uninstall kiye" },
];

export const PERMISSION_HONEST_NOTE =
  "Browser/app sandbox ke kaaran SurakshaAI tumhare phone/PC ki asal permission list khud nahi padh sakta — " +
  "isliye ye ek guided self-audit hai: upar diye raste par jaakar khud check karo aur yahan tick karo. " +
  "Hum nakli 'scan ho gaya' nahi dikhate.";
