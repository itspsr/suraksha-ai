/**
 * Wi-Fi Guard — encryption classification + public Wi-Fi guidance (v0.3.0).
 * Mirrors crates/suraksha-firewall/src/wifi.rs classification; the Rust
 * wifi_guard module adds the guard assessment. A browser tab cannot read
 * the current Wi-Fi network — the desktop core can (netsh/nmcli). In
 * browser mode the user picks what their OS shows and gets the verdict.
 */

export type WifiClass = "open" | "wep" | "wpa" | "wpa2" | "wpa3" | "wpa2-wpa3" | "unknown";

/** Classify from auth + encryption strings as Windows/Linux report them. */
export function classifyWifi(auth: string, encryption = ""): WifiClass {
  const a = auth.toUpperCase();
  const e = encryption.toUpperCase();
  const both = `${a} ${e}`;
  if (both.includes("WEP")) return "wep";
  const hasWpa3 = both.includes("WPA3") || both.includes("SAE");
  const hasWpa2 = both.includes("WPA2") || both.includes("RSNA");
  if (hasWpa3 && hasWpa2) return "wpa2-wpa3";
  if (hasWpa3) return "wpa3";
  if (hasWpa2) return "wpa2";
  if (both.includes("WPA") || both.includes("TKIP")) return "wpa";
  if (a.includes("OPEN") || a.trim() === "--" || (a.trim() === "" && (e.includes("NONE") || e.trim() === "")))
    return "open";
  return "unknown";
}

export interface WifiAdvice {
  level: "danger" | "warn" | "ok" | "unknown";
  label: string;
  hinglish: string;
  actions: string[];
}

export function wifiAdvice(cls: WifiClass): WifiAdvice {
  switch (cls) {
    case "open":
      return {
        level: "danger",
        label: "🔴 Open network — koi password nahi",
        hinglish:
          "Is Wi-Fi par koi taala nahi hai. Aas-paas wala koi bhi tumhara traffic dekhne ki koshish kar sakta hai, aur nakli hotspot (evil twin) banana bhi aasan hai.",
        actions: [
          "Bank/UPI/shopping is network par mat karo — mobile data use karo.",
          "Zaruri ho to bharosemand VPN chalao aur sirf HTTPS (taala 🔒) wali sites kholo.",
          "Kaam khatm hote hi network 'Forget' kar do taaki phone khud na jude.",
        ],
      };
    case "wep":
      return {
        level: "danger",
        label: "🔴 WEP — tuta hua purana taala",
        hinglish:
          "WEP encryption saalon pehle tut chuki hai — password minutes me nikala ja sakta hai. Ise open network jaisa hi samjho.",
        actions: [
          "Router settings me WPA2 ya WPA3 par badlo (ghar ka hai to aaj hi).",
          "Tab tak bank/UPI is network par mat karo.",
        ],
      };
    case "wpa":
      return {
        level: "warn",
        label: "🟡 WPA (purana) — kamzor hai",
        hinglish: "Pehli peedhi ka WPA ab kamzor mana jata hai. WPA2/WPA3 par upgrade karna chahiye.",
        actions: ["Router me WPA2-AES ya WPA3 chuno.", "Wi-Fi password lamba (12+ characters) rakho."],
      };
    case "wpa2":
      return {
        level: "ok",
        label: "🟢 WPA2 — theek hai",
        hinglish: "WPA2 aaj bhi surakshit mana jata hai, basharte password mazboot ho aur WPS band ho.",
        actions: ["Password 12+ characters rakho, sabke saath share mat karo.", "Router me WPS OFF rakho."],
      };
    case "wpa3":
    case "wpa2-wpa3":
      return {
        level: "ok",
        label: "🟢 WPA3 — sabse mazboot",
        hinglish: "WPA3 sabse naya aur mazboot Wi-Fi taala hai. Bas password mazboot rakho.",
        actions: ["Password kisi ke saath share mat karo.", "Router firmware update rakho."],
      };
    default:
      return {
        level: "unknown",
        label: "⚪ Pata nahi chal paya",
        hinglish:
          "Network ki suraksha pehchani nahi gayi — isse 'safe' mat samjho. Apne phone/PC ki Wi-Fi settings me network ke naam ke neeche security type dekho.",
        actions: ["Settings me security type (WPA2/WPA3/Open) check karke yahan chuno."],
      };
  }
}

export const PUBLIC_WIFI_CHECKLIST: { id: string; label: string }[] = [
  { id: "verify-name", label: "Network ka naam counter/staff se confirm kiya (nakli 'Free WiFi' hotspot se bacho)" },
  { id: "no-banking", label: "Bank/UPI/shopping public Wi-Fi par nahi karunga — mobile data use hoga" },
  { id: "https", label: "Sirf HTTPS (taala 🔒) wali sites kholunga; browser warning aaye to aage nahi badhunga" },
  { id: "vpn", label: "Bharosemand VPN ON hai (agar hai to)" },
  { id: "sharing-off", label: "File/printer sharing aur 'discoverable' mode OFF hai" },
  { id: "forget", label: "Kaam ke baad network Forget kar dunga" },
];

export const DNS_GUIDANCE: string[] = [
  "DNS wo 'phone-book' hai jo website ka naam IP me badalta hai — nakli DNS tumhe nakli site par bhej sakta hai.",
  "Ghar ke router me bharosemand DNS rakho: Cloudflare 1.1.1.1 ya Google 8.8.8.8 (router settings → Internet/WAN → DNS).",
  "Browser me 'Secure DNS' (DNS over HTTPS) ON karo: Chrome/Edge → Settings → Privacy → Secure DNS.",
  "Public Wi-Fi par achanak login page (captive portal) aaye to wahan bank/Google ka password kabhi mat dalo — sirf hotel/cafe ka diya code dalo.",
];
