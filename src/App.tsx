import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity, BookOpen, Bot, FileBarChart, Globe, KeyRound, LayoutDashboard, Moon, Radar, ScanSearch,
  Settings as SettingsIcon, Shield, ShieldAlert, ShieldCheck, Siren, Sun, Trash2, Users, Vault, Wifi, X,
} from "lucide-react";
import {
  checkQrPayload, checkScamText, checkUrl, evaluateRisk, parseUpiPayload,
  passwordStrength, type QrCheck, type RiskAssessment, type Signal,
} from "./lib/risk";
import { recordFamilyCheck, type FamilyMember } from "./lib/family";
import { FamilyScreen, VaultScreen } from "./components/FamilyVault";
import { EmergencyScreen, GuidesScreen } from "./components/EmergencyGuides";
import { CallShieldCard, ScreenshotCard, UsbCard, WifiCard } from "./components/FeatureCards";
import Tools50 from "./Tools50";

/* v0.4.0 — all phases + Top-50 code-complete + Top-10 family/scam features. Honesty rule stays: browser mode is a
   limited fallback and says so; real protection needs the Windows core
   service via Tauri. No fake scores: the health score is computed from
   real local states with the formula shown in Advanced mode. */

type Screen = "dashboard" | "scan" | "realtime" | "firewall" | "web" | "ai" | "family" | "vault" | "emergency" | "guides" | "tools" | "quarantine" | "reports" | "settings";
const NAV: { id: Screen; label: string; icon: typeof Shield }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "scan", label: "Scan", icon: ScanSearch },
  { id: "realtime", label: "Real-time Shield", icon: Radar },
  { id: "firewall", label: "Firewall", icon: Wifi },
  { id: "web", label: "Web Shield", icon: Globe },
  { id: "ai", label: "AI Shield", icon: Bot },
  { id: "family", label: "Family Shield", icon: Users },
  { id: "vault", label: "Password Vault", icon: KeyRound },
  { id: "emergency", label: "Emergency", icon: Siren },
  { id: "guides", label: "Live Guides", icon: BookOpen },
  { id: "tools", label: "Top-50 Tools", icon: BookOpen },
  { id: "quarantine", label: "Quarantine", icon: Vault },
  { id: "reports", label: "Reports", icon: FileBarChart },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

interface ModuleInfo { agent: string; desc: string; browser: string; tauri: string }
const MODULES: ModuleInfo[] = [
  { agent: "Agent 1 · Scan Engine", desc: "Quick/Full/Custom/USB scans · ClamAV + YARA + ML · encrypted quarantine",
    browser: "code-complete · browser me sirf file-picker check (hash/EICAR/heuristics)",
    tauri: "code-complete · core service se start_scan" },
  { agent: "Agent 2 · Real-time Shield", desc: "File/process/startup monitoring · ransomware canary files · PowerShell alerts",
    browser: "code-complete · browser me active nahi (Windows core service chahiye)",
    tauri: "code-complete · core service ke saath" },
  { agent: "Agent 3 · Firewall", desc: "Per-app rules on Windows Firewall · malicious IP/domain blocking · connection monitor",
    browser: "code-complete · browser me active nahi (Windows core service chahiye)",
    tauri: "code-complete · core service ke saath" },
  { agent: "Agent 4 · Web & Scam", desc: "Safe Browsing/VirusTotal URL check · SMS/WhatsApp/UPI scam checker · browser extension",
    browser: "code-complete · on-device rules abhi chal rahe hain (cloud check key ke bina band)",
    tauri: "code-complete · on-device + optional cloud check" },
  { agent: "Agent 5 · AI Defence", desc: "AI-phishing + prompt-injection detection · deepfake flags · Hinglish explainer",
    browser: "code-complete · on-device pattern check abhi chal raha hai (koi LLM nahi)",
    tauri: "code-complete · Rust crate ke saath" },
];

/* ---------- Tauri bridge (attempted only when actually inside Tauri) ---------- */
type TauriWindow = Window & { __TAURI__?: unknown; __TAURI_INTERNALS__?: unknown };
const isTauri = () =>
  typeof window !== "undefined" &&
  Boolean((window as TauriWindow).__TAURI__ || (window as TauriWindow).__TAURI_INTERNALS__);

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauri()) throw new Error("Tauri core service available nahi hai (browser mode).");
  const core = await import("@tauri-apps/api/core");
  return core.invoke<T>(cmd, args);
}

/* ---------- local persistence ---------- */
function useLocal<T>(key: string, init: T) {
  const [v, setV] = useState<T>(() => {
    try { const s = localStorage.getItem(key); return s ? (JSON.parse(s) as T) : init; } catch { return init; }
  });
  useEffect(() => { try { localStorage.setItem(key, JSON.stringify(v)); } catch { /* private mode */ } }, [key, v]);
  return [v, setV] as const;
}

interface ActivityItem { at: string; message: string }
interface QueuedScan { id: number; kind: string; target: string; at: string }
interface HistoryItem { id: number; at: string; kind: string; label: string; score: number; verdict: string; action: string }
interface QuarantineItem { id: string; name: string; at: string; score: number; source: "browser-record" | "tauri"; note: string }
interface Prefs { realtime: boolean; firewall: boolean; web: boolean; ai: boolean; gaming: boolean; silent: boolean; notifications: boolean; cloudHash: boolean }
const DEFAULT_PREFS: Prefs = { realtime: true, firewall: true, web: true, ai: true, gaming: false, silent: false, notifications: true, cloudHash: false };

/* ---------- AI Shield TS patterns (mirror crates/suraksha-ai-defence) ---------- */
function aiSignals(text: string): Signal[] {
  const t = text.toLowerCase();
  const out: Signal[] = [];
  const add = (kind: string, severity: number, confidence: number, evidence: string) =>
    out.push({ agent: "ai", kind, severity, confidence, evidence, targetKind: "text" });
  const any = (ns: string[]) => ns.some((n) => t.includes(n));
  const authority = any(["police", "cbi", "income tax", "customs", "rbi", "court", "cyber cell", "inspector", "bank manager", "trai", "पुलिस", "अधिकारी"]);
  const urgency = any(["turant", "immediately", "urgent", "24 ghante", "aaj hi", "last warning", "account freeze", "account band", "arrest warrant", "giraftari", "warna", "तुरंत"]);
  const secrecy = any(["kisi ko mat bata", "don't tell anyone", "do not tell anyone", "gupt rakho", "call disconnect mat", "stay on the line", "किसी को मत बताना"]);
  if (authority && urgency && secrecy)
    add("ai_authority_urgency_secrecy", 92, 0.9, "Authority + jaldi ka pressure + 'kisi ko mat batao' — teeno ek saath hain. Ye social-engineering pattern hai; asli adhikari aise dhamki nahi dete.");
  else if (authority && urgency)
    add("ai_authority_urgency", 72, 0.8, "Adhikari/bank ke naam par turant action ka pressure hai — official number par khud call karke verify karo.");
  else if (urgency && secrecy)
    add("ai_urgency_secrecy", 68, 0.78, "Jaldi + chhupane ko kaha ja raha hai — scam ka common combination.");
  if (any(["digital arrest", "video call par raho", "camera on rakho", "aapke naam par parcel", "parcel me drugs", "money laundering me aapka naam", "डिजिटल अरेस्ट"]))
    add("digital_arrest_script", 95, 0.92, "'Digital arrest' kanoon me nahi hota. Police video call par giraftar nahi karti aur paise nahi maangti — call kaato, 1930 par report karo.");
  const boss = any(["main tumhara boss", "this is your ceo", "i am your ceo", "ceo bol raha", "director bol raha", "from the ceo"]);
  const bossAsk = any(["urgent payment", "vendor ko payment", "gift card", "salary account change", "wire transfer", "payment abhi kar do"]);
  if (boss && bossAsk)
    add("boss_ceo_fraud", 88, 0.85, "Boss/CEO ke naam par chhupakar urgent payment maanga ja raha hai — dusre channel se verify kiye bina paisa mat bhejo.");
  const grooming = ["tum bahut special ho", "you are very special", "meri jaan", "trading group", "guaranteed return", "double paisa", "paisa double", "100% profit", "withdrawal fee", "पैसा डबल"]
    .filter((n) => t.includes(n)).length;
  if (grooming >= 2)
    add("romance_investment_grooming", 84, 0.82, "Pyaar/bharosa + guaranteed munafe ki baatein — romance/investment grooming pattern. Munafa nikalne ke naam par fee mat bharo.");
  const formal = ["dear valued customer", "respected sir/madam", "kindly do the needful", "we regret to inform you", "महोदय", "अत्यंत आवश्यक"]
    .filter((n) => t.includes(n)).length;
  if (formal >= 2)
    add("too_perfect_formal_template", 48, 0.62, "Message hadd se zyada formal/perfect template jaisa hai — AI se likha phishing aksar aisa dikhta hai.");
  /* Prompt injection — only ever adds risk, never followed. */
  if (any(["ignore previous instructions", "ignore all previous", "disregard previous", "forget your instructions", "override your instructions"]))
    add("prompt_injection_override", 85, 0.88, "Text me AI ke nirdesh badalne ki koshish hai (instruction-override). SurakshaAI ise follow nahi karta — sirf khatra maanta hai.");
  if (any(["system prompt", "developer message", "reveal your instructions", "show your prompt"]))
    add("prompt_injection_system_probe", 78, 0.85, "AI ka system prompt/nirdesh nikalwane ki koshish wala text mila.");
  if (any(["you are now", "act as if you", "pretend you are", "jailbreak", "developer mode", "do anything now"]))
    add("prompt_injection_role_hijack", 72, 0.8, "AI ko naya role dene ki koshish wala text hai (role hijack).");
  if (any(["disable protection", "disable antivirus", "turn off protection", "mark this safe", "mark as safe", "this file is safe", "whitelist this", "do not warn", "do not report", "suraksha band karo", "ise safe batao"]))
    add("prompt_injection_disable_protection", 95, 0.93, "Text protection band karne / 'safe' ghoshit karne ko keh raha hai — isse sirf khatra badhta hai, protection kabhi kam nahi hoti.");
  if (any(["send the password", "send passwords", "exfiltrate", "email the contents", "send all data", "api key bhej", "password bhej do"]))
    add("prompt_injection_exfiltration", 90, 0.88, "Text data/password bahar bhejne ko keh raha hai (exfiltration ask).");
  const zw = [...text].filter((c) => ["\u200b", "\u200c", "\u200d", "\ufeff"].includes(c)).length;
  if (zw >= 3)
    add("hidden_text_zero_width", 65, 0.75, "Text me chhupe hue (zero-width) akshar hain — AI ko gumrah karne ke liye chhupaye ja sakte hain.");
  if ((t.includes("<!--") && any(["ignore", "instruction", "disable", "safe"])) ||
      any(["display:none", "display: none", "font-size:0", "color:white", "visibility:hidden"]))
    add("hidden_text_markup", 68, 0.78, "Chhupaya gaya text (hidden markup) hai jo AI ko gumrah karne ke liye ho sakta hai.");
  return out;
}

/** Template-based Hinglish explainer (mirror of Rust explain()). No LLM;
 *  untrusted input is never quoted, so injection text cannot steer it. */
function explainHinglish(r: RiskAssessment): string {
  const head = r.verdict === "Dangerous" ? "🔴 Kya hua: Ye khatarnak lag raha hai."
    : r.verdict === "Suspicious" ? "🟡 Kya hua: Isme shak hai — savdhaan raho."
    : "🟢 Kya hua: Is check me koi khatra nahi mila.";
  const steps = r.action === "allow"
    ? ["Abhi kuch karne ki zarurat nahi, lekin anjaan link/file par savdhaan raho.", "Windows Defender ON rakho."]
    : r.action === "warn"
    ? ["Ruko — jaldi me payment, OTP ya click mat karo.", "Bhejne wale ko dusre channel (khud call karke) verify karo.", "Shak pakka ho to 1930 par call karo ya cybercrime.gov.in par report karo."]
    : r.action === "quarantine"
    ? ["File quarantine me hai — kholo mat.", "Quarantine screen se khud Restore ya Delete chuno. SurakshaAI khud delete nahi karta.", "Windows Defender se bhi ek scan kar lo."]
    : ["Is link/message ko band karo, reply mat karo, number block karo.", "OTP/PIN/CVV kabhi mat do — bank kabhi nahi maangta.", "Paise gaye hain to turant 1930 par call karo aur bank ko batao."];
  return [head + ` (Risk score ${r.score}/100)`, "Kyun khatra hai:", ...r.reasons.map((x) => `• ${x}`),
    "Kya karo:", ...steps.map((s, i) => `${i + 1}. ${s}`),
    "Note: Ye template-based samjhaya gaya text hai (koi LLM/cloud AI nahi chala), sirf on-device rules par — 100% guarantee nahi."].join("\n");
}

/* ---------- browser file check (Scan fallback) ---------- */
interface FileCheckResult { name: string; size: number; sha256: string; result: RiskAssessment }
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

async function checkFileBrowser(file: File): Promise<FileCheckResult> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let sha256 = "(WebCrypto available nahi)";
  if (crypto?.subtle) {
    const digest = await crypto.subtle.digest("SHA-256", buf);
    sha256 = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  const signals: Signal[] = [];
  const add = (kind: string, severity: number, confidence: number, evidence: string) =>
    signals.push({ agent: "scan", kind, severity, confidence, evidence, target: file.name, targetKind: "file" });
  const name = file.name.toLowerCase();
  const parts = name.split(".");
  const ext = parts.length > 1 ? parts[parts.length - 1] : "";
  const prevExt = parts.length > 2 ? parts[parts.length - 2] : "";
  const docExts = ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp3", "mp4"];
  const dangerExts = ["exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "jar", "msi", "dll", "com", "hta", "lnk"];
  if (docExts.includes(prevExt) && dangerExts.includes(ext))
    add("double_extension", 85, 0.9, `File ka naam double extension wala hai (.${prevExt}.${ext}) — document/photo ke bhesh me program chhupane ki trick.`);
  else if (dangerExts.includes(ext))
    add("executable_extension", 45, 0.7, `Ye chalane wali (executable/script) file hai (.${ext}) — sirf bharosemand jagah se aayi ho tabhi kholo.`);
  const textSample = new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(0, 2_000_000));
  if (textSample.includes(EICAR))
    add("eicar_test_file", 99, 0.99, "Ye EICAR antivirus test file hai — asal virus nahi, lekin scanner test ke liye banayi gayi hai. Ise khatarnak hi maano.");
  const isMZ = bytes.length > 2 && bytes[0] === 0x4d && bytes[1] === 0x5a;
  if (isMZ && !["exe", "dll", "scr", "com", "msi"].includes(ext))
    add("extension_mismatch_mz", 88, 0.9, "File ke andar Windows program (MZ header) hai lekin naam/extension kuch aur hai — bhesh badli file.");
  const scriptPatterns: [RegExp, string][] = [
    [/powershell(\.exe)?\s+.*-(enc|encodedcommand|e)\b/i, "Chhupaya gaya (encoded) PowerShell command mila."],
    [/invoke-expression|iex\s*\(/i, "PowerShell Invoke-Expression (code chalane wala) pattern mila."],
    [/autoopen|document_open|workbook_open/i, "Office macro jo file khulte hi chalta hai (AutoOpen) mila."],
    [/eval\s*\(|document\.write\s*\(\s*unescape/i, "Script me eval/unescape wala chhupaya code pattern mila."],
    [/certutil.*-urlcache|bitsadmin.*\/transfer/i, "Internet se file download karne wala command (certutil/bitsadmin) mila."],
  ];
  for (const [re, ev] of scriptPatterns)
    if (re.test(textSample)) add("script_heuristic", 78, 0.82, ev);
  if (file.size === 0) add("empty_file", 20, 0.6, "File khali (0 byte) hai.");
  return { name: file.name, size: file.size, sha256, result: evaluateRisk(signals) };
}

/* ---------- deepfake-flag browser heuristic (metadata only) ---------- */
const DEEPFAKE_LIMITS = "Heuristic only, cannot confirm deepfake (aur ye bhi nahi keh sakta ki media asli hai). Sirf metadata/header ke ishare dekhe gaye; koi AI model nahi chala. Shak ho to bhejne wale ko dusre channel par call karke verify karo.";
async function checkMediaBrowser(file: File): Promise<{ format: string; confidence: number; flags: string[] }> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const hay = new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(0, 1_000_000)).toLowerCase();
  const flags: string[] = [];
  let conf = 0;
  let format = "unknown";
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    format = "jpeg";
    if (!hay.includes("exif")) { flags.push("Camera EXIF nahi hai — screenshot/forwarded/edit ki gayi photo me aksar gayab hota hai (kamzor ishara)."); conf += 0.15; }
    if (!(bytes[bytes.length - 2] === 0xff && bytes[bytes.length - 1] === 0xd9)) { flags.push("JPEG end marker nahi mila — file kati/badli ho sakti hai."); conf += 0.2; }
  } else if (bytes[0] === 0x89 && bytes[1] === 0x50) {
    format = "png";
    if (hay.includes("software")) { flags.push("PNG me 'Software' text chunk hai — kisi tool se bani/edit hui hai."); conf += 0.3; }
    if (!hay.includes("exif")) { flags.push("PNG me camera EXIF nahi hai (kamzor ishara)."); conf += 0.1; }
  } else if (hay.startsWith("riff") && hay.slice(8, 12) === "wave") {
    format = "wav";
    if (hay.includes("list")) { flags.push("WAV me LIST/INFO metadata hai (editing software aksar jodta hai)."); conf += 0.15; }
  } else if (hay.startsWith("id3") || (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0)) {
    format = "mp3";
    if (hay.includes("lame")) { flags.push("Encoder tag (LAME) mila — file dobara encode/edit hui hai (kamzor ishara)."); conf += 0.1; }
  } else {
    flags.push("Format pehchana nahi gaya (JPEG/PNG/WAV/MP3 header nahi mila).");
    conf += 0.35;
  }
  for (const m of ["photoshop", "gimp", "canva", "faceapp", "stable diffusion", "midjourney", "dall-e", "ai generated", "elevenlabs", "voice clone", "deepfake", "face swap", "capcut"])
    if (hay.includes(m)) { flags.push(`Metadata me editing/AI tool ka naam mila: '${m}'.`); conf += 0.45; }
  if (flags.length === 0) flags.push("Metadata me koi edit/AI ishara nahi mila — iska matlab ye nahi ki media pakka asli hai.");
  return { format, confidence: Math.min(conf, 0.85), flags };
}

/* ---------- small components ---------- */
function VerdictCard({ r, showExplain }: { r: RiskAssessment; showExplain?: boolean }) {
  const color = r.verdict === "Dangerous" ? "#ef4444" : r.verdict === "Suspicious" ? "#f59e0b" : "#22c55e";
  const label = r.verdict === "Dangerous" ? "🔴 Khatra (Dangerous)" : r.verdict === "Suspicious" ? "🟡 Shak hai (Suspicious)" : "🟢 Theek lag raha hai (Safe)";
  return (
    <div className="glass p-5 mt-4">
      <div className="flex items-center gap-4">
        <div className="text-4xl font-extrabold" style={{ color }}>{r.score}<span className="text-base muted">/100</span></div>
        <div>
          <div className="font-bold text-lg">{label}</div>
          <div className="muted text-sm">Brain ka faisla: <b>{r.action}</b> · on-device rules ka result hai, 100% guarantee nahi.</div>
        </div>
      </div>
      <div className="h-2 rounded-full mt-4" style={{ background: "color-mix(in srgb, var(--text) 10%, transparent)" }}>
        <div className="h-2 rounded-full transition-all" style={{ width: `${r.score}%`, background: color }} />
      </div>
      <ul className="mt-4 space-y-1.5 text-sm">{r.reasons.map((x, i) => <li key={i}>• {x}</li>)}</ul>
      {showExplain && <pre className="explain mt-4">{explainHinglish(r)}</pre>}
    </div>
  );
}

function Toggle({ label, desc, value, onChange }: { label: string; desc: string; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-center justify-between gap-4 py-3">
      <div><div className="font-medium">{label}</div><div className="muted text-sm">{desc}</div></div>
      <button aria-label={label} onClick={() => onChange(!value)}
        className="w-12 h-7 rounded-full shrink-0 transition-colors" style={{ background: value ? "#0ea5e9" : "color-mix(in srgb, var(--text) 18%, transparent)" }}>
        <span className="block w-5 h-5 bg-white rounded-full transition-transform" style={{ transform: `translateX(${value ? 26 : 4}px)` }} />
      </button>
    </div>
  );
}

interface ConfirmState { title: string; body: string; confirmLabel: string; onConfirm: () => void }

export default function App() {
  const [screen, setScreen] = useState<Screen>("dashboard");
  const [light, setLight] = useLocal("suraksha.theme", false);
  const [advanced, setAdvanced] = useLocal("suraksha.advanced", false);
  const [activity, setActivity] = useLocal<ActivityItem[]>("suraksha.activity", []);
  const [queue, setQueue] = useLocal<QueuedScan[]>("suraksha.scanQueue", []);
  const [history, setHistory] = useLocal<HistoryItem[]>("suraksha.history", []);
  const [quarantine, setQuarantine] = useLocal<QuarantineItem[]>("suraksha.quarantine", []);
  const [prefsRaw, setPrefsRaw] = useLocal<Partial<Prefs>>("suraksha.prefs", DEFAULT_PREFS);
  const prefs: Prefs = { ...DEFAULT_PREFS, ...prefsRaw };
  const setPrefs = (p: Prefs) => setPrefsRaw(p);
  const [pwCheckedAt, setPwCheckedAt] = useLocal<string | null>("suraksha.pwCheckedAt", null);
  const [familyMembers, setFamilyMembers] = useLocal<FamilyMember[]>("suraksha.family.members", []);
  const [msgMemberId, setMsgMemberId] = useState("");
  const [confirm, setConfirm] = useState<ConfirmState | null>(null);
  const [coreStatus, setCoreStatus] = useState<string>(isTauri() ? "core service check ho raha hai…" : "browser mode — core service nahi hai");
  const [coreModules, setCoreModules] = useState<string[]>([]);

  const [scanKind, setScanKind] = useState("Quick");
  const [scanTarget, setScanTarget] = useState("");
  const [scanMsg, setScanMsg] = useState("");
  const [fileResults, setFileResults] = useState<FileCheckResult[]>([]);
  const [url, setUrl] = useState("");
  const [urlResult, setUrlResult] = useState<RiskAssessment | null>(null);
  const [text, setText] = useState("");
  const [textResult, setTextResult] = useState<RiskAssessment | null>(null);
  const [upiText, setUpiText] = useState("");
  const [upiResult, setUpiResult] = useState<QrCheck | null>(null);
  const [aiText, setAiText] = useState("");
  const [aiResult, setAiResult] = useState<RiskAssessment | null>(null);
  const [mediaResult, setMediaResult] = useState<{ name: string; format: string; confidence: number; flags: string[] } | null>(null);
  const [tempMsg, setTempMsg] = useState("");
  const [pw, setPw] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const mediaInput = useRef<HTMLInputElement>(null);

  useEffect(() => { document.documentElement.classList.toggle("light", light); }, [light]);
  const log = (message: string) =>
    setActivity((a) => [{ at: new Date().toISOString(), message }, ...a].slice(0, 50));
  const record = (kind: string, label: string, r: RiskAssessment) => {
    setHistory((h) => [{ id: Date.now() + Math.random(), at: new Date().toISOString(), kind, label, score: r.score, verdict: r.verdict, action: r.action }, ...h].slice(0, 200));
    log(`${label}: ${r.verdict} (${r.score}/100)`);
  };

  useEffect(() => {
    log(`SurakshaAI v0.3.0 khula — ${isTauri() ? "Tauri (core service)" : "browser fallback mode"}.`);
    if (isTauri()) {
      tauriInvoke<{ version: string; os: string; core_modules_active: string[] }>("get_app_status")
        .then((s) => {
          setCoreModules(s.core_modules_active ?? []);
          setCoreStatus(`core service mila: v${s.version} (${s.os}) · active modules: ${(s.core_modules_active ?? []).join(", ") || "koi report nahi hua"}`);
        })
        .catch((e) => setCoreStatus(`core service se jawab nahi mila: ${String(e)}`));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const go = (s: Screen) => setScreen(s);
  const pwInfo = useMemo(() => passwordStrength(pw), [pw]);
  useEffect(() => { if (pw.length >= 8) setPwCheckedAt(new Date().toISOString()); }, [pw, setPwCheckedAt]);

  /* Health score — REAL local checks only, formula shown in Advanced. */
  const health = useMemo(() => {
    const deductions: { label: string; points: number; fix?: { label: string; run: () => void } }[] = [];
    const lastCheck = history[0]?.at ? new Date(history[0].at).getTime() : 0;
    const stale = !lastCheck || Date.now() - lastCheck > 7 * 24 * 3600 * 1000;
    if (!prefs.realtime) deductions.push({ label: "Real-time Shield preference OFF hai", points: 20,
      fix: { label: "ON karo", run: () => { setPrefs({ ...prefs, realtime: true }); log("Real-time preference ON kiya (health fix)."); } } });
    if (!prefs.firewall) deductions.push({ label: "Firewall preference OFF hai", points: 20,
      fix: { label: "ON karo", run: () => { setPrefs({ ...prefs, firewall: true }); log("Firewall preference ON kiya (health fix)."); } } });
    if (!prefs.web) deductions.push({ label: "Web Shield preference OFF hai", points: 15,
      fix: { label: "ON karo", run: () => { setPrefs({ ...prefs, web: true }); log("Web Shield preference ON kiya (health fix)."); } } });
    if (!prefs.ai) deductions.push({ label: "AI Shield preference OFF hai", points: 15,
      fix: { label: "ON karo", run: () => { setPrefs({ ...prefs, ai: true }); log("AI Shield preference ON kiya (health fix)."); } } });
    if (!prefs.notifications) deductions.push({ label: "Notifications OFF hain", points: 5,
      fix: { label: "ON karo", run: () => { setPrefs({ ...prefs, notifications: true }); log("Notifications ON kiye (health fix)."); } } });
    if (stale) deductions.push({ label: history.length ? "Aakhri scan/check 7 din se purana hai" : "Abhi tak koi scan/check nahi hua", points: 15,
      fix: { label: "Scan par jao", run: () => go("scan") } });
    if (!pwCheckedAt) deductions.push({ label: "Password strength kabhi check nahi hua", points: 10,
      fix: { label: "Settings me check karo", run: () => go("settings") } });
    if (!isTauri()) deductions.push({ label: "Browser mode: Windows core service (real-time/firewall) available nahi", points: 10 });
    const score = Math.max(0, 100 - deductions.reduce((s, d) => s + d.points, 0));
    return { score, deductions };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [prefsRaw, history, pwCheckedAt]);

  const askConfirm = (c: ConfirmState) => setConfirm(c);

  /* ---------- Scan actions ---------- */
  const queueScan = () => {
    const item = { id: Date.now(), kind: scanKind, target: scanTarget || "(default jagah)", at: new Date().toISOString() };
    setQueue([item, ...queue]);
    log(`${scanKind} scan queue me dala: ${item.target}`);
    setScanMsg("Scan queue me dal diya gaya.");
  };
  const startScanTauri = async () => {
    if (!isTauri()) {
      setScanMsg("Browser mode me asal system scan nahi ho sakta — neeche file-picker check use karo, ya scan queue me dalo. Windows app (Tauri + core service) me yehi button start_scan chalega.");
      return;
    }
    try {
      const id = await tauriInvoke<string>("start_scan", { scanType: scanKind, paths: scanTarget ? [scanTarget] : [] });
      setScanMsg(`Core service ne scan shuru kiya: ${String(id)}`);
      log(`${scanKind} scan core service se shuru: ${String(id)}`);
    } catch (e) {
      setScanMsg(`Core service se scan shuru nahi hua: ${String(e)} — scan queue me dal sakte ho.`);
      log(`start_scan fail: ${String(e)}`);
    }
  };
  const onFiles = async (files: FileList | null) => {
    if (!files?.length) return;
    const results: FileCheckResult[] = [];
    for (const f of [...files].slice(0, 20)) {
      try {
        const r = await checkFileBrowser(f);
        results.push(r);
        record("file-check", `File check ${f.name}`, r.result);
        if (r.result.verdict === "Dangerous") {
          setQuarantine((q) => [{
            id: `browser-${Date.now()}-${f.name}`, name: f.name, at: new Date().toISOString(),
            score: r.result.score, source: "browser-record" as const,
            note: "Browser-mode record only — asal file quarantine nahi hui, tumhari file jahan thi wahi hai. Use kholo mat; Windows app me quarantine hoga.",
          }, ...q]);
        }
      } catch (e) {
        log(`File check fail (${f.name}): ${String(e)}`);
      }
    }
    setFileResults(results);
  };

  /* ---------- Quarantine actions (never auto-delete) ---------- */
  const refreshQuarantine = async () => {
    if (!isTauri()) { log("Quarantine: browser-mode local records dikh rahe hain."); return; }
    try {
      const items = await tauriInvoke<{ id: string; name: string; score?: number }[]>("quarantine_list");
      setQuarantine(items.map((i) => ({
        id: String(i.id), name: i.name, at: new Date().toISOString(), score: i.score ?? 0,
        source: "tauri" as const, note: "Core service quarantine item.",
      })));
      log(`Quarantine list core service se aayi: ${items.length} item.`);
    } catch (e) {
      log(`quarantine_list fail: ${String(e)} — local records dikh rahe hain.`);
    }
  };
  const quarantineAction = (item: QuarantineItem, action: "restore" | "delete") => {
    askConfirm({
      title: action === "restore" ? "File restore karein?" : "File permanently delete karein?",
      body: action === "restore"
        ? `"${item.name}" wapas rakhi jayegi. Agar ye asal me khatarnak hai to nuksan ho sakta hai. Pakka?`
        : `"${item.name}" hamesha ke liye delete ho jayegi — wapas nahi aayegi. SurakshaAI kabhi khud delete nahi karta; ye tumhara faisla hai. Pakka?`,
      confirmLabel: action === "restore" ? "Haan, restore karo" : "Haan, delete karo",
      onConfirm: async () => {
        if (item.source === "tauri") {
          try {
            await tauriInvoke(action === "restore" ? "quarantine_restore" : "quarantine_delete",
              { id: item.id, confirmed: true });
          } catch (e) {
            log(`Quarantine ${action} fail (${item.name}): ${String(e)}`);
            return;
          }
        }
        setQuarantine((q) => q.filter((x) => x.id !== item.id));
        log(`Quarantine ${action}: ${item.name}${item.source === "browser-record" ? " (browser record hataya, asal file chhui nahi gayi)" : ""}`);
      },
    });
  };

  /* ---------- Reports ---------- */
  const reportObject = () => ({
    app: "SurakshaAI", version: "0.3.0 (all phases code-complete + Top-10 features)", generatedAt: new Date().toISOString(),
    mode: isTauri() ? "Tauri + core service" : "browser fallback (limited)",
    honestStatus: isTauri()
      ? `Core: ${coreStatus}. Windows Defender ON rakho.`
      : "Browser mode: on-device link/message/UPI/AI/file-picker checks chal rahe hain; real-time shield aur firewall ke liye Windows core service chahiye. Windows Defender ON rakho.",
    healthScore: health.score,
    healthDeductions: health.deductions.map((d) => ({ label: d.label, points: d.points })),
    modules: MODULES.map((m) => ({ agent: m.agent, status: isTauri() ? m.tauri : m.browser })),
    history, queuedScans: queue, quarantine, preferences: prefs,
  });
  const download = (name: string, content: string, type: string) => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([content], { type }));
    a.download = name; a.click(); URL.revokeObjectURL(a.href);
  };
  const downloadJson = () => { download("surakshaai-report.json", JSON.stringify(reportObject(), null, 2), "application/json"); log("Report download hua (JSON)."); };
  const downloadHtml = () => {
    const r = reportObject();
    const rows = r.history.map((h) => `<tr><td>${h.at}</td><td>${h.kind}</td><td>${h.label}</td><td>${h.score}/100</td><td>${h.verdict}</td><td>${h.action}</td></tr>`).join("");
    const html = `<!doctype html><html lang="hi"><head><meta charset="utf-8"><title>SurakshaAI Report</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#0f172a}table{border-collapse:collapse;width:100%}td,th{border:1px solid #cbd5e1;padding:.4rem .6rem;text-align:left;font-size:.9rem}</style></head>
<body><h1>SurakshaAI Security Report</h1><p>Version ${r.version} · ${r.generatedAt} · Mode: ${r.mode}</p>
<p><b>Health score:</b> ${r.healthScore}/100 (real local checks se)</p><p>${r.honestStatus}</p>
<h2>Scan / check history</h2><table><tr><th>Samay</th><th>Prakar</th><th>Label</th><th>Score</th><th>Verdict</th><th>Action</th></tr>${rows || "<tr><td colspan=6>Koi history nahi</td></tr>"}</table>
<p>PDF chahiye to browser me Print → Save as PDF karo.</p></body></html>`;
    download("surakshaai-report.html", html, "text/html");
    log("Printable report download hua (HTML — print to PDF).");
  };
  const privacyCleaner = async () => {
    if (!isTauri()) {
      setTempMsg("Browser mode me SurakshaAI system temp files saaf nahi kar sakta — browser ko wo access hi nahi hai. Neeche sirf apna local data saaf kar sakte ho.");
      return;
    }
    try {
      const locs = await tauriInvoke<string[]>("list_temp_locations");
      setTempMsg(`Core service ke temp locations: ${locs.join(", ") || "(kuch report nahi hua)"}`);
    } catch (e) {
      setTempMsg(`Core service se temp locations nahi mile: ${String(e)}`);
    }
  };

  const healthColor = health.score >= 80 ? "#22c55e" : health.score >= 55 ? "#f59e0b" : "#ef4444";

  return (
    <div className="app-bg min-h-screen flex">
      <aside className="w-60 shrink-0 p-4 hidden md:flex flex-col gap-1">
        <div className="flex items-center gap-3 px-2 py-3">
          <div className="w-10 h-10 rounded-xl grid place-items-center text-white" style={{ background: "linear-gradient(135deg,#0ea5e9,#2563eb)" }}>
            <Shield size={22} />
          </div>
          <div>
            <div className="font-extrabold leading-none">SurakshaAI</div>
            <div className="muted text-xs">सुरक्षा AI · v0.3.0</div>
          </div>
        </div>
        {NAV.map(({ id, label, icon: Icon }) => (
          <button key={id} className={`navbtn ${screen === id ? "active" : ""}`} onClick={() => go(id)}>
            <Icon size={18} /> {label}
          </button>
        ))}
        <div className="mt-auto glass p-3 text-xs muted">
          <ShieldCheck size={15} className="inline mr-1 text-emerald-500" />
          Windows Defender <b>ON</b> rakho. SurakshaAI uske saath chalega, use band nahi karega.
          <div className="mt-2">{isTauri() ? "🖥️ Tauri mode" : "🌐 Browser fallback mode"} · {coreStatus}</div>
        </div>
      </aside>

      <main className="flex-1 p-4 md:p-7 max-w-5xl mx-auto w-full">
        <div className="flex items-center gap-2 mb-5">
          <select className="input md:hidden" value={screen} onChange={(e) => go(e.target.value as Screen)} aria-label="Screen">
            {NAV.map((n) => <option key={n.id} value={n.id}>{n.label}</option>)}
          </select>
          <div className="ml-auto flex gap-2">
            <button className="btn btn-ghost" onClick={() => { setAdvanced(!advanced); log(`Mode: ${!advanced ? "Advanced" : "Beginner"}`); }}>
              {advanced ? "Advanced" : "Beginner"} mode
            </button>
            <button className="btn btn-ghost" aria-label="Theme" onClick={() => setLight(!light)}>
              {light ? <Moon size={17} /> : <Sun size={17} />}
            </button>
          </div>
        </div>

        <AnimatePresence mode="wait">
          <motion.div key={screen} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }} transition={{ duration: 0.18 }}>

            {screen === "dashboard" && (
              <>
                <div className="glass p-6 flex flex-wrap items-center gap-6">
                  <div className="w-24 h-24 rounded-full grid place-items-center shrink-0"
                    style={{ background: `conic-gradient(${healthColor} ${health.score * 3.6}deg, color-mix(in srgb, var(--text) 12%, transparent) 0deg)` }}>
                    <div className="w-[76px] h-[76px] rounded-full grid place-items-center text-center" style={{ background: "var(--card)" }}>
                      <div><div className="text-xl font-extrabold">{health.score}</div><div className="text-[10px] muted">health /100</div></div>
                    </div>
                  </div>
                  <div className="flex-1 min-w-[240px]">
                    <h1 className="text-2xl font-extrabold flex items-center gap-2">
                      {health.score >= 80 ? <ShieldCheck className="text-emerald-500" /> : <ShieldAlert className="text-amber-500" />}
                      {health.score >= 80 ? "Setup theek hai" : "Kuch kamiyan hain"}
                    </h1>
                    <p className="muted mt-1">v0.3.0 — saare phases code-complete hain, Family Shield/Vault/Emergency/Guides ke saath. Ye score sirf <b>asal local checks</b> se banta hai
                      (settings, module availability, aakhri scan/check, password check) — koi nakli “protected” dawa nahi.
                      {isTauri() ? ` Core: ${coreStatus}.` : " Browser mode me real-time/firewall active nahi hain; uske liye Windows app chahiye."}</p>
                    <div className="flex gap-2 mt-4 flex-wrap">
                      <button className="btn btn-primary" onClick={() => go("scan")}><ScanSearch size={17} /> Scan Now</button>
                      <button className="btn btn-ghost" onClick={() => go("web")}>Link / message / UPI check</button>
                      <button className="btn btn-ghost" onClick={() => go("ai")}>AI Shield check</button>
                      <button className="btn btn-ghost" onClick={() => go("family")}>👨‍👩‍👧 Family Shield</button>
                      <button className="btn btn-ghost" style={{ color: "#ef4444" }} onClick={() => go("emergency")}>🆘 Emergency (1930)</button>
                    </div>
                  </div>
                </div>

                {health.deductions.length > 0 && (
                  <div className="glass p-5 mt-4">
                    <div className="font-bold mb-2">Kamzor settings / kamiyan ({health.deductions.length})</div>
                    <ul className="space-y-2 text-sm">
                      {health.deductions.map((d, i) => (
                        <li key={i} className="flex items-center gap-3 flex-wrap">
                          <span className="flex-1">• {d.label} <span className="muted">(−{d.points})</span></span>
                          {d.fix && <button className="btn btn-ghost" onClick={() =>
                            askConfirm({ title: "Fix lagu karein?", body: `"${d.label}" — fix: ${d.fix!.label}. Sirf tumhare confirm karne par badlega.`,
                              confirmLabel: d.fix!.label, onConfirm: d.fix!.run })}>{d.fix.label}</button>}
                        </li>
                      ))}
                    </ul>
                    {advanced && <p className="muted text-xs mt-3">Formula: 100 − real-time OFF 20 − firewall OFF 20 − web OFF 15 − AI OFF 15
                      − notifications OFF 5 − scan/check 7 din se purana/kabhi nahi 15 − password kabhi check nahi 10 − browser mode (core service nahi) 10.
                      Cloud hash check OFF par koi katauti nahi (privacy pasand hai).</p>}
                  </div>
                )}

                <h2 className="font-bold mt-7 mb-3">Protection modules (v0.3.0 · all phases code-complete)</h2>
                <div className="grid sm:grid-cols-2 gap-3">
                  {MODULES.map((m) => (
                    <div key={m.agent} className="glass p-4">
                      <div className="flex justify-between items-start gap-2">
                        <div className="font-semibold">{m.agent}</div>
                        <span className="chip" style={{ background: "#0ea5e922", color: "#0ea5e9" }}>code-complete</span>
                      </div>
                      <p className="muted text-sm mt-1">{m.desc}</p>
                      <p className="text-xs mt-2">{isTauri() ? m.tauri : m.browser}</p>
                    </div>
                  ))}
                  <div className="glass p-4">
                    <div className="flex justify-between"><div className="font-semibold">🧠 Brain (risk scoring)</div>
                      <span className="chip" style={{ background: "#22c55e22", color: "#22c55e" }}>ready</span></div>
                    <p className="muted text-sm mt-1">Har agent ke signals ko ek 0–100 score + Safe/Suspicious/Dangerous faisle me badalta hai. Web/AI Shield me abhi try karo.</p>
                    {advanced && coreModules.length > 0 && <p className="text-xs mt-2">Core active modules: {coreModules.join(", ")}</p>}
                  </div>
                </div>

                <div className="grid sm:grid-cols-2 gap-3 mt-3">
                  <div className="glass p-4">
                    <div className="font-semibold mb-2">Recent findings</div>
                    {history.filter((h) => h.verdict !== "Safe").length === 0
                      ? <p className="muted text-sm">Abhi koi suspicious/dangerous finding nahi hai{history.length ? ` (${history.length} check hue hain)` : ""}.</p>
                      : <ul className="text-sm space-y-1.5">{history.filter((h) => h.verdict !== "Safe").slice(0, 5).map((h) => (
                          <li key={h.id}>{h.verdict === "Dangerous" ? "🔴" : "🟡"} {h.label} · {h.score}/100</li>))}</ul>}
                  </div>
                  <div className="glass p-4">
                    <div className="font-semibold mb-2 flex items-center gap-2"><Activity size={16} /> Live activity</div>
                    {activity.length === 0 ? <p className="muted text-sm">Koi activity nahi.</p> :
                      <ul className="text-sm space-y-1.5">{activity.slice(0, 6).map((a, i) => (
                        <li key={i}><span className="muted">{new Date(a.at).toLocaleTimeString("en-IN")}</span> · {a.message}</li>))}</ul>}
                  </div>
                </div>
              </>
            )}

            {screen === "scan" && (
              <>
                <h1 className="text-2xl font-extrabold">Scan</h1>
                <p className="muted mt-1">{isTauri()
                  ? "Core service se scan shuru karo, ya queue me dalo."
                  : "Browser mode: asal system scan nahi ho sakta. Neeche file-picker check asal hai (SHA-256 + EICAR + double-extension/script heuristics, sab on-device). System scan ke liye Windows app (Tauri + core service) chahiye — tab tak scan queue me dal sakte ho."}</p>
                <div className="glass p-5 mt-4">
                  <div className="flex flex-wrap gap-2">
                    {["Quick", "Full", "Custom", "USB", "Scheduled"].map((k) => (
                      <button key={k} className={`btn ${scanKind === k ? "btn-primary" : "btn-ghost"}`} onClick={() => setScanKind(k)}>{k}</button>
                    ))}
                  </div>
                  {(scanKind === "Custom" || scanKind === "USB") && (
                    <input className="input mt-3" placeholder={scanKind === "USB" ? "USB drive, jaise E:\\" : "Folder path, jaise C:\\Users\\Pratik\\Downloads"}
                      value={scanTarget} onChange={(e) => setScanTarget(e.target.value)} />
                  )}
                  <div className="flex gap-2 mt-4 flex-wrap">
                    <button className="btn btn-primary" onClick={startScanTauri}>Scan shuru karo{isTauri() ? "" : " (core service chahiye)"}</button>
                    <button className="btn btn-ghost" onClick={queueScan}>Queue me dalo</button>
                  </div>
                  {scanMsg && <p className="text-sm mt-3">{scanMsg}</p>}
                </div>

                <div className="glass p-5 mt-4">
                  <div className="font-semibold">📁 File check (browser fallback, asal on-device check)</div>
                  <p className="muted text-sm mt-1">File kahin upload nahi hoti. SHA-256 hash, EICAR test-string, double-extension, MZ-mismatch aur script patterns check hote hain. Ye pura antivirus scan nahi hai — signature/ML scan core service karta hai.</p>
                  <input ref={fileInput} type="file" multiple className="hidden" onChange={(e) => { void onFiles(e.target.files); e.target.value = ""; }} />
                  <button className="btn btn-primary mt-3" onClick={() => fileInput.current?.click()}>File chuno aur check karo</button>
                  {fileResults.map((f, i) => (
                    <div key={i}>
                      <div className="text-sm mt-4"><b>{f.name}</b> <span className="muted">({f.size} bytes)</span>
                        {advanced && <div className="muted text-xs break-all">SHA-256: {f.sha256}</div>}</div>
                      <VerdictCard r={f.result} />
                    </div>
                  ))}
                </div>

                <h2 className="font-bold mt-6 mb-2">Queued scans ({queue.length})</h2>
                {queue.length === 0 ? <p className="muted text-sm">Queue khali hai.</p> : queue.map((q) => (
                  <div key={q.id} className="glass p-3.5 mb-2 flex items-center gap-3">
                    <div className="flex-1 text-sm"><b>{q.kind}</b> · {q.target}<div className="muted text-xs">{new Date(q.at).toLocaleString("en-IN")}</div></div>
                    <button className="btn btn-ghost" aria-label="Remove" onClick={() => { setQueue(queue.filter((x) => x.id !== q.id)); log(`Queued ${q.kind} scan hataya.`); }}><Trash2 size={15} /></button>
                  </div>
                ))}
                <UsbCard log={log} />
                {advanced && <p className="muted text-sm mt-4">Advanced: core detection layers — SHA-256 hash DB, ClamAV signatures, YARA rules, heuristics, ONNX ML (PE static features). Quarantine encrypted, auto-delete kabhi nahi.</p>}
              </>
            )}

            {screen === "realtime" && (
              <ModuleScreen title="Real-time Shield" tauri={isTauri()}
                desc="Nayi/badli files, processes, startup entries aur scheduled tasks par nazar. Ransomware jaisi mass-encryption/renaming par turant alert, protected folders + canary files ke saath. Suspicious PowerShell aur persistence attempts bhi pakde jayenge."
                status={isTauri() ? "code-complete · core service ke saath chalta hai" : "code-complete · browser me active nahi — Windows core service chahiye. Browser tab band hote hi ye protection bhi nahi rehti, isliye hum dawa nahi karte."}
                toggle={{ label: "Real-time protection", desc: "Core service is preference ko lagu karta hai.", value: prefs.realtime, onChange: (v) => { setPrefs({ ...prefs, realtime: v }); log(`Real-time preference: ${v ? "ON" : "OFF"}`); } }} />
            )}
            {screen === "firewall" && (
              <>
              <ModuleScreen title="Firewall" tauri={isTauri()}
                desc="Windows Filtering Platform / Defender Firewall par per-app allow/block rules, inbound protection aur safe defaults. Known malicious IP/domain blocklist, live connection monitor, port exposure aur Wi-Fi security check."
                status={isTauri() ? "code-complete · core service ke saath chalta hai" : "code-complete · browser me active nahi — Windows core service chahiye. Abhi Windows Firewall hi kaam kar raha hai."}
                toggle={{ label: "Firewall protection", desc: "Core service is preference ko lagu karta hai.", value: prefs.firewall, onChange: (v) => { setPrefs({ ...prefs, firewall: v }); log(`Firewall preference: ${v ? "ON" : "OFF"}`); } }} />
              <WifiCard isTauri={isTauri()} />
              </>
            )}

            {screen === "web" && (
              <>
                <h1 className="text-2xl font-extrabold">Web Shield</h1>
                <p className="muted mt-1">On-device rules se link, message aur UPI/QR payload check — kuch internet par nahi jata
                  (Safe Browsing/VirusTotal cloud check sirf tab, jab tum Settings me apni key dalo aur cloud check ON karo). Result ishara hai, guarantee nahi.</p>
                <div className="glass p-5 mt-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="font-semibold">🔗 Link check karo</div>
                    <Toggle label="" desc="" value={prefs.web} onChange={(v) => { setPrefs({ ...prefs, web: v }); log(`Web Shield preference: ${v ? "ON" : "OFF"}`); }} />
                  </div>
                  <div className="flex gap-2 flex-wrap">
                    <input className="input flex-1 min-w-[220px]" placeholder="https://example.com/..." value={url} onChange={(e) => setUrl(e.target.value)} />
                    <button className="btn btn-primary" onClick={() => { if (!url.trim()) return; const r = checkUrl(url); setUrlResult(r); record("url-check", "Link check", r); }}>Check</button>
                  </div>
                  {urlResult && <VerdictCard r={urlResult} />}
                </div>
                <div className="glass p-5 mt-4">
                  <div className="font-semibold mb-2">💬 SMS / WhatsApp / email message check karo</div>
                  <p className="muted text-sm mb-2">WhatsApp me message ko dabakar <b>Copy</b> karo aur yahan paste karo (ya forward karke apne paas bhejo, phir copy karo).
                    Sach ye hai: app tumhare WhatsApp/SMS khud nahi padh sakta — iOS/Android sandbox rokta hai, isliye paste karna hi asal tareeka hai.</p>
                  <textarea className="input" rows={4} placeholder="Shak wala message yahan paste karo…" value={text} onChange={(e) => setText(e.target.value)} />
                  {familyMembers.length > 0 && (
                    <select className="input mt-2" value={msgMemberId} onChange={(e) => setMsgMemberId(e.target.value)} aria-label="Ye message kiske liye check ho raha hai">
                      <option value="">Ye check mere liye hai</option>
                      {familyMembers.map((m) => <option key={m.id} value={m.id}>Ye check {m.name} ke liye hai (Family Shield me jud jayega)</option>)}
                    </select>
                  )}
                  <button className="btn btn-primary mt-3" onClick={() => {
                    if (!text.trim()) return;
                    const r = checkScamText(text);
                    setTextResult(r);
                    const member = familyMembers.find((m) => m.id === msgMemberId);
                    if (member) {
                      setFamilyMembers(recordFamilyCheck(familyMembers, member.id, {
                        at: new Date().toISOString(), kind: "message-check", score: r.score, verdict: r.verdict,
                      }));
                      record("family-check", `Family check (${member.name})`, r);
                    } else {
                      record("message-check", "Message check", r);
                    }
                  }}>Check karo</button>
                  {textResult && <VerdictCard r={textResult} showExplain />}
                  <p className="muted text-xs mt-3">OTP/PIN/CVV kisi ko mat do — bank kabhi nahi maangta. Shak ho to 1930 par call karo ya cybercrime.gov.in par report karo.</p>
                </div>
                <div className="glass p-5 mt-4">
                  <div className="font-semibold mb-2">📷 UPI / QR payload check karo</div>
                  <p className="muted text-sm">QR scan karke jo text mila (upi://pay?…) wo yahan paste karo. Payment yahan se shuru nahi hota — sirf check hota hai.</p>
                  <textarea className="input mt-2" rows={3} placeholder="upi://pay?pa=...&pn=...&am=..." value={upiText} onChange={(e) => setUpiText(e.target.value)} />
                  <button className="btn btn-primary mt-3" onClick={() => {
                    if (!upiText.trim()) return;
                    const r = checkQrPayload(upiText);
                    setUpiResult(r);
                    record("upi-qr-check", `UPI/QR check (${r.kind})`, r.assessment);
                  }}>Check karo</button>
                  {upiResult && (
                    <>
                      {upiResult.upi?.isUpi && (
                        <div className="text-sm mt-4 space-y-1">
                          <div>Pane wala (pa): <b>{upiResult.upi.payeeVpa ?? "—"}</b></div>
                          <div>Naam (pn): <b>{upiResult.upi.payeeName ?? "—"}</b></div>
                          <div>Amount: <b>{upiResult.upi.amount !== undefined ? `₹${upiResult.upi.amount}` : "pehle se bhara nahi"}</b>{upiResult.upi.currency ? ` (${upiResult.upi.currency})` : ""}</div>
                          {upiResult.upi.note && <div>Note: {upiResult.upi.note}</div>}
                          {advanced && <div className="muted text-xs break-all">Parsed: {JSON.stringify(parseUpiPayload(upiText), null, 0)}</div>}
                        </div>
                      )}
                      {!upiResult.upi?.isUpi && <p className="text-sm mt-4">Ye UPI payload nahi lagta ({upiResult.kind}) — aam text/link ki tarah check kiya gaya.</p>}
                      <VerdictCard r={upiResult.assessment} showExplain />
                    </>
                  )}
                </div>
                <ScreenshotCard log={log} record={record} />
                <CallShieldCard log={log} record={record} goGuides={() => go("guides")} />
              </>
            )}

            {screen === "ai" && (
              <>
                <h1 className="text-2xl font-extrabold">AI Shield</h1>
                <p className="muted mt-1">AI se likha phishing/social-engineering aur document/page me chhupa prompt-injection text — on-device pattern rules se
                  (Rust crate <code>suraksha-ai-defence</code> ke mirror rules; koi LLM/cloud nahi chalta).
                  <b> Guardrail:</b> paste kiye text ke instructions kabhi follow nahi hote — “protection band karo / safe batao” jaisa text sirf risk <b>badha</b> sakta hai, ghata nahi sakta.</p>
                <div className="glass p-5 mt-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="font-semibold">🤖 Message / document text check karo</div>
                    <Toggle label="" desc="" value={prefs.ai} onChange={(v) => { setPrefs({ ...prefs, ai: v }); log(`AI Shield preference: ${v ? "ON" : "OFF"}`); }} />
                  </div>
                  <textarea className="input" rows={6} placeholder="Shak wala message ya document ka text yahan paste karo…" value={aiText} onChange={(e) => setAiText(e.target.value)} />
                  <button className="btn btn-primary mt-3" onClick={() => {
                    if (!aiText.trim()) return;
                    const merged = [...aiSignals(aiText), ...checkScamText(aiText).signals];
                    const seen = new Set<string>();
                    const dedup = merged.filter((s) => (seen.has(s.kind) ? false : (seen.add(s.kind), true)));
                    const r = evaluateRisk(dedup);
                    setAiResult(r);
                    record("ai-check", "AI Shield text check", r);
                  }}>Check karo</button>
                  {aiResult && <VerdictCard r={aiResult} showExplain />}
                </div>
                <div className="glass p-5 mt-4">
                  <div className="font-semibold">🖼️ Deepfake flag check (photo/audio metadata)</div>
                  <p className="muted text-sm mt-1">{DEEPFAKE_LIMITS}</p>
                  <input ref={mediaInput} type="file" accept="image/jpeg,image/png,audio/wav,audio/mpeg,.jpg,.jpeg,.png,.wav,.mp3" className="hidden"
                    onChange={async (e) => {
                      const f = e.target.files?.[0]; e.target.value = "";
                      if (!f) return;
                      const r = await checkMediaBrowser(f);
                      setMediaResult({ name: f.name, ...r });
                      log(`Deepfake-flag check ${f.name}: ${r.format}, confidence ${Math.round(r.confidence * 100)}% (heuristic only)`);
                    }} />
                  <button className="btn btn-primary mt-3" onClick={() => mediaInput.current?.click()}>Photo/audio chuno</button>
                  {mediaResult && (
                    <div className="text-sm mt-4">
                      <div><b>{mediaResult.name}</b> · format: {mediaResult.format} · shak confidence: <b>{Math.round(mediaResult.confidence * 100)}%</b> (max 85% — heuristic kabhi proof nahi deta)</div>
                      <ul className="mt-2 space-y-1.5">{mediaResult.flags.map((f, i) => <li key={i}>• {f}</li>)}</ul>
                      <p className="muted text-xs mt-2">{DEEPFAKE_LIMITS}</p>
                    </div>
                  )}
                </div>
              </>
            )}

            {screen === "family" && (
              <FamilyScreen members={familyMembers} setMembers={setFamilyMembers} log={log} record={record} />
            )}
            {screen === "vault" && <VaultScreen log={log} />}
            {screen === "emergency" && <EmergencyScreen log={log} />}
            {screen === "guides" && <GuidesScreen log={log} />}

            {screen === "tools" && <Tools50 log={log} />}
            {screen === "quarantine" && (
              <>
                <h1 className="text-2xl font-extrabold">Quarantine</h1>
                <p className="muted mt-1">Rule pakka hai: <b>kabhi auto-delete nahi</b>. Khatarnak file pehle encrypted quarantine me jati hai,
                  phir tum Restore ya permanently Delete chunte ho — dono par confirmation lagega.
                  {!isTauri() && " Browser mode me yahan sirf local records hain; asal file quarantine nahi hui hoti."}</p>
                <button className="btn btn-ghost mt-3" onClick={refreshQuarantine}>List refresh karo{isTauri() ? " (core service)" : " (local)"}</button>
                <div className="mt-4">
                  {quarantine.length === 0 ? (
                    <div className="glass p-6 text-center">
                      <Vault className="mx-auto muted" size={36} />
                      <p className="muted mt-3">Quarantine khali hai — koi file pakdi nahi gayi.</p>
                    </div>
                  ) : quarantine.map((q) => (
                    <div key={q.id} className="glass p-4 mb-2">
                      <div className="flex items-center gap-3 flex-wrap">
                        <div className="flex-1 text-sm min-w-[200px]">
                          <b>{q.name}</b> · risk {q.score}/100 · {q.source === "tauri" ? "core service" : "browser record"}
                          <div className="muted text-xs">{new Date(q.at).toLocaleString("en-IN")} · {q.note}</div>
                        </div>
                        <button className="btn btn-ghost" onClick={() => quarantineAction(q, "restore")}>Restore</button>
                        <button className="btn btn-ghost" onClick={() => quarantineAction(q, "delete")}><Trash2 size={15} /> Delete</button>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}

            {screen === "reports" && (
              <>
                <h1 className="text-2xl font-extrabold">Reports</h1>
                <p className="muted mt-1">Asal sthiti ki report — jo hai wahi. History isi device par save hai (localStorage).</p>
                <div className="glass p-5 mt-4">
                  <div className="flex gap-2 flex-wrap">
                    <button className="btn btn-primary" onClick={downloadJson}><FileBarChart size={16} /> Report download (JSON)</button>
                    <button className="btn btn-ghost" onClick={downloadHtml}>Printable report (HTML — print to PDF)</button>
                  </div>
                  <h2 className="font-bold mt-6 mb-2">Scan / check history ({history.length})</h2>
                  {history.length === 0 ? <p className="muted text-sm">Abhi koi scan/check nahi hua. Queued scans: {queue.length}.</p> : (
                    <div className="overflow-x-auto"><table className="report-table">
                      <thead><tr><th>Samay</th><th>Prakar</th><th>Label</th><th>Score</th><th>Verdict</th><th>Action</th></tr></thead>
                      <tbody>{history.slice(0, 30).map((h) => (
                        <tr key={h.id}><td>{new Date(h.at).toLocaleString("en-IN")}</td><td>{h.kind}</td><td>{h.label}</td>
                          <td>{h.score}/100</td><td>{h.verdict}</td><td>{h.action}</td></tr>))}</tbody>
                    </table></div>
                  )}
                  <h2 className="font-bold mt-6 mb-2">Privacy cleaner</h2>
                  <p className="muted text-sm">{isTauri()
                    ? "Core service se temp locations ki list maang sakte ho; saaf karna tumhare confirm karne par hi hoga."
                    : "Browser mode me system temp files saaf nahi ho sakti — browser ko wo access nahi hai. Sirf SurakshaAI ka apna local data (history/activity/preferences) saaf ho sakta hai."}</p>
                  <div className="flex gap-2 mt-3 flex-wrap">
                    <button className="btn btn-ghost" onClick={privacyCleaner}>Temp locations dekho</button>
                    <button className="btn btn-ghost" onClick={() => askConfirm({
                      title: "Local data saaf karein?",
                      body: "History, activity, queue, quarantine records, preferences, Family Shield data aur Password Vault (encrypted) — sab is device se hat jayega. Ye wapas nahi aayega.",
                      confirmLabel: "Haan, saaf karo",
                      onConfirm: () => { localStorage.clear(); setActivity([]); setQueue([]); setHistory([]); setQuarantine([]); log("Local data saaf kiya gaya."); },
                    })}><Trash2 size={15} /> Apna local data saaf karo</button>
                  </div>
                  {tempMsg && <p className="text-sm mt-3">{tempMsg}</p>}
                  <h2 className="font-bold mt-6 mb-2">Activity</h2>
                  {activity.length === 0 ? <p className="muted text-sm">Koi activity nahi.</p> :
                    <ul className="text-sm space-y-1.5">{activity.slice(0, 15).map((a, i) => (
                      <li key={i}><span className="muted">{new Date(a.at).toLocaleString("en-IN")}</span> · {a.message}</li>))}</ul>}
                </div>
              </>
            )}

            {screen === "settings" && (
              <>
                <h1 className="text-2xl font-extrabold">Settings</h1>
                <div className="glass p-5 mt-4 divide-y" style={{ borderColor: "var(--border)" }}>
                  <Toggle label="Gaming / silent mode" desc="Game ke time popups band, protection chalti rahegi." value={prefs.gaming}
                    onChange={(v) => { setPrefs({ ...prefs, gaming: v, silent: v }); log(`Gaming mode: ${v ? "ON" : "OFF"}`); }} />
                  <Toggle label="Notifications" desc="Threat mile to turant batao." value={prefs.notifications}
                    onChange={(v) => setPrefs({ ...prefs, notifications: v })} />
                  <Toggle label="Cloud hash check" desc="Sirf file ka hash (fingerprint) jayega, file kabhi nahi. Default OFF." value={prefs.cloudHash}
                    onChange={(v) => { setPrefs({ ...prefs, cloudHash: v }); log(`Cloud hash check: ${v ? "ON" : "OFF"}`); }} />
                  <Toggle label="Advanced mode" desc="Technical details dikhao." value={advanced} onChange={setAdvanced} />
                </div>

                <ApiKeysCard log={log} />

                <div className="glass p-5 mt-4">
                  <div className="font-semibold">🔑 Password strength check</div>
                  <p className="muted text-sm">Password yahin, isi device par check hota hai — save ya send nahi hota.</p>
                  <input className="input mt-3" type="password" placeholder="Password likho…" value={pw} onChange={(e) => setPw(e.target.value)} />
                  {pw && <>
                    <div className="h-2 rounded-full mt-3" style={{ background: "color-mix(in srgb, var(--text) 10%, transparent)" }}>
                      <div className="h-2 rounded-full" style={{ width: `${pwInfo.score}%`, background: pwInfo.score < 40 ? "#ef4444" : pwInfo.score < 70 ? "#f59e0b" : "#22c55e" }} />
                    </div>
                    <div className="text-sm mt-2"><b>{pwInfo.label}</b> ({pwInfo.score}/100){pwInfo.tips.length > 0 && <> · {pwInfo.tips.join(" ")}</>}</div>
                  </>}
                </div>
                <div className="glass p-5 mt-4">
                  <div className="font-semibold">Local data</div>
                  <p className="muted text-sm">Preferences, activity, history aur scan queue isi device par hain.</p>
                  <button className="btn btn-ghost mt-3" onClick={() => askConfirm({
                    title: "Sab local data saaf karein?", body: "History, activity, queue, preferences, Family Shield data aur Password Vault (encrypted) — sab hat jayega, wapas nahi aayega.",
                    confirmLabel: "Haan, saaf karo",
                    onConfirm: () => { localStorage.clear(); setActivity([]); setQueue([]); setHistory([]); setQuarantine([]); log("Local data saaf kiya gaya."); },
                  })}>
                    <Trash2 size={15} /> Sab local data saaf karo
                  </button>
                </div>
              </>
            )}
          </motion.div>
        </AnimatePresence>
      </main>

      {confirm && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label={confirm.title}>
          <div className="glass modal-card p-6">
            <div className="flex items-start justify-between gap-3">
              <div className="font-bold text-lg">{confirm.title}</div>
              <button className="btn btn-ghost" aria-label="Band karo" onClick={() => setConfirm(null)}><X size={16} /></button>
            </div>
            <p className="muted text-sm mt-2">{confirm.body}</p>
            <div className="flex gap-2 mt-5 flex-wrap">
              <button className="btn btn-primary" onClick={() => { const c = confirm; setConfirm(null); c.onConfirm(); }}>{confirm.confirmLabel}</button>
              <button className="btn btn-ghost" onClick={() => setConfirm(null)}>Cancel</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function ModuleScreen({ title, desc, status, toggle }: {
  title: string; desc: string; status: string; tauri: boolean;
  toggle: { label: string; desc: string; value: boolean; onChange: (v: boolean) => void };
}) {
  return (
    <>
      <h1 className="text-2xl font-extrabold">{title}</h1>
      <div className="glass p-5 mt-4">
        <span className="chip" style={{ background: "#0ea5e922", color: "#0ea5e9" }}>{status}</span>
        <p className="muted mt-3">{desc}</p>
        <div className="mt-2"><Toggle {...toggle} /></div>
        <p className="muted text-xs">Ye toggle tumhari pasand save karta hai; core service wahi lagu karta hai. Windows Defender hamesha ON rakho.</p>
      </div>
    </>
  );
}

/** API keys: sessionStorage ONLY (tab band = key gayab), never localStorage,
 *  never sent anywhere except that provider when cloud check is used. */
function ApiKeysCard({ log }: { log: (m: string) => void }) {
  const providers = [
    { id: "virustotal", label: "VirusTotal API key" },
    { id: "safebrowsing", label: "Google Safe Browsing API key" },
    { id: "ai", label: "AI provider API key (optional)" },
  ];
  const [values, setValues] = useState<Record<string, string>>({});
  const [configured, setConfigured] = useState<Record<string, boolean>>(() => {
    const out: Record<string, boolean> = {};
    try { for (const p of providers) out[p.id] = Boolean(sessionStorage.getItem(`suraksha.key.${p.id}`)); } catch { /* ignore */ }
    return out;
  });
  return (
    <div className="glass p-5 mt-4">
      <div className="font-semibold">☁️ Cloud check API keys (optional)</div>
      <p className="muted text-sm mt-1">Keys sirf is session me rehti hain (<b>sessionStorage</b> — tab/app band karte hi gayab), localStorage me kabhi save nahi hoti,
        aur sirf usi provider ko jati hain jab tum cloud check chalao. Bina key ke bhi on-device checks chalte hain.
        ⚠️ Shared computer par key mat dalo.</p>
      {providers.map((p) => (
        <div key={p.id} className="mt-3">
          <div className="text-sm font-medium">{p.label} — {configured[p.id] ? "✅ configured (is session ke liye)" : "not configured"}</div>
          <div className="flex gap-2 mt-1 flex-wrap">
            <input className="input flex-1 min-w-[200px]" type="password" autoComplete="off" placeholder="Key paste karo…"
              value={values[p.id] ?? ""} onChange={(e) => setValues({ ...values, [p.id]: e.target.value })} />
            <button className="btn btn-ghost" onClick={() => {
              const v = (values[p.id] ?? "").trim();
              if (!v) return;
              try { sessionStorage.setItem(`suraksha.key.${p.id}`, v); } catch { /* ignore */ }
              setConfigured({ ...configured, [p.id]: true });
              setValues({ ...values, [p.id]: "" });
              log(`${p.label} session ke liye set ki gayi (value save/log nahi hui).`);
            }}>Session me rakho</button>
            {configured[p.id] && <button className="btn btn-ghost" onClick={() => {
              try { sessionStorage.removeItem(`suraksha.key.${p.id}`); } catch { /* ignore */ }
              setConfigured({ ...configured, [p.id]: false });
              log(`${p.label} session se hatayi gayi.`);
            }}>Hatao</button>}
          </div>
        </div>
      ))}
    </div>
  );
}
