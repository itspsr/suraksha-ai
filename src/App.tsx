import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity, Bot, FileBarChart, Globe, LayoutDashboard, Moon, Radar, ScanSearch,
  Settings as SettingsIcon, Shield, ShieldAlert, ShieldCheck, Sun, Trash2, Vault, Wifi,
} from "lucide-react";
import { checkScamText, checkUrl, passwordStrength, type RiskAssessment } from "./lib/risk";

/* Phase 1 UI shell. Honesty rule: anything not built yet says so.
   No fake scores, no fake scans, no dummy threats. */

type Screen = "dashboard" | "scan" | "realtime" | "firewall" | "web" | "ai" | "quarantine" | "reports" | "settings";
const NAV: { id: Screen; label: string; icon: typeof Shield }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "scan", label: "Scan", icon: ScanSearch },
  { id: "realtime", label: "Real-time Shield", icon: Radar },
  { id: "firewall", label: "Firewall", icon: Wifi },
  { id: "web", label: "Web Shield", icon: Globe },
  { id: "ai", label: "AI Shield", icon: Bot },
  { id: "quarantine", label: "Quarantine", icon: Vault },
  { id: "reports", label: "Reports", icon: FileBarChart },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

const MODULES = [
  { agent: "Agent 1 · Scan Engine", phase: 2, desc: "Quick/Full/Custom/USB scans · ClamAV + YARA + ML · encrypted quarantine" },
  { agent: "Agent 2 · Real-time Shield", phase: 3, desc: "File/process/startup monitoring · ransomware canary files · PowerShell alerts" },
  { agent: "Agent 3 · Firewall", phase: 4, desc: "Per-app rules on Windows Firewall · malicious IP/domain blocking · connection monitor" },
  { agent: "Agent 4 · Web & Scam", phase: 5, desc: "Safe Browsing/VirusTotal URL check · SMS/WhatsApp/UPI scam checker · browser extension" },
  { agent: "Agent 5 · AI Defence", phase: 6, desc: "AI-phishing + prompt-injection detection · deepfake flags · Hinglish explainer" },
];

function useLocal<T>(key: string, init: T) {
  const [v, setV] = useState<T>(() => {
    try { const s = localStorage.getItem(key); return s ? (JSON.parse(s) as T) : init; } catch { return init; }
  });
  useEffect(() => { try { localStorage.setItem(key, JSON.stringify(v)); } catch { /* private mode */ } }, [key, v]);
  return [v, setV] as const;
}

interface ActivityItem { at: string; message: string }
interface QueuedScan { id: number; kind: string; target: string; at: string }

function VerdictCard({ r }: { r: RiskAssessment }) {
  const color = r.verdict === "Dangerous" ? "#ef4444" : r.verdict === "Suspicious" ? "#f59e0b" : "#22c55e";
  const label = r.verdict === "Dangerous" ? "🔴 Khatra (Dangerous)" : r.verdict === "Suspicious" ? "🟡 Shak hai (Suspicious)" : "🟢 Theek lag raha hai (Safe)";
  return (
    <div className="glass p-5 mt-4">
      <div className="flex items-center gap-4">
        <div className="text-4xl font-extrabold" style={{ color }}>{r.score}<span className="text-base muted">/100</span></div>
        <div>
          <div className="font-bold text-lg">{label}</div>
          <div className="muted text-sm">Brain ka faisla: <b>{r.action}</b> · ye sirf on-device rules ka result hai, 100% guarantee nahi.</div>
        </div>
      </div>
      <div className="h-2 rounded-full mt-4" style={{ background: "color-mix(in srgb, var(--text) 10%, transparent)" }}>
        <div className="h-2 rounded-full transition-all" style={{ width: `${r.score}%`, background: color }} />
      </div>
      <ul className="mt-4 space-y-1.5 text-sm">
        {r.reasons.map((x, i) => <li key={i}>• {x}</li>)}
      </ul>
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

export default function App() {
  const [screen, setScreen] = useState<Screen>("dashboard");
  const [light, setLight] = useLocal("suraksha.theme", false);
  const [advanced, setAdvanced] = useLocal("suraksha.advanced", false);
  const [activity, setActivity] = useLocal<ActivityItem[]>("suraksha.activity", []);
  const [queue, setQueue] = useLocal<QueuedScan[]>("suraksha.scanQueue", []);
  const [prefs, setPrefs] = useLocal("suraksha.prefs", {
    realtime: true, firewall: true, web: true, ai: true,
    gaming: false, silent: false, notifications: true, cloudHash: false,
  });
  const [scanKind, setScanKind] = useState("Quick");
  const [scanTarget, setScanTarget] = useState("");
  const [url, setUrl] = useState("");
  const [urlResult, setUrlResult] = useState<RiskAssessment | null>(null);
  const [text, setText] = useState("");
  const [textResult, setTextResult] = useState<RiskAssessment | null>(null);
  const [pw, setPw] = useState("");

  useEffect(() => { document.documentElement.classList.toggle("light", light); }, [light]);
  const log = (message: string) =>
    setActivity((a) => [{ at: new Date().toISOString(), message }, ...a].slice(0, 50));
  useEffect(() => { log("SurakshaAI khula — Phase 1 shell, core modules abhi active nahi hain."); /* once */ // eslint-disable-next-line
  }, []);

  const go = (s: Screen) => setScreen(s);
  const pwInfo = useMemo(() => passwordStrength(pw), [pw]);

  const downloadReport = () => {
    const report = {
      app: "SurakshaAI", version: "0.1.0 (Phase 1)", generatedAt: new Date().toISOString(),
      honestStatus: "UI shell + Brain scoring ready. Scan/firewall/web/AI core modules are NOT active yet (Phases 2-6). Windows Defender should stay ON.",
      modules: MODULES.map((m) => ({ ...m, status: "not active yet" })),
      queuedScans: queue, preferences: prefs, recentActivity: activity.slice(0, 20),
    };
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    a.download = "surakshaai-report.json"; a.click(); URL.revokeObjectURL(a.href);
    log("Security status report download hua (JSON).");
  };

  return (
    <div className="app-bg min-h-screen flex">
      {/* Sidebar */}
      <aside className="w-60 shrink-0 p-4 hidden md:flex flex-col gap-1">
        <div className="flex items-center gap-3 px-2 py-3">
          <div className="w-10 h-10 rounded-xl grid place-items-center text-white" style={{ background: "linear-gradient(135deg,#0ea5e9,#2563eb)" }}>
            <Shield size={22} />
          </div>
          <div>
            <div className="font-extrabold leading-none">SurakshaAI</div>
            <div className="muted text-xs">सुरक्षा AI · v0.1 Phase 1</div>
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
        </div>
      </aside>

      <main className="flex-1 p-4 md:p-7 max-w-5xl mx-auto w-full">
        {/* Top bar (mobile nav + theme) */}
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
                    style={{ background: "conic-gradient(#f59e0b 0deg, color-mix(in srgb, var(--text) 12%, transparent) 0deg)" }}>
                    <div className="w-[76px] h-[76px] rounded-full grid place-items-center text-center" style={{ background: "var(--card)" }}>
                      <div><div className="text-xl font-extrabold">—</div><div className="text-[10px] muted">score abhi nahi</div></div>
                    </div>
                  </div>
                  <div className="flex-1 min-w-[240px]">
                    <h1 className="text-2xl font-extrabold flex items-center gap-2"><ShieldAlert className="text-amber-500" /> Setup adhoora hai</h1>
                    <p className="muted mt-1">Phase 1 me sirf app ka shell + Brain (risk scoring) ready hai. Scan, firewall aur real-time protection
                      Phase 2–6 me aayenge — isliye hum <b>koi nakli score ya nakli “protected” nahi dikhate</b>. Tab tak Windows Defender hi asal protection hai.</p>
                    <div className="flex gap-2 mt-4 flex-wrap">
                      <button className="btn btn-primary" onClick={() => go("scan")}><ScanSearch size={17} /> Scan Now</button>
                      <button className="btn btn-ghost" onClick={() => go("web")}>Link / message check karo</button>
                    </div>
                  </div>
                </div>

                <h2 className="font-bold mt-7 mb-3">Protection modules</h2>
                <div className="grid sm:grid-cols-2 gap-3">
                  {MODULES.map((m) => (
                    <div key={m.agent} className="glass p-4">
                      <div className="flex justify-between items-start gap-2">
                        <div className="font-semibold">{m.agent}</div>
                        <span className="chip" style={{ background: "#f59e0b22", color: "#f59e0b" }}>Phase {m.phase} · band hai</span>
                      </div>
                      <p className="muted text-sm mt-1">{m.desc}</p>
                    </div>
                  ))}
                  <div className="glass p-4">
                    <div className="flex justify-between"><div className="font-semibold">🧠 Brain (risk scoring)</div>
                      <span className="chip" style={{ background: "#22c55e22", color: "#22c55e" }}>Phase 1 · ready</span></div>
                    <p className="muted text-sm mt-1">Har agent ke signals ko ek 0–100 score + Safe/Suspicious/Dangerous faisle me badalta hai. Web Shield me abhi try karo.</p>
                  </div>
                </div>

                <div className="grid sm:grid-cols-2 gap-3 mt-3">
                  <div className="glass p-4">
                    <div className="font-semibold mb-2">Recent threats</div>
                    <p className="muted text-sm">Abhi koi scan nahi hua, isliye yahan kuch nahi hai. Scan engine (Phase 2) ke baad asli findings yahan aayengi.</p>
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
                <p className="muted mt-1">Scan engine Phase 2 me aayega (ClamAV + YARA + heuristics + ML). Abhi tum scan <b>queue</b> me daal sakte ho —
                  engine aate hi yehi requests chalengi. Hum nakli progress bar nahi dikhate.</p>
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
                  <button className="btn btn-primary mt-4" onClick={() => {
                    const item = { id: Date.now(), kind: scanKind, target: scanTarget || "(default jagah)", at: new Date().toISOString() };
                    setQueue([item, ...queue]); log(`${scanKind} scan queue me dala: ${item.target}`);
                  }}>Queue me dalo</button>
                </div>
                <h2 className="font-bold mt-6 mb-2">Queued scans ({queue.length})</h2>
                {queue.length === 0 ? <p className="muted text-sm">Queue khali hai.</p> : queue.map((q) => (
                  <div key={q.id} className="glass p-3.5 mb-2 flex items-center gap-3">
                    <div className="flex-1 text-sm"><b>{q.kind}</b> · {q.target}<div className="muted text-xs">{new Date(q.at).toLocaleString("en-IN")} · engine ka wait kar raha hai</div></div>
                    <button className="btn btn-ghost" aria-label="Remove" onClick={() => { setQueue(queue.filter((x) => x.id !== q.id)); log(`Queued ${q.kind} scan hataya.`); }}><Trash2 size={15} /></button>
                  </div>
                ))}
                {advanced && <p className="muted text-sm mt-4">Advanced: detection layers — SHA-256 hash DB, ClamAV signatures, YARA rules, heuristics, ONNX ML (PE static features).
                  Archives/scripts/Office macros/downloads scan honge. Updates signed honge. Quarantine encrypted hogi, auto-delete kabhi nahi.</p>}
              </>
            )}

            {screen === "realtime" && (
              <ModuleScreen title="Real-time Shield" phase={3}
                desc="Nayi/badli files, processes, startup entries aur scheduled tasks par nazar. Ransomware jaisi mass-encryption/renaming par turant alert, protected folders + canary files ke saath. Suspicious PowerShell aur persistence attempts bhi pakde jayenge."
                toggle={{ label: "Real-time protection", desc: "Phase 3 aate hi ye preference lagu hogi.", value: prefs.realtime, onChange: (v) => { setPrefs({ ...prefs, realtime: v }); log(`Real-time preference: ${v ? "ON" : "OFF"}`); } }} />
            )}
            {screen === "firewall" && (
              <ModuleScreen title="Firewall" phase={4}
                desc="Windows Filtering Platform / Defender Firewall par per-app allow/block rules, inbound protection aur safe defaults. Known malicious IP/domain blocklist, live connection monitor, port exposure aur Wi-Fi security check."
                toggle={{ label: "Firewall protection", desc: "Phase 4 aate hi ye preference lagu hogi. Abhi Windows Firewall hi kaam kar raha hai.", value: prefs.firewall, onChange: (v) => { setPrefs({ ...prefs, firewall: v }); log(`Firewall preference: ${v ? "ON" : "OFF"}`); } }} />
            )}

            {screen === "web" && (
              <>
                <h1 className="text-2xl font-extrabold">Web Shield</h1>
                <p className="muted mt-1">Phase 5 me Google Safe Browsing + VirusTotal judenge. <b>Abhi</b> ye on-device rules se link aur message check karta hai —
                  kuch bhi internet par nahi jata. Result ek ishara hai, guarantee nahi.</p>
                <div className="glass p-5 mt-4">
                  <div className="font-semibold mb-2">🔗 Link check karo</div>
                  <div className="flex gap-2 flex-wrap">
                    <input className="input flex-1 min-w-[220px]" placeholder="https://example.com/..." value={url} onChange={(e) => setUrl(e.target.value)} />
                    <button className="btn btn-primary" onClick={() => { if (!url.trim()) return; const r = checkUrl(url); setUrlResult(r); log(`Link check: ${r.verdict} (${r.score}/100)`); }}>Check</button>
                  </div>
                  {urlResult && <VerdictCard r={urlResult} />}
                </div>
                <div className="glass p-5 mt-4">
                  <div className="font-semibold mb-2">💬 SMS / WhatsApp / email message check karo</div>
                  <textarea className="input" rows={4} placeholder="Shak wala message yahan paste karo…" value={text} onChange={(e) => setText(e.target.value)} />
                  <button className="btn btn-primary mt-3" onClick={() => { if (!text.trim()) return; const r = checkScamText(text); setTextResult(r); log(`Message check: ${r.verdict} (${r.score}/100)`); }}>Check karo</button>
                  {textResult && <VerdictCard r={textResult} />}
                  <p className="muted text-xs mt-3">OTP/PIN/CVV kisi ko mat do — bank kabhi nahi maangta. Shak ho to 1930 par call karo ya cybercrime.gov.in par report karo.</p>
                </div>
              </>
            )}

            {screen === "ai" && (
              <ModuleScreen title="AI Shield" phase={6}
                desc="AI se likhe phishing/social-engineering patterns, documents/pages me chhupa prompt-injection text, aur possible deepfake audio/image flags (confidence + limits ke saath). Har threat Hinglish me samjhaya jayega. AI kabhi scanned file ke instructions follow nahi karega aur protection khud band nahi kar sakta."
                toggle={{ label: "AI threat defence", desc: "Phase 6 aate hi ye preference lagu hogi.", value: prefs.ai, onChange: (v) => { setPrefs({ ...prefs, ai: v }); log(`AI Shield preference: ${v ? "ON" : "OFF"}`); } }} />
            )}

            {screen === "quarantine" && (
              <>
                <h1 className="text-2xl font-extrabold">Quarantine</h1>
                <div className="glass p-6 mt-4 text-center">
                  <Vault className="mx-auto muted" size={36} />
                  <p className="muted mt-3">Quarantine khali hai — abhi koi file pakdi hi nahi gayi (scan engine Phase 2 me aayega).</p>
                  <p className="muted text-sm mt-1">Rule pakka hai: <b>kabhi auto-delete nahi</b>. Khatarnak file pehle encrypted quarantine me jayegi, phir tum Restore ya permanently Delete chunoge.</p>
                </div>
              </>
            )}

            {screen === "reports" && (
              <>
                <h1 className="text-2xl font-extrabold">Reports</h1>
                <p className="muted mt-1">Abhi ki asal sthiti ki report — jo hai wahi, kuch badha-chadha kar nahi. PDF report Phase 7 me aayegi.</p>
                <div className="glass p-5 mt-4">
                  <button className="btn btn-primary" onClick={downloadReport}><FileBarChart size={16} /> Status report download (JSON)</button>
                  <h2 className="font-bold mt-6 mb-2">Scan history</h2>
                  <p className="muted text-sm">Abhi koi scan nahi hua. Queued: {queue.length}. Pehla asli scan Phase 2 ke baad yahan dikhega.</p>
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
                  <Toggle label="Gaming / silent mode" desc="Game ke time popups band, protection chalti rahegi (modules aane par)." value={prefs.gaming}
                    onChange={(v) => { setPrefs({ ...prefs, gaming: v }); log(`Gaming mode: ${v ? "ON" : "OFF"}`); }} />
                  <Toggle label="Notifications" desc="Threat mile to turant batao." value={prefs.notifications}
                    onChange={(v) => setPrefs({ ...prefs, notifications: v })} />
                  <Toggle label="Cloud hash check" desc="Sirf file ka hash (fingerprint) jayega, file kabhi nahi. Default OFF." value={prefs.cloudHash}
                    onChange={(v) => { setPrefs({ ...prefs, cloudHash: v }); log(`Cloud hash check: ${v ? "ON" : "OFF"}`); }} />
                  <Toggle label="Advanced mode" desc="Technical details dikhao." value={advanced} onChange={setAdvanced} />
                </div>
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
                  <p className="muted text-sm">Preferences, activity aur scan queue isi device par hain.</p>
                  <button className="btn btn-ghost mt-3" onClick={() => { localStorage.clear(); setActivity([]); setQueue([]); log("Local data saaf kiya gaya."); }}>
                    <Trash2 size={15} /> Sab local data saaf karo
                  </button>
                </div>
              </>
            )}
          </motion.div>
        </AnimatePresence>
      </main>
    </div>
  );
}

function ModuleScreen({ title, phase, desc, toggle }: {
  title: string; phase: number; desc: string;
  toggle: { label: string; desc: string; value: boolean; onChange: (v: boolean) => void };
}) {
  return (
    <>
      <h1 className="text-2xl font-extrabold">{title}</h1>
      <div className="glass p-5 mt-4">
        <span className="chip" style={{ background: "#f59e0b22", color: "#f59e0b" }}>Phase {phase} · abhi active nahi hai</span>
        <p className="muted mt-3">{desc}</p>
        <div className="mt-2"><Toggle {...toggle} /></div>
        <p className="muted text-xs">Ye toggle tumhari pasand save karta hai; module aate hi wahi lagu hogi. Tab tak ye protection de raha hai, aisa hum dawa nahi karte.</p>
      </div>
    </>
  );
}
