import { useRef, useState } from "react";
import { checkCallScript, type RiskAssessment } from "../lib/risk";
import {
  analyzeScreenshot, SCREENSHOT_CHECKLIST, type ScreenshotReport,
} from "../lib/screenshot";
import {
  DEFAULT_USB_CONFIG, isRemovablePath, parseAutorunInf,
  removablePathCandidates, USB_GUIDE, type AutorunReport, type OsKind, type UsbScanConfig,
} from "../lib/usb";
import {
  classifyWifi, DNS_GUIDANCE, PUBLIC_WIFI_CHECKLIST, wifiAdvice, type WifiClass,
} from "../lib/wifi";
import { Checklist, RiskCard, useLocal } from "./shared";

type Log = (m: string) => void;
type RecordCheck = (kind: string, label: string, r: RiskAssessment) => void;

/* ================= Fake payment screenshot ================= */

export function ScreenshotCard({ log, record }: { log: Log; record: RecordCheck }) {
  const [report, setReport] = useState<{ name: string; r: ScreenshotReport } | null>(null);
  const [problems, setProblems] = useState<Set<string>>(new Set());
  const input = useRef<HTMLInputElement>(null);

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const r = analyzeScreenshot(bytes);
    setReport({ name: file.name, r });
    setProblems(new Set());
    record("screenshot-check", `Payment screenshot check ${file.name}`, {
      score: r.score, verdict: r.verdict,
      action: r.verdict === "Safe" ? "allow" : "warn",
      reasons: r.flags.map((f) => f.evidence), signals: [],
    });
    log(`Screenshot metadata check ${file.name}: ${r.format}, score ${r.score}/100 (metadata only, OCR nahi).`);
  };

  const combined = report
    ? Math.min(95, report.r.score + problems.size * 15)
    : 0;
  const combinedVerdict = combined >= 60 ? "🔴 Khatra — payment mila hai, ye mat maano; bank app me dekho"
    : combined >= 30 ? "🟡 Shak hai — bank/UPI app ki history se tasdeek kiye bina aage mat badho"
    : "🟢 Metadata/checklist me bada ishara nahi — phir bhi asli tasdeek bank app se hi karo";

  return (
    <div className="glass p-5 mt-4">
      <div className="font-semibold">🧾 Fake payment screenshot check</div>
      <p className="muted text-sm mt-1">
        Kisi ne 'payment ho gaya' ka screenshot bheja? Yahan dalo — file kahin upload nahi hoti.
        Hum photo ki <b>metadata</b> (editing software ke nishan, size, dimensions) dekhte hain.
        Photo ke andar ka amount/UTR hum <b>nahi padh sakte</b> (OCR nahi hai) — isliye neeche wali checklist bhi zaruri hai.
      </p>
      <input ref={input} type="file" accept="image/jpeg,image/png,.jpg,.jpeg,.png" className="hidden"
        onChange={(e) => { void onFile(e.target.files?.[0]); e.target.value = ""; }} />
      <button className="btn btn-primary mt-3" onClick={() => input.current?.click()}>Screenshot chuno</button>

      {report && (
        <div className="text-sm mt-4">
          <div>
            <b>{report.name}</b> · {report.r.format.toUpperCase()}
            {report.r.width ? ` · ${report.r.width}×${report.r.height}` : ""}
            {` · ${Math.round(report.r.sizeBytes / 1024)} KB`}
            {report.r.software.length > 0 && <> · editing tool: <b>{report.r.software.join(", ")}</b></>}
          </div>
          <div className="mt-2 font-bold" style={{
            color: combined >= 60 ? "#ef4444" : combined >= 30 ? "#f59e0b" : "#22c55e",
          }}>
            {combinedVerdict} ({combined}/100)
          </div>
          <ul className="mt-2 space-y-1.5">
            {report.r.flags.map((f, i) => <li key={i}>• {f.evidence}</li>)}
          </ul>
          {report.r.textEntries.length > 0 && (
            <ul className="muted text-xs mt-2 space-y-0.5">
              {report.r.textEntries.map((e, i) => <li key={i}>{e.key}: {e.value}</li>)}
            </ul>
          )}
          <div className="font-semibold mt-4 mb-2">Khud tasdeek karo — jo problem mile, tick karo:</div>
          <ul className="space-y-2">
            {SCREENSHOT_CHECKLIST.map((item) => (
              <li key={item.id}>
                <label className="flex gap-2.5 items-start cursor-pointer">
                  <input type="checkbox" className="mt-1 shrink-0" checked={problems.has(item.id)}
                    onChange={() => {
                      const next = new Set(problems);
                      if (next.has(item.id)) next.delete(item.id); else next.add(item.id);
                      setProblems(next);
                    }} />
                  <span>{item.label}</span>
                </label>
              </li>
            ))}
          </ul>
          <p className="muted text-xs mt-3">{report.r.limits}</p>
        </div>
      )}
    </div>
  );
}

/* ================= Call Scam Shield ================= */

const UNKNOWN_NUMBER_CHECKLIST = [
  "Number par turant bharosa mat karo — caller ID nakli (spoof) ho sakti hai, bank/police ka number bhi dikh sakta hai.",
  "Call kaatkar official number (card ke peeche / official website) par khud call karo.",
  "'9 dabao / officer se baat karo' wala IVR aaye to kaat do — TRAI/bank aise call nahi karte.",
  "OTP/PIN/CVV, Aadhaar, screen-share — call par kabhi nahi, chahe koi bhi ho.",
  "Shak wala number Chakshu (sancharsaathi.gov.in) par report karo; paise ka mamla ho to 1930.",
];

export function CallShieldCard({ log, record, goGuides }: {
  log: Log; record: RecordCheck; goGuides: () => void;
}) {
  const [script, setScript] = useState("");
  const [result, setResult] = useState<RiskAssessment | null>(null);
  return (
    <div className="glass p-5 mt-4">
      <div className="font-semibold">📞 Call Scam Shield</div>
      <p className="muted text-sm mt-1">
        Caller jo keh raha hai / keh gaya, wo yahan likho ya paste karo — digital arrest, courier, TRAI/SIM,
        bank officer wale pattern check honge. <b>Sach ye hai:</b> koi app tumhari call sun ya rok (intercept) nahi sakta
        yahan — ye check tumhare likhe shabdo par hai.
      </p>
      <textarea className="input mt-3" rows={4}
        placeholder="Jaise: Main CBI officer bol raha hoon, aapke naam par parcel me drugs mile hain, video call par raho…"
        value={script} onChange={(e) => setScript(e.target.value)} />
      <div className="flex gap-2 mt-3 flex-wrap">
        <button className="btn btn-primary" onClick={() => {
          if (!script.trim()) return;
          const r = checkCallScript(script);
          setResult(r);
          record("call-check", "Call script check", r);
          log(`Call script check: ${r.verdict} (${r.score}/100)`);
        }}>Check karo</button>
        <a className="btn btn-ghost" href="tel:1930">📞 1930</a>
        <button className="btn btn-ghost" onClick={goGuides}>🧭 Live guide kholo</button>
      </div>
      {result && <RiskCard r={result} />}
      <div className="glass p-4 mt-4">
        <div className="font-semibold text-sm">☎️ Call chal rahi hai to abhi ye karo</div>
        <ol className="text-sm mt-2 space-y-1.5">
          <li><b>1.</b> Kuch mat batao, OTP/PIN bilkul nahi. 'Sochkar batata hoon' kehkar <b>call kaato</b>.</li>
          <li><b>2.</b> Ghar wale ko batao — akela rakhna hi unki chaal hai.</li>
          <li><b>3.</b> Official number par khud call karke verify karo, ya seedha 1930.</li>
        </ol>
        <div className="font-semibold text-sm mt-4">Anjaan number checklist</div>
        <ul className="text-sm mt-2 space-y-1.5">
          {UNKNOWN_NUMBER_CHECKLIST.map((s, i) => <li key={i}>• {s}</li>)}
        </ul>
      </div>
    </div>
  );
}

/* ================= USB auto-scan ================= */

export function UsbCard({ log }: { log: Log }) {
  const [config, setConfig] = useLocal<UsbScanConfig>("suraksha.usb.config", DEFAULT_USB_CONFIG);
  const [os, setOs] = useLocal<OsKind>("suraksha.usb.os", "windows");
  const [autorunText, setAutorunText] = useState("");
  const [autorun, setAutorun] = useState<AutorunReport | null>(null);
  const [testPath, setTestPath] = useState("");

  const toggle = (key: keyof UsbScanConfig, label: string) => (
    <label className="flex gap-2.5 items-start cursor-pointer text-sm">
      <input type="checkbox" className="mt-1 shrink-0" checked={config[key]}
        onChange={() => {
          const next = { ...config, [key]: !config[key] };
          setConfig(next);
          log(`USB config: ${key} ${next[key] ? "ON" : "OFF"}`);
        }} />
      <span>{label}</span>
    </label>
  );

  return (
    <div className="glass p-5 mt-4">
      <div className="font-semibold">🔌 USB auto-scan</div>
      <p className="muted text-sm mt-1">
        Pen-drive lagte hi scan — ye kaam <b>desktop app (core service)</b> ka hai, kyunki browser USB lagna
        detect hi nahi kar sakta. Yahan tum apni pasand set kar sakte ho aur kisi drive ke
        <code> autorun.inf </code> ka text paste karke abhi check kar sakte ho.
      </p>
      <div className="space-y-2 mt-3">
        {toggle("scanOnInsert", "USB lagte hi scan karo (desktop app chalu hona chahiye)")}
        {toggle("askFirst", "Scan se pehle poochho (band rakho to chup-chaap scan, sirf khatra mile to alert)")}
        {toggle("checkAutorun", "autorun.inf check karke drive kholne se pehle chetaavni do")}
      </div>
      <div className="flex gap-2 mt-4 flex-wrap items-center">
        <span className="text-sm muted">Tumhara system:</span>
        {(["windows", "linux", "macos"] as OsKind[]).map((o) => (
          <button key={o} className={`btn ${os === o ? "btn-primary" : "btn-ghost"}`} onClick={() => setOs(o)}>
            {o === "windows" ? "Windows" : o === "linux" ? "Linux" : "macOS"}
          </button>
        ))}
      </div>
      <p className="text-sm mt-2">
        Removable drive yahan dikhti hai: <b>{removablePathCandidates(os).join("  ·  ")}</b>
      </p>
      <div className="flex gap-2 mt-2 flex-wrap">
        <input className="input flex-1 min-w-[200px]" placeholder="Path check karo, jaise E:\\ ya /media/user/USB"
          value={testPath} onChange={(e) => setTestPath(e.target.value)} />
        {testPath && (
          <span className="text-sm self-center">
            {isRemovablePath(testPath, os) ? "✅ Ye removable drive ka path lagta hai" : "⚪ Ye removable drive ka path nahi lagta"}
          </span>
        )}
      </div>
      <textarea className="input mt-3" rows={4}
        placeholder={"autorun.inf ka text paste karo, jaise:\n[autorun]\nopen=setup.exe"}
        value={autorunText} onChange={(e) => setAutorunText(e.target.value)} />
      <button className="btn btn-primary mt-3" onClick={() => {
        if (!autorunText.trim()) return;
        const r = parseAutorunInf(autorunText);
        setAutorun(r);
        log(`autorun.inf check: ${r.verdict} (${r.score}/100)`);
      }}>autorun.inf check karo</button>
      {autorun && (
        <div className="text-sm mt-3">
          <div className="font-bold" style={{
            color: autorun.verdict === "Dangerous" ? "#ef4444" : autorun.verdict === "Suspicious" ? "#f59e0b" : "#22c55e",
          }}>
            {autorun.verdict === "Dangerous" ? "🔴 Khatra" : autorun.verdict === "Suspicious" ? "🟡 Shak hai" : "🟢 Theek lag raha hai"}
            {` (${autorun.score}/100)`}
          </div>
          <ul className="mt-2 space-y-1.5">
            {autorun.risks.length
              ? autorun.risks.map((x, i) => <li key={i}>• {x}</li>)
              : <li>• autorun section nahi mila — phir bhi USB scan karke hi kholo.</li>}
          </ul>
        </div>
      )}
      <ul className="muted text-sm mt-4 space-y-1.5">
        {USB_GUIDE.map((s, i) => <li key={i}>• {s}</li>)}
      </ul>
    </div>
  );
}

/* ================= Wi-Fi Guard ================= */

const WIFI_OPTIONS: { value: string; label: string }[] = [
  { value: "Open|None", label: "Open (koi password nahi)" },
  { value: "Open|WEP", label: "WEP" },
  { value: "WPA-Personal|TKIP", label: "WPA (purana)" },
  { value: "WPA2-Personal|CCMP", label: "WPA2" },
  { value: "WPA3-Personal|CCMP", label: "WPA3" },
  { value: "WPA2 WPA3|CCMP", label: "WPA2/WPA3 dono" },
  { value: "unknown|", label: "Pata nahi" },
];

export function WifiCard({ isTauri }: { isTauri: boolean }) {
  const [choice, setChoice] = useLocal("suraksha.wifi.choice", "WPA2-Personal|CCMP");
  const [auth, encryption] = choice.split("|");
  const cls: WifiClass = auth === "unknown" ? "unknown" : classifyWifi(auth, encryption);
  const advice = wifiAdvice(cls);
  const color = advice.level === "danger" ? "#ef4444" : advice.level === "warn" ? "#f59e0b"
    : advice.level === "ok" ? "#22c55e" : "var(--muted)";

  return (
    <div className="glass p-5 mt-4">
      <div className="font-semibold">📶 Wi-Fi Guard</div>
      <p className="muted text-sm mt-1">
        {isTauri
          ? "Desktop core OS se asal network padh sakta hai (Windows: netsh, Linux: nmcli). Yahan tum khud bhi chuno to turant verdict milega."
          : "Browser tab tumhara current Wi-Fi nahi padh sakta — ye browser ki rok hai, hum nakli 'connected network safe hai' nahi dikhate. Phone/PC ki Wi-Fi settings me security type dekho aur yahan chuno."}
      </p>
      <select className="input mt-3" value={choice} onChange={(e) => setChoice(e.target.value)} aria-label="Wi-Fi security type">
        {WIFI_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
      <div className="mt-3">
        <div className="font-bold" style={{ color }}>{advice.label}</div>
        <p className="text-sm mt-1">{advice.hinglish}</p>
        <ul className="text-sm mt-2 space-y-1">
          {advice.actions.map((a, i) => <li key={i}>• {a}</li>)}
        </ul>
      </div>
      <div className="font-semibold mt-5 mb-2">Public Wi-Fi checklist</div>
      <Checklist storageKey="suraksha.wifi.checklist" items={PUBLIC_WIFI_CHECKLIST} />
      <div className="font-semibold mt-5 mb-2">DNS suraksha</div>
      <ul className="muted text-sm space-y-1.5">
        {DNS_GUIDANCE.map((s, i) => <li key={i}>• {s}</li>)}
      </ul>
    </div>
  );
}
