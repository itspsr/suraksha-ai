import { useMemo, useState } from "react";
import {
  askAssistant, assessInvestmentOffer, checkCourierScam, checkFakeApp, checkScamNumber,
  getDailyScamAlert, SCAM_SIMULATOR_SCENARIOS, scoreSimulator, speakHindi, unmaskQrPayload, verifyUpiId,
} from "./lib/features-scam-ai";

/** v0.4.0 Top-50 web/app tools (features 1,2,4,5,8,9,10,32,35,36 wired here;
 *  full status map in FEATURES.md). All on-device rules, no server. */
export default function Tools50({ log }: { log: (m: string) => void }) {
  const [input, setInput] = useState("");
  const [out, setOut] = useState("");
  const [answers, setAnswers] = useState<number[]>([]);
  const alert = useMemo(() => getDailyScamAlert(), []);
  const show = (title: string, value: unknown) => {
    setOut(`${title}\n${JSON.stringify(value, null, 2)}`);
    log(`Top-50 tool: ${title}`);
  };
  const btn = "btn btn-ghost";
  return (
    <>
      <h1 className="text-2xl font-extrabold">🧰 Top-50 Tools (v0.4.0)</h1>
      <p className="muted mt-1">Aaj ka scam alert: <b>{alert.title}</b> — {alert.tip}</p>
      <div className="glass p-5 mt-4">
        <input className="input" placeholder="Number / app naam / UPI ID / QR payload / sawaal…" value={input} onChange={(e) => setInput(e.target.value)} />
        <div className="flex flex-wrap gap-2 mt-3">
          <button className={btn} onClick={() => show("Scam number check", checkScamNumber(input))}>📞 Number check</button>
          <button className={btn} onClick={() => show("Fake app check", checkFakeApp({ name: input }))}>📱 Fake app</button>
          <button className={btn} onClick={() => show("Courier scam check", checkCourierScam(input))}>📦 Courier scam</button>
          <button className={btn} onClick={() => show("UPI ID verify", verifyUpiId(input))}>💸 UPI ID</button>
          <button className={btn} onClick={() => show("QR unmask", unmaskQrPayload(input))}>🔳 QR unmask</button>
          <button className={btn} onClick={() => show("Investment calculator (₹10,000 → ₹20,000 / 30 din)", assessInvestmentOffer({ amountInr: 10000, promisedTotalInr: 20000, days: 30, guaranteed: true }))}>📈 Investment scam %</button>
          <button className={btn} onClick={() => show("Hinglish assistant (rules, LLM nahi)", askAssistant(input))}>🤖 Assistant se poochho</button>
          <button className={btn} onClick={() => show("Hindi voice", speakHindi(alert.title + ". " + alert.tip))}>🔊 Hindi me suno</button>
        </div>
        {out && <pre className="mt-4 text-xs whitespace-pre-wrap" style={{ maxHeight: 320, overflow: "auto" }}>{out}</pre>}
      </div>
      <div className="glass p-5 mt-4">
        <div className="font-semibold">🎮 Scam Practice Simulator — {SCAM_SIMULATOR_SCENARIOS.length} scenes</div>
        {answers.length < SCAM_SIMULATOR_SCENARIOS.length ? (
          <>
            <p className="mt-2 text-sm">{SCAM_SIMULATOR_SCENARIOS[answers.length].message}</p>
            <div className="flex flex-wrap gap-2 mt-3">
              {SCAM_SIMULATOR_SCENARIOS[answers.length].options.map((o, i) => (
                <button key={i} className={btn} onClick={() => setAnswers([...answers, i])}>{o}</button>
              ))}
            </div>
            <p className="muted text-xs mt-2">Scene {answers.length + 1}/{SCAM_SIMULATOR_SCENARIOS.length}</p>
          </>
        ) : (
          <>
            <p className="mt-2">Score: <b>{scoreSimulator(answers).correct}/{scoreSimulator(answers).total}</b> — {scoreSimulator(answers).grade}</p>
            <button className={`${btn} mt-3`} onClick={() => setAnswers([])}>Phir se khelo</button>
          </>
        )}
      </div>
      <p className="muted text-sm mt-4">Baaki Top-50 features (scan/network Rust modules, family sync, dukaan mode, Pro license, packaging) desktop app + docs me hain — poora status map repo ke <b>FEATURES.md</b> me hai. Jo guide/companion hai, waisa hi label hai.</p>
    </>
  );
}
