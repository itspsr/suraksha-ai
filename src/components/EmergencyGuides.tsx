import { useState } from "react";
import {
  BANK_FREEZE_CHECKLIST, complaintDraft, EMERGENCY_LINKS, type ComplaintFields,
} from "../lib/emergency";
import {
  PERMISSION_CHECKLIST, PERMISSION_GUIDES, PERMISSION_HONEST_NOTE, SCAM_GUIDES,
} from "../lib/guides";
import { Checklist, shareOrCopy, useLocal } from "./shared";

type Log = (m: string) => void;

/* ================= Emergency Mode ================= */

export function EmergencyScreen({ log }: { log: Log }) {
  const [fields, setFields] = useState<ComplaintFields>({
    name: "", phone: "", fraudType: "Digital arrest / bank fraud call",
    amount: "", dateTime: "", bank: "", utr: "", fraudsterDetail: "",
    description: "", language: "hinglish",
  });
  const [draft, setDraft] = useState("");
  const [missing, setMissing] = useState<string[]>([]);
  const [msg, setMsg] = useState("");
  const set = (k: keyof ComplaintFields, v: string) => setFields({ ...fields, [k]: v });

  const generate = () => {
    const r = complaintDraft(fields);
    setDraft(r.text);
    setMissing(r.missing);
    log("Emergency complaint draft banaya gaya (on-device).");
  };

  return (
    <>
      <h1 className="text-2xl font-extrabold">🆘 Emergency Mode</h1>
      <p className="muted mt-1">
        Paise gaye hain ya call par thag hai? <b>Pehla ghanta sabse keemti hai</b> — jitni jaldi report, utna paisa rukne ka chance.
        Ghabrao mat, ek-ek step karo.
      </p>

      <a href="tel:1930" className="block text-center mt-4" style={{
        background: "linear-gradient(135deg,#dc2626,#991b1b)", color: "white",
        borderRadius: "1.1rem", padding: "1.4rem 1rem", fontWeight: 800, fontSize: "1.5rem",
        boxShadow: "0 12px 34px rgb(220 38 38 / 0.35)",
      }} onClick={() => log("Emergency: 1930 call button dabaya gaya.")}>
        📞 Abhi 1930 par call karo
        <span className="block text-sm font-medium" style={{ opacity: 0.9 }}>
          Cyber fraud helpline · muft · 24×7
        </span>
      </a>

      <div className="glass p-5 mt-4">
        <div className="font-semibold mb-2">✅ Bank freeze + report checklist</div>
        <Checklist storageKey="suraksha.emergency.todos" items={BANK_FREEZE_CHECKLIST} />
        <div className="flex gap-2 mt-4 flex-wrap">
          {EMERGENCY_LINKS.map((l) => (
            <a key={l.href} className="btn btn-ghost" href={l.href}
              {...(l.href.startsWith("http") ? { target: "_blank", rel: "noreferrer" } : {})}>
              {l.label}
            </a>
          ))}
        </div>
        <p className="muted text-xs mt-3">
          Chakshu (sancharsaathi.gov.in) shak wale number/SMS report karne ke liye hai; paise gaye hon to pehle 1930 + bank.
        </p>
      </div>

      <div className="glass p-5 mt-4">
        <div className="font-semibold">📝 Complaint draft banao</div>
        <p className="muted text-sm mt-1">
          Jaankari bharo, taiyaar shikayat yahi device par banegi — kuch kahin bheja nahi jata.
          Copy karke cybercrime.gov.in / bank ko do.
        </p>
        <div className="grid sm:grid-cols-2 gap-2 mt-3">
          <input className="input" placeholder="Apna naam" value={fields.name} onChange={(e) => set("name", e.target.value)} />
          <input className="input" placeholder="Mobile number (optional)" value={fields.phone} onChange={(e) => set("phone", e.target.value)} />
          <input className="input" placeholder="Fraud ka prakar" value={fields.fraudType} onChange={(e) => set("fraudType", e.target.value)} />
          <input className="input" placeholder="Rakam ₹ (agar gayi hai)" value={fields.amount} onChange={(e) => set("amount", e.target.value)} />
          <input className="input" placeholder="Tareekh aur samay, jaise 27 Dec 2026, 11:30 AM" value={fields.dateTime} onChange={(e) => set("dateTime", e.target.value)} />
          <input className="input" placeholder="Bank ka naam" value={fields.bank} onChange={(e) => set("bank", e.target.value)} />
          <input className="input" placeholder="UTR / transaction ID" value={fields.utr} onChange={(e) => set("utr", e.target.value)} />
          <input className="input" placeholder="Thag ka number / UPI ID / link" value={fields.fraudsterDetail} onChange={(e) => set("fraudsterDetail", e.target.value)} />
        </div>
        <textarea className="input mt-2" rows={3} placeholder="Kya hua tha, apne shabdo me…"
          value={fields.description} onChange={(e) => set("description", e.target.value)} />
        <div className="flex gap-2 mt-3 flex-wrap items-center">
          <select className="input" style={{ width: "auto" }} value={fields.language}
            onChange={(e) => set("language", e.target.value)} aria-label="Draft bhasha">
            <option value="hinglish">Hinglish draft</option>
            <option value="english">English draft</option>
          </select>
          <button className="btn btn-primary" onClick={generate}>Draft banao</button>
          {draft && (
            <button className="btn btn-ghost" onClick={async () => setMsg(await shareOrCopy(draft, "Cyber fraud complaint"))}>
              Copy / share karo
            </button>
          )}
        </div>
        {missing.length > 0 && (
          <p className="text-sm mt-2" style={{ color: "#f59e0b" }}>
            Ye jaankari abhi khali hai (draft me jagah chhodi gayi hai): {missing.join(", ")}
          </p>
        )}
        {msg && <p className="text-sm mt-2">{msg}</p>}
        {draft && <pre className="explain mt-3">{draft}</pre>}
      </div>
    </>
  );
}

/* ================= Live Guides + Permission Audit ================= */

const GUIDE_STEPS = ["Kya ho raha hai", "Abhi kya karo", "Kya mat karo", "Report kahan karein"] as const;

export function GuidesScreen({ log }: { log: Log }) {
  const [guideId, setGuideId] = useState(SCAM_GUIDES[0].id);
  const [step, setStep] = useState(0);
  const [os, setOs] = useLocal("suraksha.permission.os", "android");
  const guide = SCAM_GUIDES.find((g) => g.id === guideId) ?? SCAM_GUIDES[0];
  const perm = PERMISSION_GUIDES.find((p) => p.os === os) ?? PERMISSION_GUIDES[0];

  const pick = (id: string) => {
    setGuideId(id);
    setStep(0);
    log(`Live guide khola: ${SCAM_GUIDES.find((g) => g.id === id)?.title ?? id}`);
  };

  return (
    <>
      <h1 className="text-2xl font-extrabold">🧭 Live Scam Guides</h1>
      <p className="muted mt-1">
        Call/message chal raha hai? Jo ho raha hai wo chuno aur step-by-step chalo.
        Ye guides app ke andar hain — <b>internet ke bina bhi chalte hain</b>.
      </p>
      <div className="flex gap-2 mt-4 flex-wrap">
        {SCAM_GUIDES.map((g) => (
          <button key={g.id} className={`btn ${g.id === guideId ? "btn-primary" : "btn-ghost"}`} onClick={() => pick(g.id)}>
            {g.emoji} {g.title}
          </button>
        ))}
      </div>

      <div className="glass p-5 mt-4">
        <div className="flex gap-2 flex-wrap mb-4">
          {GUIDE_STEPS.map((s, i) => (
            <button key={s} className={`btn ${i === step ? "btn-primary" : "btn-ghost"}`} onClick={() => setStep(i)}>
              {i + 1}. {s}
            </button>
          ))}
        </div>
        {step === 0 && <p className="text-[15px] leading-relaxed">{guide.kyaHoRahaHai}</p>}
        {step === 1 && (
          <ol className="space-y-2 text-[15px]">
            {guide.abhiKyaKaro.map((s, i) => <li key={i}><b>{i + 1}.</b> {s}</li>)}
          </ol>
        )}
        {step === 2 && (
          <ul className="space-y-2 text-[15px]">
            {guide.kyaMatKaro.map((s, i) => <li key={i}>🚫 {s}</li>)}
          </ul>
        )}
        {step === 3 && (
          <div>
            <p className="text-[15px]">{guide.report}</p>
            <div className="flex gap-2 mt-3 flex-wrap">
              <a className="btn btn-primary" href="tel:1930">📞 1930 call karo</a>
              <a className="btn btn-ghost" href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">cybercrime.gov.in</a>
              <a className="btn btn-ghost" href="https://sancharsaathi.gov.in" target="_blank" rel="noreferrer">Chakshu report</a>
            </div>
          </div>
        )}
        <div className="flex gap-2 mt-5">
          <button className="btn btn-ghost" disabled={step === 0} onClick={() => setStep(step - 1)}>← Peeche</button>
          <button className="btn btn-primary" disabled={step === GUIDE_STEPS.length - 1} onClick={() => setStep(step + 1)}>
            Aage →
          </button>
        </div>
      </div>

      <div className="glass p-5 mt-4">
        <div className="font-semibold">📱 App permission audit (khud check karo, hum raasta batate hain)</div>
        <p className="muted text-sm mt-1">{PERMISSION_HONEST_NOTE}</p>
        <div className="flex gap-2 mt-3 flex-wrap">
          {PERMISSION_GUIDES.map((p) => (
            <button key={p.os} className={`btn ${p.os === os ? "btn-primary" : "btn-ghost"}`} onClick={() => setOs(p.os)}>
              {p.label}
            </button>
          ))}
        </div>
        <ul className="text-sm mt-3 space-y-1.5">
          {perm.locations.map((l) => (
            <li key={l.what}><b>{l.what}:</b> <span className="muted">{l.where}</span></li>
          ))}
        </ul>
        <div className="font-semibold mt-5 mb-2">Self-audit checklist</div>
        <Checklist storageKey="suraksha.permission.checklist" items={PERMISSION_CHECKLIST} />
      </div>
    </>
  );
}
