import { useRef, useState } from "react";
import { Trash2 } from "lucide-react";
import {
  addMember, alertText, codeWordMarker, familyScore, inviteText,
  memberStatus, recordFamilyCheck, removeMember, MEMBER_STATUS_LABEL,
  MAX_FAMILY_MEMBERS, type CodeWordMarker, type FamilyMember,
} from "../lib/family";
import { checkScamText, type RiskAssessment } from "../lib/risk";
import {
  checkPasswordBreach, decryptVault, encryptVault, generatePassword,
  VAULT_STORAGE_KEY, type BreachResult, type VaultBlob, type VaultEntry,
} from "../lib/vault";
import { RiskCard, shareOrCopy, useLocal } from "./shared";

type Log = (m: string) => void;
type RecordCheck = (kind: string, label: string, r: RiskAssessment) => void;

/* ================= Family Shield ================= */

export function FamilyScreen({
  members, setMembers, log, record,
}: {
  members: FamilyMember[];
  setMembers: (m: FamilyMember[]) => void;
  log: Log;
  record: RecordCheck;
}) {
  const [name, setName] = useState("");
  const [relation, setRelation] = useState("");
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const [codeWord, setCodeWord] = useLocal<CodeWordMarker>("suraksha.family.codeword", { set: false });
  const [cw1, setCw1] = useState("");
  const [cw2, setCw2] = useState("");
  const [checkFor, setCheckFor] = useState("");
  const [checkText, setCheckText] = useState("");
  const [checkResult, setCheckResult] = useState<RiskAssessment | null>(null);

  const score = familyScore(members, codeWord);
  const selected = members.find((m) => m.id === checkFor) ?? members[0];

  const add = () => {
    const res = addMember(members, name, relation);
    if (res.error) { setError(res.error); return; }
    setMembers(res.members);
    setName(""); setRelation(""); setError("");
    log(`Family Shield me member joda: ${name.trim()}`);
  };

  const runMemberCheck = () => {
    if (!selected || !checkText.trim()) return;
    const r = checkScamText(checkText);
    setCheckResult(r);
    setMembers(recordFamilyCheck(members, selected.id, {
      at: new Date().toISOString(), kind: "message-check", score: r.score, verdict: r.verdict,
    }));
    record("family-check", `Family check (${selected.name})`, r);
  };

  const setupCodeWord = () => {
    if (cw1.trim().length < 3) { setMsg("Code-word kam se kam 3 akshar ka rakho."); return; }
    if (cw1 !== cw2) { setMsg("Dono baar code-word ek jaisa nahi hai — phir se likho."); return; }
    // The word itself is discarded here; only the marker is stored.
    setCodeWord(codeWordMarker());
    setCw1(""); setCw2("");
    setMsg("✅ Code-word set ho gaya. Dhyaan do: app ne shabd save NAHI kiya hai — sirf 'set hai' ye note hai. Shabd ghar walo ko aamne-saamne batao, message me mat bhejo.");
    log("Family code-word set kiya gaya (shabd save nahi hua, sirf marker).");
  };

  return (
    <>
      <h1 className="text-2xl font-extrabold">👨‍👩‍👧 Family Shield</h1>
      <p className="muted mt-1">
        Ghar ke {MAX_FAMILY_MEMBERS} logo tak ka safety circle — <b>local-first</b>: sab jaankari isi device par hai,
        kisi ke phone ki monitoring nahi hoti. Check tabhi dikhega jab wo yahan (ya unke liye yahan) chalaya jaye.
        Server sync (sabke phone se live status) <b>Pro roadmap</b> me hai, abhi nahi hai — hum jhootha dawa nahi karte.
      </p>

      <div className="glass p-5 mt-4">
        <div className="flex items-center gap-4 flex-wrap">
          <div className="text-4xl font-extrabold" style={{ color: score.score === null ? "var(--muted)" : score.score >= 70 ? "#22c55e" : score.score >= 40 ? "#f59e0b" : "#ef4444" }}>
            {score.score === null ? "—" : score.score}<span className="text-base muted">/100</span>
          </div>
          <div className="flex-1 min-w-[220px]">
            <div className="font-bold">Family safety score</div>
            <div className="muted text-sm">
              {score.score === null
                ? "Abhi koi member nahi hai — score banane ke liye asal data chahiye, nakli number nahi dikhate."
                : score.formula}
            </div>
          </div>
        </div>
        {score.parts.length > 0 && (
          <ul className="text-sm mt-3 space-y-1">
            {score.parts.map((p) => (
              <li key={p.label} className="flex justify-between gap-3">
                <span>• {p.label}</span><b>{p.points}/{p.max}</b>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="glass p-5 mt-4">
        <div className="font-semibold">Member jodo ({members.length}/{MAX_FAMILY_MEMBERS})</div>
        <div className="flex gap-2 mt-3 flex-wrap">
          <input className="input flex-1 min-w-[160px]" placeholder="Naam, jaise Mummy" value={name}
            onChange={(e) => setName(e.target.value)} />
          <input className="input flex-1 min-w-[140px]" placeholder="Rishta (optional)" value={relation}
            onChange={(e) => setRelation(e.target.value)} />
          <button className="btn btn-primary" onClick={add}>Jodo</button>
        </div>
        {error && <p className="text-sm mt-2" style={{ color: "#ef4444" }}>{error}</p>}
        <div className="mt-4 space-y-3">
          {members.length === 0 && <p className="muted text-sm">Abhi koi member nahi. Mummy-papa ko jodo, unke shak wale message yahan check karo.</p>}
          {members.map((m) => (
            <div key={m.id} className="glass p-4">
              <div className="flex items-center gap-3 flex-wrap">
                <div className="flex-1 min-w-[180px]">
                  <b>{m.name}</b>{m.relation ? <span className="muted"> · {m.relation}</span> : null}
                  <div className="text-sm">{MEMBER_STATUS_LABEL[memberStatus(m)]}</div>
                </div>
                <button className="btn btn-ghost" onClick={async () => setMsg(await shareOrCopy(inviteText(m.name), "SurakshaAI checker"))}>
                  Checker link bhejo
                </button>
                {m.checks[0] && m.checks[0].verdict !== "Safe" && (
                  <button className="btn btn-ghost" onClick={async () =>
                    setMsg(await shareOrCopy(alertText(m.name, m.checks[0].verdict, m.checks[0].score), "Family alert"))}>
                    ⚠️ Alert bhejo
                  </button>
                )}
                <button className="btn btn-ghost" aria-label={`${m.name} hatao`} onClick={() => {
                  setMembers(removeMember(members, m.id));
                  log(`Family Shield se member hataya: ${m.name}`);
                }}><Trash2 size={15} /></button>
              </div>
              {m.checks.length > 0 && (
                <ul className="text-xs muted mt-2 space-y-0.5">
                  {m.checks.slice(0, 5).map((c, i) => (
                    <li key={i}>{new Date(c.at).toLocaleString("en-IN")} · {c.kind} · {c.verdict} ({c.score}/100)</li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
        {msg && <p className="text-sm mt-3">{msg}</p>}
      </div>

      {members.length > 0 && (
        <div className="glass p-5 mt-4">
          <div className="font-semibold">💬 Member ke liye message check karo</div>
          <p className="muted text-sm mt-1">
            Mummy-papa ko aaya shak wala SMS/WhatsApp yahan paste karo — result unke naam ke saath history me jud jayega.
            Note: WhatsApp/SMS app khud padh nahi sakta (iOS/Android sandbox rokta hai) — paste karna hi asal tareeka hai.
          </p>
          <select className="input mt-3" value={selected?.id ?? ""} onChange={(e) => setCheckFor(e.target.value)} aria-label="Member">
            {members.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
          <textarea className="input mt-2" rows={4} placeholder="Shak wala message yahan paste karo…"
            value={checkText} onChange={(e) => setCheckText(e.target.value)} />
          <button className="btn btn-primary mt-3" onClick={runMemberCheck}>Check karo</button>
          {checkResult && <RiskCard r={checkResult} />}
        </div>
      )}

      <div className="glass p-5 mt-4">
        <div className="font-semibold">🤫 Secret code-word (voice-clone call se bachav)</div>
        <p className="muted text-sm mt-1">
          Ek gupt shabd tay karo jo sirf ghar wale jaanein. 'Beta' ki awaaz me emergency call aaye to pehle code-word poochho —
          AI awaaz ki nakal kar sakta hai, code-word nahi jaanta.
          {codeWord.set
            ? ` ✅ Code-word set hai (${codeWord.setAt ? new Date(codeWord.setAt).toLocaleDateString("en-IN") : ""} se). App shabd nahi jaanta — bhool gaye to naya tay karke yahan phir set kar do.`
            : " Abhi set nahi hai."}
        </p>
        <div className="flex gap-2 mt-3 flex-wrap">
          <input className="input flex-1 min-w-[160px]" type="password" placeholder="Code-word likho" value={cw1}
            onChange={(e) => setCw1(e.target.value)} autoComplete="off" />
          <input className="input flex-1 min-w-[160px]" type="password" placeholder="Phir se wahi likho" value={cw2}
            onChange={(e) => setCw2(e.target.value)} autoComplete="off" />
          <button className="btn btn-primary" onClick={setupCodeWord}>Set karo</button>
        </div>
        <p className="muted text-xs mt-2">Shabd save nahi hota — sirf {"{set: true, setAt}"} note hota hai. Isliye app use dikha ya verify nahi kar sakta.</p>
      </div>
    </>
  );
}

/* ================= Password Vault ================= */

export function VaultScreen({ log }: { log: Log }) {
  const [blob, setBlob] = useLocal<VaultBlob | null>(VAULT_STORAGE_KEY, null);
  const [entries, setEntries] = useState<VaultEntry[] | null>(null); // null = locked
  const masterRef = useRef("");
  const [master, setMaster] = useState("");
  const [master2, setMaster2] = useState("");
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const [form, setForm] = useState({ site: "", username: "", password: "", notes: "" });
  const [genLength, setGenLength] = useState(16);
  const [shown, setShown] = useState<Set<string>>(new Set());
  const [breach, setBreach] = useState<Record<string, BreachResult | "checking">>({});
  const [confirmWipe, setConfirmWipe] = useState(false);
  const [standalonePw, setStandalonePw] = useState("");
  const [standaloneBreach, setStandaloneBreach] = useState<BreachResult | "checking" | null>(null);

  const persist = async (next: VaultEntry[]) => {
    const nextBlob = await encryptVault(masterRef.current, next, blob?.iterations, blob ?? undefined);
    setBlob(nextBlob);
    setEntries(next);
  };

  const create = async () => {
    setError("");
    if (master !== master2) { setError("Dono baar master password ek jaisa nahi hai."); return; }
    try {
      const newBlob = await encryptVault(master, []);
      masterRef.current = master;
      setBlob(newBlob);
      setEntries([]);
      setMaster(""); setMaster2("");
      log("Password vault banaya gaya (encrypted, local).");
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
  };

  const unlock = async () => {
    if (!blob) return;
    setError("");
    try {
      const unlocked = await decryptVault(blob, master);
      masterRef.current = master;
      setEntries(unlocked);
      setMaster("");
      log("Password vault unlock hua.");
    } catch (e) { setError(String(e instanceof Error ? e.message : e)); }
  };

  const lock = () => {
    masterRef.current = "";
    setEntries(null);
    setShown(new Set());
    setBreach({});
    log("Password vault lock kiya gaya.");
  };

  const addEntry = async () => {
    if (!entries || !form.site.trim() || !form.password) {
      setError("Site/app ka naam aur password zaruri hai.");
      return;
    }
    setError("");
    const entry: VaultEntry = {
      id: `v-${Date.now()}`, site: form.site.trim(), username: form.username.trim(),
      password: form.password, notes: form.notes.trim() || undefined,
      updatedAt: new Date().toISOString(),
    };
    await persist([entry, ...entries]);
    setForm({ site: "", username: "", password: "", notes: "" });
    log(`Vault me entry jodi: ${entry.site}`);
  };

  const breachLine = (r: BreachResult | "checking") =>
    r === "checking" ? "Check ho raha hai…"
    : r.status === "found" ? `🔴 Ye password ${r.count.toLocaleString("en-IN")} baar data-leak me mila hai — turant badlo!`
    : r.status === "not-found" ? "🟢 Ye password known leaks me nahi mila (iska matlab pakka surakshit hai, ye nahi — mazboot + alag password rakho)."
    : `⚠️ ${r.message}`;

  return (
    <>
      <h1 className="text-2xl font-extrabold">🔐 Password Vault</h1>
      <p className="muted mt-1">
        Passwords isi device par <b>AES-GCM encryption</b> me save hote hain (master password se PBKDF2, 2,10,000 rounds).
        Plaintext kabhi save nahi hota, kuch server par nahi jata. <b>Master password bhool gaye to vault wapas nahi khulega</b> —
        ye asal encryption ka sach hai, koi backdoor nahi hai.
      </p>

      {entries === null && !blob && (
        <div className="glass p-5 mt-4">
          <div className="font-semibold">Naya vault banao</div>
          <p className="muted text-sm mt-1">Master password kam se kam 10 characters — lamba wala rakho, jaise 4 shabdo ki line. Kahin likhkar surakshit jagah rakho.</p>
          <input className="input mt-3" type="password" placeholder="Master password" value={master}
            onChange={(e) => setMaster(e.target.value)} autoComplete="new-password" />
          <input className="input mt-2" type="password" placeholder="Phir se wahi master password" value={master2}
            onChange={(e) => setMaster2(e.target.value)} autoComplete="new-password" />
          <button className="btn btn-primary mt-3" onClick={create}>Vault banao</button>
        </div>
      )}

      {entries === null && blob && (
        <div className="glass p-5 mt-4">
          <div className="font-semibold">🔒 Vault band hai</div>
          <p className="muted text-sm mt-1">Master password dalo. Galat password par vault nahi khulega.</p>
          <input className="input mt-3" type="password" placeholder="Master password" value={master}
            onChange={(e) => setMaster(e.target.value)} autoComplete="current-password"
            onKeyDown={(e) => { if (e.key === "Enter") void unlock(); }} />
          <div className="flex gap-2 mt-3 flex-wrap">
            <button className="btn btn-primary" onClick={unlock}>Unlock karo</button>
            {!confirmWipe
              ? <button className="btn btn-ghost" onClick={() => setConfirmWipe(true)}>Vault hamesha ke liye mitao</button>
              : <button className="btn btn-ghost" style={{ color: "#ef4444" }} onClick={() => {
                  setBlob(null); setConfirmWipe(false); setError("");
                  log("Password vault mitaya gaya (user ke confirm karne par).");
                }}>Pakka? Saari entries chali jayengi — haan, mitao</button>}
          </div>
        </div>
      )}
      {error && <p className="text-sm mt-3" style={{ color: "#ef4444" }}>{error}</p>}

      {entries !== null && (
        <>
          <div className="glass p-5 mt-4">
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div className="font-semibold">🔓 Vault khula hai · {entries.length} entries</div>
              <button className="btn btn-ghost" onClick={lock}>Lock karo</button>
            </div>
            <div className="grid sm:grid-cols-2 gap-2 mt-3">
              <input className="input" placeholder="Site/app, jaise Gmail" value={form.site}
                onChange={(e) => setForm({ ...form, site: e.target.value })} />
              <input className="input" placeholder="Username/email" value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })} />
              <input className="input" placeholder="Password" value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="off" />
              <input className="input" placeholder="Note (optional)" value={form.notes}
                onChange={(e) => setForm({ ...form, notes: e.target.value })} />
            </div>
            <div className="flex gap-2 mt-3 flex-wrap items-center">
              <button className="btn btn-primary" onClick={addEntry}>Entry jodo</button>
              <label className="text-sm muted">Generator lambai
                <input className="input" style={{ width: 72, display: "inline-block", marginLeft: 6 }} type="number"
                  min={8} max={64} value={genLength}
                  onChange={(e) => setGenLength(Math.min(64, Math.max(8, Number(e.target.value) || 16)))} />
              </label>
              <button className="btn btn-ghost" onClick={() => setForm({ ...form, password: generatePassword({ length: genLength }) })}>
                🎲 Mazboot password banao
              </button>
            </div>
            {msg && <p className="text-sm mt-2">{msg}</p>}
          </div>

          <div className="mt-4 space-y-2">
            {entries.length === 0 && <p className="muted text-sm">Abhi koi entry nahi. Pehla password upar se jodo.</p>}
            {entries.map((e) => (
              <div key={e.id} className="glass p-4">
                <div className="flex items-center gap-3 flex-wrap">
                  <div className="flex-1 min-w-[180px]">
                    <b>{e.site}</b>{e.username ? <span className="muted"> · {e.username}</span> : null}
                    <div className="text-sm" style={{ fontFamily: "ui-monospace, monospace" }}>
                      {shown.has(e.id) ? e.password : "••••••••••"}
                    </div>
                    {e.notes && <div className="muted text-xs">{e.notes}</div>}
                  </div>
                  <button className="btn btn-ghost" onClick={() => {
                    const next = new Set(shown);
                    if (next.has(e.id)) next.delete(e.id); else next.add(e.id);
                    setShown(next);
                  }}>{shown.has(e.id) ? "Chhupao" : "Dikhao"}</button>
                  <button className="btn btn-ghost" onClick={async () => {
                    try { await navigator.clipboard.writeText(e.password); setMsg(`${e.site} ka password copy ho gaya.`); }
                    catch { setMsg("Copy nahi ho paya."); }
                  }}>Copy</button>
                  <button className="btn btn-ghost" onClick={async () => {
                    setBreach({ ...breach, [e.id]: "checking" });
                    const r = await checkPasswordBreach(e.password);
                    setBreach((b) => ({ ...b, [e.id]: r }));
                  }}>Leak check</button>
                  <button className="btn btn-ghost" aria-label={`${e.site} hatao`} onClick={async () => {
                    await persist(entries.filter((x) => x.id !== e.id));
                    log(`Vault entry hatayi: ${e.site}`);
                  }}><Trash2 size={15} /></button>
                </div>
                {breach[e.id] && <p className="text-sm mt-2">{breachLine(breach[e.id])}</p>}
              </div>
            ))}
          </div>
        </>
      )}

      <div className="glass p-5 mt-4">
        <div className="font-semibold">🕵️ Password leak check (bina vault ke bhi)</div>
        <p className="muted text-sm mt-1">
          Have I Been Pwned se check hota hai <b>k-anonymity</b> tareeke se: password ya uska pura hash kahin nahi jata —
          sirf hash ke pehle 5 akshar jate hain, milan yahi device par hota hai. Internet chahiye; offline ho to check nahi hoga aur hum waisa hi batayenge.
        </p>
        <div className="flex gap-2 mt-3 flex-wrap">
          <input className="input flex-1 min-w-[200px]" type="password" placeholder="Password likho…"
            value={standalonePw} onChange={(e) => setStandalonePw(e.target.value)} autoComplete="off" />
          <button className="btn btn-primary" onClick={async () => {
            setStandaloneBreach("checking");
            setStandaloneBreach(await checkPasswordBreach(standalonePw));
          }}>Leak check karo</button>
        </div>
        {standaloneBreach && <p className="text-sm mt-2">{breachLine(standaloneBreach)}</p>}
      </div>
    </>
  );
}
