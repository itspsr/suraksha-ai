/**
 * Family Shield — local-first family safety circle (v0.3.0).
 *
 * Everything lives in this device's localStorage. There is NO server sync
 * in this version: members' phones are not monitored, and a check only
 * appears here when it is run (or recorded) on this device. Server sync
 * is a Pro roadmap item and is labelled as such in the UI.
 *
 * The secret code-word is NEVER stored — only { set: true, setAt } so the
 * app can show "code-word set hai" without being able to leak or verify it.
 */
import type { Verdict } from "./risk";

export const MAX_FAMILY_MEMBERS = 5;
export const CHECKER_LINK = "https://itspsr.github.io/suraksha-ai/#checker";

export interface FamilyCheck {
  at: string; // ISO timestamp
  kind: string; // e.g. "message-check"
  score: number; // Brain risk score 0..100
  verdict: Verdict;
}

export interface FamilyMember {
  id: string;
  name: string;
  relation?: string;
  addedAt: string;
  checks: FamilyCheck[]; // newest first, capped
}

export interface CodeWordMarker {
  set: boolean;
  setAt?: string;
}

const MAX_CHECKS_PER_MEMBER = 50;

export function addMember(
  members: FamilyMember[],
  name: string,
  relation?: string,
  now: Date = new Date(),
): { members: FamilyMember[]; error?: string } {
  const clean = name.trim();
  if (!clean) return { members, error: "Naam likho pehle." };
  if (members.length >= MAX_FAMILY_MEMBERS)
    return { members, error: `Family Shield me zyada se zyada ${MAX_FAMILY_MEMBERS} members ho sakte hain (local-first version).` };
  if (members.some((m) => m.name.toLowerCase() === clean.toLowerCase()))
    return { members, error: "Ye naam pehle se family list me hai." };
  const member: FamilyMember = {
    id: `fam-${now.getTime()}-${Math.random().toString(36).slice(2, 8)}`,
    name: clean,
    relation: relation?.trim() || undefined,
    addedAt: now.toISOString(),
    checks: [],
  };
  return { members: [...members, member] };
}

export function removeMember(members: FamilyMember[], id: string): FamilyMember[] {
  return members.filter((m) => m.id !== id);
}

/** Record a check that was actually run for this member on this device. */
export function recordFamilyCheck(
  members: FamilyMember[],
  memberId: string,
  check: FamilyCheck,
): FamilyMember[] {
  return members.map((m) =>
    m.id === memberId
      ? { ...m, checks: [check, ...m.checks].slice(0, MAX_CHECKS_PER_MEMBER) }
      : m,
  );
}

export type MemberStatus = "no-check" | "safe" | "suspicious" | "dangerous" | "stale";

export function memberStatus(member: FamilyMember, now: Date = new Date()): MemberStatus {
  const last = member.checks[0];
  if (!last) return "no-check";
  if (last.verdict === "Dangerous") return "dangerous";
  if (last.verdict === "Suspicious") return "suspicious";
  const ageDays = (now.getTime() - new Date(last.at).getTime()) / 86_400_000;
  return ageDays > 30 ? "stale" : "safe";
}

export const MEMBER_STATUS_LABEL: Record<MemberStatus, string> = {
  "no-check": "⚪ Abhi koi check nahi hua",
  safe: "🟢 Aakhri check theek tha",
  suspicious: "🟡 Aakhri check me shak mila",
  dangerous: "🔴 Aakhri check khatarnak tha — baat karo",
  stale: "🟠 Aakhri check 30 din se purana hai",
};

export interface FamilyScore {
  /** 0..100, or null when there is nothing real to compute from yet. */
  score: number | null;
  parts: { label: string; points: number; max: number }[];
  formula: string;
}

/**
 * Family safety score — computed ONLY from real local data:
 *   40 × (members with ≥1 check in last 30 days ÷ total members)   [coverage]
 * + 40 × average of (100 − latest risk score) over checked members [safety]
 * + 10 if a secret code-word has been set (marker only)            [code-word]
 * + 10 if any family check happened in the last 7 days             [freshness]
 * No members → score is null ("abhi data nahi"), never a fake number.
 */
export function familyScore(
  members: FamilyMember[],
  codeWord: CodeWordMarker,
  now: Date = new Date(),
): FamilyScore {
  const formula =
    "Score = 40×coverage (30 din me check hue members) + 40×safety (aakhri check ke risk ka ulta average) + 10 code-word set + 10 taaza check (7 din). Sirf is device ke asal checks se banta hai.";
  if (members.length === 0) return { score: null, parts: [], formula };

  const day = 86_400_000;
  const checkedRecently = members.filter(
    (m) => m.checks[0] && now.getTime() - new Date(m.checks[0].at).getTime() <= 30 * day,
  );
  const coverage = Math.round((40 * checkedRecently.length) / members.length);

  const withChecks = members.filter((m) => m.checks.length > 0);
  const safety = withChecks.length
    ? Math.round(
        (40 *
          withChecks.reduce((s, m) => s + (100 - m.checks[0].score), 0)) /
          (100 * withChecks.length),
      )
    : 0;

  const codeWordPts = codeWord.set ? 10 : 0;
  const fresh = members.some(
    (m) => m.checks[0] && now.getTime() - new Date(m.checks[0].at).getTime() <= 7 * day,
  )
    ? 10
    : 0;

  const parts = [
    { label: `Coverage — ${checkedRecently.length}/${members.length} members ka check pichhle 30 din me`, points: coverage, max: 40 },
    { label: "Safety — aakhri checks ke risk score se", points: safety, max: 40 },
    { label: "Secret code-word set hai", points: codeWordPts, max: 10 },
    { label: "Taaza check pichhle 7 din me", points: fresh, max: 10 },
  ];
  return { score: parts.reduce((s, p) => s + p.points, 0), parts, formula };
}

/** Marker only — the word itself is discarded by the caller, never stored. */
export function codeWordMarker(now: Date = new Date()): CodeWordMarker {
  return { set: true, setAt: now.toISOString() };
}

export function inviteText(memberName?: string): string {
  const who = memberName?.trim() ? `${memberName.trim()}, ` : "";
  return (
    `${who}koi bhi shak wala message, link ya call aaye to pehle yahan check karo — ` +
    `SurakshaAI scam checker (free, phone par hi chalta hai): ${CHECKER_LINK}\n` +
    `Yaad rakho: OTP/PIN/CVV kisi ko mat do, bank kabhi nahi maangta. Paise gaye hon to turant 1930 par call karo.`
  );
}

export function alertText(memberName: string, verdict: Verdict, score: number): string {
  return (
    `⚠️ SurakshaAI Family Alert: ${memberName} ke liye kiya gaya check ` +
    `${verdict === "Dangerous" ? "KHATARNAK" : verdict === "Suspicious" ? "SHAK WALA" : "theek"} nikla ` +
    `(risk ${score}/100). Koi payment/OTP mat do, pehle ghar par baat karo. ` +
    `Shak ho to 1930 par call karo. Checker: ${CHECKER_LINK}`
  );
}
