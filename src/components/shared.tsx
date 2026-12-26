import { useEffect, useState } from "react";
import type { RiskAssessment } from "../lib/risk";

/** localStorage-backed state (same pattern as App.tsx). */
export function useLocal<T>(key: string, init: T) {
  const [v, setV] = useState<T>(() => {
    try {
      const s = localStorage.getItem(key);
      return s ? (JSON.parse(s) as T) : init;
    } catch {
      return init;
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem(key, JSON.stringify(v));
    } catch {
      /* private mode */
    }
  }, [key, v]);
  return [v, setV] as const;
}

/** Web Share API with clipboard fallback. Returns a Hinglish status line. */
export async function shareOrCopy(text: string, title = "SurakshaAI"): Promise<string> {
  const nav = navigator as Navigator & {
    share?: (data: { title: string; text: string }) => Promise<void>;
  };
  if (nav.share) {
    try {
      await nav.share({ title, text });
      return "Share sheet khul gaya — jise bhejna hai chuno.";
    } catch {
      return "Share cancel ho gaya.";
    }
  }
  try {
    await navigator.clipboard.writeText(text);
    return "Copy ho gaya — WhatsApp/SMS me paste karke bhej do.";
  } catch {
    return "Copy nahi ho paya — text select karke khud copy karo.";
  }
}

export function RiskCard({ r }: { r: RiskAssessment }) {
  const color = r.verdict === "Dangerous" ? "#ef4444" : r.verdict === "Suspicious" ? "#f59e0b" : "#22c55e";
  const label =
    r.verdict === "Dangerous"
      ? "🔴 Khatra (Dangerous)"
      : r.verdict === "Suspicious"
        ? "🟡 Shak hai (Suspicious)"
        : "🟢 Theek lag raha hai (Safe)";
  return (
    <div className="glass p-5 mt-4">
      <div className="flex items-center gap-4">
        <div className="text-4xl font-extrabold" style={{ color }}>
          {r.score}
          <span className="text-base muted">/100</span>
        </div>
        <div>
          <div className="font-bold text-lg">{label}</div>
          <div className="muted text-sm">
            Brain ka faisla: <b>{r.action}</b> · on-device rules ka result hai, 100% guarantee nahi.
          </div>
        </div>
      </div>
      <div className="h-2 rounded-full mt-4" style={{ background: "color-mix(in srgb, var(--text) 10%, transparent)" }}>
        <div className="h-2 rounded-full transition-all" style={{ width: `${r.score}%`, background: color }} />
      </div>
      <ul className="mt-4 space-y-1.5 text-sm">
        {r.reasons.map((x, i) => (
          <li key={i}>• {x}</li>
        ))}
      </ul>
    </div>
  );
}

/** Persistent checklist with progress (localStorage). */
export function Checklist({
  storageKey,
  items,
  doneLabel = "ho gaya",
}: {
  storageKey: string;
  items: { id: string; label: string }[];
  doneLabel?: string;
}) {
  const [done, setDone] = useLocal<string[]>(storageKey, []);
  const toggle = (id: string) =>
    setDone(done.includes(id) ? done.filter((x) => x !== id) : [...done, id]);
  return (
    <div>
      <div className="muted text-sm mb-2">
        {done.filter((id) => items.some((i) => i.id === id)).length}/{items.length} {doneLabel}
      </div>
      <ul className="space-y-2 text-sm">
        {items.map((item) => (
          <li key={item.id}>
            <label className="flex gap-2.5 items-start cursor-pointer">
              <input
                type="checkbox"
                className="mt-1 shrink-0"
                checked={done.includes(item.id)}
                onChange={() => toggle(item.id)}
              />
              <span style={done.includes(item.id) ? { textDecoration: "line-through", opacity: 0.65 } : undefined}>
                {item.label}
              </span>
            </label>
          </li>
        ))}
      </ul>
    </div>
  );
}
