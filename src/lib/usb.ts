/**
 * USB auto-scan companion logic (v0.3.0).
 *
 * Honest scope: a browser tab cannot detect a USB drive being inserted or
 * scan it. The desktop app (Tauri + core service) watches for removable
 * drives and runs the scan engine; this module holds the shared pure
 * logic — autorun.inf parsing (mirrored in crates/suraksha-scan/src/usb.rs),
 * removable-drive path abstraction per OS, and scan-on-insert config.
 */

export interface AutorunReport {
  /** True when an [autorun] section with any known key was found. */
  present: boolean;
  open?: string;
  shellexecute?: string;
  icon?: string;
  label?: string;
  action?: string;
  /** Executable/script targets referenced by open/shellexecute/icon. */
  executableTargets: string[];
  risks: string[];
  /** 0..95 heuristic. */
  score: number;
  verdict: "Safe" | "Suspicious" | "Dangerous";
}

const EXEC_EXT = /\.(exe|scr|bat|cmd|ps1|vbs|js|jse|jar|msi|dll|com|hta|lnk|pif)(\s|$|"|,)/i;

export function parseAutorunInf(text: string): AutorunReport {
  const report: AutorunReport = {
    present: false, executableTargets: [], risks: [], score: 0, verdict: "Safe",
  };
  let inAutorun = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith(";") || line.startsWith("#")) continue;
    const section = line.match(/^\[(.+)\]$/);
    if (section) {
      inAutorun = section[1].trim().toLowerCase() === "autorun";
      if (inAutorun) report.present = true;
      continue;
    }
    if (!inAutorun) continue;
    const eq = line.indexOf("=");
    if (eq < 0) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const value = line.slice(eq + 1).trim().replace(/^"|"$/g, "");
    if (!value) continue;
    if (key === "open") report.open = value;
    else if (key === "shellexecute") report.shellexecute = value;
    else if (key === "icon") report.icon = value;
    else if (key === "label") report.label = value;
    else if (key === "action") report.action = value;
    else if (/^shell\\.+\\command$/.test(key)) {
      report.risks.push(`Right-click menu se program chalane wala command hai (${key}) — USB worm ki pehchan.`);
      if (EXEC_EXT.test(value)) report.executableTargets.push(value);
    }
  }

  for (const [name, value] of [["open", report.open], ["shellexecute", report.shellexecute]] as const) {
    if (!value) continue;
    if (EXEC_EXT.test(value)) {
      report.executableTargets.push(value);
      report.risks.push(
        `USB lagte hi '${value}' chalane ki koshish (${name}=) — ye USB virus/worm ka sabse bada ishara hai. Drive mat kholo, pehle scan karo.`,
      );
    } else {
      report.risks.push(`USB lagte hi kuch khulne ko kaha gaya hai (${name}=${value}) — savdhaan raho.`);
    }
  }
  if (report.icon && EXEC_EXT.test(report.icon)) {
    report.executableTargets.push(report.icon);
    report.risks.push(`Icon ke bhesh me program hai (icon=${report.icon}) — folder jaisa dikhne wala virus aise hi chhupta hai.`);
  }
  if (report.present && report.risks.length === 0)
    report.risks.push("autorun.inf hai lekin usme program chalane wala command nahi mila — phir bhi USB scan karke hi kholo.");

  report.score = report.executableTargets.length
    ? Math.min(95, 80 + report.executableTargets.length * 5)
    : report.present
      ? 35
      : 0;
  report.verdict = report.score >= 70 ? "Dangerous" : report.score >= 30 ? "Suspicious" : "Safe";
  return report;
}

/* ---------------- removable-drive paths per OS ---------------- */

export type OsKind = "windows" | "linux" | "macos" | "unknown";

/** Where removable drives appear, per OS. Abstraction for the desktop core. */
export function removablePathCandidates(os: OsKind, username = "<user>"): string[] {
  switch (os) {
    case "windows":
      return ["D:\\", "E:\\", "F:\\", "G:\\", "H:\\"]; // drive letters beyond C:
    case "linux":
      return [`/media/${username}`, `/run/media/${username}`, "/mnt"];
    case "macos":
      return ["/Volumes"];
    default:
      return [];
  }
}

export function isRemovablePath(path: string, os: OsKind): boolean {
  const p = path.trim();
  if (os === "windows") return /^[d-z]:\\/i.test(p);
  if (os === "linux") return /^\/(media|run\/media|mnt)\//.test(p);
  if (os === "macos") return p.startsWith("/Volumes/") && p !== "/Volumes/Macintosh HD";
  return false;
}

export interface UsbScanConfig {
  scanOnInsert: boolean;
  /** Ask before scanning, or scan silently and only alert on findings. */
  askFirst: boolean;
  /** Also parse autorun.inf and warn before opening the drive. */
  checkAutorun: boolean;
}

export const DEFAULT_USB_CONFIG: UsbScanConfig = {
  scanOnInsert: true,
  askFirst: true,
  checkAutorun: true,
};

export const USB_GUIDE: string[] = [
  "Anjaan USB/pen-drive computer me mat lagao — free wali pen-drive sabse khatarnak hoti hai.",
  "Lagana pade to pehle SurakshaAI desktop app chalu rakho aur 'scan on insert' ON rakho; scan pura hue bina drive mat kholo.",
  "Drive me folder jaisi dikhne wali .exe/.scr/.lnk file dikhe to bilkul mat kholo — asal folder ke naam ke aage .exe nahi hota.",
  "Windows me AutoPlay band rakho: Settings → Bluetooth & devices → AutoPlay → OFF. Isse USB lagte hi program khud nahi chalta.",
  "Browser mode me USB insert detect nahi ho sakta — ye kaam desktop app (core service) ka hai. Browser me sirf autorun.inf ka text paste karke check kar sakte ho.",
];
