/*
 * SurakshaAI on-page checker demo.
 * Faithful port of src/lib/risk.ts (Brain scoring + checkUrl + checkScamText).
 * 100% on-device: nothing typed here is sent anywhere. Rules only —
 * this is a heuristic demo, NOT a guarantee that a link/message is safe.
 */
(function () {
  "use strict";

  var clamp = function (v, lo, hi) { return Math.min(hi, Math.max(lo, v)); };

  function evaluateRisk(signals) {
    var clean = signals.map(function (s) {
      var c = {};
      for (var k in s) c[k] = s[k];
      c.severity = clamp(s.severity, 0, 100);
      c.confidence = clamp(s.confidence, 0, 1);
      return c;
    });

    // Independent-evidence combination: 100 * (1 - Π(1 - c/100))
    var survival = 1;
    clean.forEach(function (s) { survival *= 1 - (s.severity * s.confidence) / 100; });
    var score = Math.round(100 * (1 - survival));

    // Hard floor: confirmed known-malware hash match.
    var confirmed = clean.some(function (s) {
      return s.kind === "hash_match" && s.severity >= 95 && s.confidence >= 0.99;
    });
    if (confirmed) score = Math.max(score, 95);

    var verdict = score >= 70 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe";
    var isFile = clean.some(function (s) { return s.targetKind === "file"; });
    var action = verdict === "Safe" ? "allow"
      : verdict === "Suspicious" ? "warn"
      : isFile ? "quarantine" : "block";

    var reasons = clean.slice()
      .sort(function (a, b) { return b.severity * b.confidence - a.severity * a.confidence; })
      .map(function (s) { return s.evidence; });

    if (reasons.length === 0) reasons.push("No risk signals were found in this check.");
    return { score: score, verdict: verdict, action: action, reasons: reasons, signals: clean };
  }

  /* Local URL heuristics. Not a Safe Browsing verdict. */
  function checkUrl(raw) {
    var signals = [];
    var add = function (kind, severity, confidence, evidence) {
      signals.push({ agent: "web", kind: kind, severity: severity, confidence: confidence, evidence: evidence, target: raw, targetKind: "web" });
    };
    var url;
    try {
      url = new URL(raw.trim());
    } catch (e) {
      add("invalid_url", 40, 0.6, "This does not look like a valid web address.");
      return evaluateRisk(signals);
    }
    var host = url.hostname.toLowerCase();
    if (url.protocol !== "https:") add("no_https", 45, 0.8, "This website is not on HTTPS (no padlock 🔒) — do not enter a password or OTP.");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("ip_host", 70, 0.85, "The link uses a raw IP number instead of a website name — banks and companies do not send links like this.");
    if (host.indexOf("xn--") !== -1) add("punycode", 70, 0.85, "The domain hides look-alike characters (punycode) — an attempt to imitate a real website.");
    if (url.username) add("at_trick", 75, 0.9, "The link uses the '@' trick — the real website is the part after the '@'.");
    var brands = ["sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "amazon", "flipkart", "irctc", "uidai", "aadhaar"];
    var official = {
      sbi: ["sbi.co.in", "onlinesbi.sbi"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"],
      axis: ["axisbank.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"],
      amazon: ["amazon.in", "amazon.com"], flipkart: ["flipkart.com"], irctc: ["irctc.co.in"],
      uidai: ["uidai.gov.in"], aadhaar: ["uidai.gov.in"], gpay: ["pay.google.com", "google.com"]
    };
    for (var i = 0; i < brands.length; i++) {
      var b = brands[i];
      var domains = official[b] || [];
      var isOfficial = domains.some(function (d) { return host === d || host.endsWith("." + d); });
      if (host.indexOf(b) !== -1 && !isOfficial) {
        add("lookalike_brand", 85, 0.9, "The domain contains '" + b + "' but does not appear to be its official website — this may be a fake look-alike site.");
        break;
      }
    }
    if ((host.match(/-/g) || []).length >= 3) add("many_hyphens", 35, 0.6, "The domain contains many hyphens — a common trait of fake websites.");
    return evaluateRisk(signals);
  }

  /* Local, on-device scam-text heuristics. Rules only — no cloud, no AI claim.
     English patterns, plus common transliterated scam phrasing. */
  function checkScamText(text) {
    var t = text.toLowerCase();
    var signals = [];
    var add = function (kind, severity, confidence, evidence) {
      signals.push({ agent: "web", kind: kind, severity: severity, confidence: confidence, evidence: evidence, targetKind: "text" });
    };

    if (/\b(otp|one[- ]time password|pin|cvv)\b/.test(t) && /(share|bata|bhejo|send|enter|dalo|bataye|de do)/.test(t))
      add("otp_request", 90, 0.9, "An OTP/PIN is being requested — no bank or company ever asks for your OTP.");
    if (/(kyc|account (band|block|freeze|close)|khata band|sim band|bijli|electricity).{0,40}(turant|immediately|abhi|24 ghante|today|aaj hi)/.test(t) || /(turant|immediately).{0,40}(kyc|verify|update)/.test(t))
      add("urgency_threat", 75, 0.8, "A threat combined with pressure to act fast — the most common scam pattern.");
    if (/(collect request|upi.{0,20}(approve|accept|pin)|paise (pane|milne) ke liye.{0,20}(pin|approve))/.test(t))
      add("upi_collect", 85, 0.85, "Receiving money on UPI never requires a PIN or approval — this looks like a request to send money.");
    if (/(lottery|inaam|prize|jeeta|won|gift).{0,40}(claim|fee|charge|bhejo|pay)/.test(t))
      add("prize_fee", 80, 0.8, "Money is being demanded upfront in the name of a prize or lottery — a classic advance-fee scam.");
    if (/(anydesk|teamviewer|screen share|quicksupport)/.test(t))
      add("remote_access", 85, 0.85, "You are being asked to install a remote-access app (AnyDesk/TeamViewer) — that hands over control of your phone or PC.");
    var urls = t.match(/https?:\/\/[^\s]+|www\.[^\s]+/g) || [];
    urls.forEach(function (u) {
      var a = checkUrl(u.indexOf("http") === 0 ? u : "https://" + u);
      a.signals.forEach(function (s) { signals.push(s); });
    });
    if (/(bit\.ly|tinyurl|cutt\.ly|rb\.gy|shorturl)/.test(t))
      add("short_link", 55, 0.7, "This is a shortened link — the real website is hidden. Check it before opening.");
    return evaluateRisk(signals);
  }

  /* ---------- UI wiring (demo only) ---------- */
  function verdictMeta(verdict) {
    if (verdict === "Dangerous") return { cls: "dangerous", label: "🔴 Dangerous — likely a scam", advice: "Do not click, reply or send any money. Block and report the sender." };
    if (verdict === "Suspicious") return { cls: "suspicious", label: "🟠 Suspicious — be careful", advice: "Stop and verify first through the official app/website or the bank's official number. Never share an OTP or PIN." };
    return { cls: "safe", label: "🟢 No risk signals found", advice: "No known scam pattern was found in this check — but that is not a guarantee of safety. Always verify by opening the official app or website yourself." };
  }

  function render(resultEl, assessment) {
    var meta = verdictMeta(assessment.verdict);
    var reasonsHtml = assessment.reasons.map(function (r) {
      var div = document.createElement("div");
      div.textContent = r;
      return "<li>" + div.innerHTML + "</li>";
    }).join("");
    resultEl.className = "checker-result show " + meta.cls;
    resultEl.innerHTML =
      '<div class="score-row"><span class="score-num">' + assessment.score + '<small>/100</small></span>' +
      '<span class="verdict">' + meta.label + "</span></div>" +
      '<div class="score-bar"><div class="score-fill" style="width:' + assessment.score + '%"></div></div>' +
      "<ul>" + reasonsHtml + "</ul>" +
      '<p class="advice">' + meta.advice + "</p>";
  }

  function init() {
    var urlInput = document.getElementById("checker-url");
    var urlBtn = document.getElementById("checker-url-btn");
    var textInput = document.getElementById("checker-text");
    var textBtn = document.getElementById("checker-text-btn");
    var resultEl = document.getElementById("checker-result");
    if (!resultEl) return;

    function runUrl() {
      var v = (urlInput.value || "").trim();
      if (!v) { urlInput.focus(); return; }
      if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = "https://" + v;
      render(resultEl, checkUrl(v));
    }
    function runText() {
      var v = (textInput.value || "").trim();
      if (!v) { textInput.focus(); return; }
      render(resultEl, checkScamText(v));
    }
    if (urlBtn) urlBtn.addEventListener("click", runUrl);
    if (textBtn) textBtn.addEventListener("click", runText);
    if (urlInput) urlInput.addEventListener("keydown", function (e) { if (e.key === "Enter") runUrl(); });

    // PWA share target (Android): "Share -> SurakshaAI" from WhatsApp/SMS
    // arrives here as ?text= / ?title= / ?url= — prefill + auto-check.
    // (iOS Safari has no share target; copy and paste the message there.)
    try {
      if (typeof location !== "undefined" && location.search) {
        var params = new URLSearchParams(location.search);
        var sharedText = (params.get("text") || "").trim();
        var sharedTitle = (params.get("title") || "").trim();
        var sharedUrl = (params.get("url") || "").trim();
        if (sharedUrl && !sharedText) {
          urlInput.value = sharedUrl;
          runUrl();
        } else if (sharedText || sharedTitle) {
          var combined = sharedText;
          if (sharedTitle && sharedText.indexOf(sharedTitle) === -1) {
            combined = sharedTitle + "\n" + sharedText;
          }
          if (sharedUrl && combined.indexOf(sharedUrl) === -1) {
            combined = combined + "\n" + sharedUrl;
          }
          textInput.value = combined.trim();
          runText();
          var section = document.getElementById("checker");
          if (section && section.scrollIntoView) section.scrollIntoView();
        }
      }
    } catch (e) { /* share parameters are optional */ }

    document.querySelectorAll("[data-example]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var kind = btn.getAttribute("data-example");
        if (kind === "url") {
          urlInput.value = "http://sbi-kyc-verify-now.example-login.in";
          runUrl();
        } else {
          textInput.value = "Your account will be closed. Update your KYC immediately and share the OTP. Approve the UPI collect request to receive your money!";
          runText();
        }
      });
    });
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
    else init();
  }

  // Exposed for reuse/testing.
  if (typeof window !== "undefined") {
    window.SurakshaChecker = { evaluateRisk: evaluateRisk, checkUrl: checkUrl, checkScamText: checkScamText };
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { evaluateRisk: evaluateRisk, checkUrl: checkUrl, checkScamText: checkScamText };
  }
})();
