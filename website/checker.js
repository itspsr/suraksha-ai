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
      add("invalid_url", 40, 0.6, "Ye sahi web address nahi lag raha.");
      return evaluateRisk(signals);
    }
    var host = url.hostname.toLowerCase();
    if (url.protocol !== "https:") add("no_https", 45, 0.8, "Website HTTPS (taala 🔒) par nahi hai — password/OTP mat dalo.");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("ip_host", 70, 0.85, "Website ka naam nahi, seedha IP number hai — bank/company aise link nahi bhejti.");
    if (host.indexOf("xn--") !== -1) add("punycode", 70, 0.85, "Domain me chhupa hua nakli akshar (punycode) hai — asli site jaisa dikhne ki koshish.");
    if (url.username) add("at_trick", 75, 0.9, "Link me '@' wala trick hai — asli website '@' ke baad wali hai.");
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
        add("lookalike_brand", 85, 0.9, "Domain me '" + b + "' naam hai lekin ye uski official website nahi lagti — nakli (look-alike) site ho sakti hai.");
        break;
      }
    }
    if ((host.match(/-/g) || []).length >= 3) add("many_hyphens", 35, 0.6, "Domain me bahut saare '-' hain — nakli sites me ye aam hai.");
    return evaluateRisk(signals);
  }

  /* Local, on-device scam-text heuristics. Rules only — no cloud, no AI claim.
     English + Hindi/Hinglish patterns. */
  function checkScamText(text) {
    var t = text.toLowerCase();
    var signals = [];
    var add = function (kind, severity, confidence, evidence) {
      signals.push({ agent: "web", kind: kind, severity: severity, confidence: confidence, evidence: evidence, targetKind: "text" });
    };

    if (/\b(otp|one[- ]time password|pin|cvv)\b/.test(t) && /(share|bata|bhejo|send|enter|dalo|bataye|de do)/.test(t))
      add("otp_request", 90, 0.9, "OTP/PIN maanga ja raha hai — bank ya koi bhi company kabhi OTP nahi maangti.");
    if (/(kyc|account (band|block|freeze|close)|khata band|sim band|bijli|electricity).{0,40}(turant|immediately|abhi|24 ghante|today|aaj hi)/.test(t) || /(turant|immediately).{0,40}(kyc|verify|update)/.test(t))
      add("urgency_threat", 75, 0.8, "Dhamki + jaldi karne ka pressure hai — ye scam ka sabse common pattern hai.");
    if (/(collect request|upi.{0,20}(approve|accept|pin)|paise (pane|milne) ke liye.{0,20}(pin|approve))/.test(t))
      add("upi_collect", 85, 0.85, "UPI par paise *pane* ke liye PIN/approve kabhi nahi lagta — ye paise bhejne ki request lagti hai.");
    if (/(lottery|inaam|prize|jeeta|won|gift).{0,40}(claim|fee|charge|bhejo|pay)/.test(t))
      add("prize_fee", 80, 0.8, "Inaam/lottery ke naam par pehle paise maange ja rahe hain — classic advance-fee scam.");
    if (/(anydesk|teamviewer|screen share|quicksupport)/.test(t))
      add("remote_access", 85, 0.85, "Remote-access app (AnyDesk/TeamViewer) install karne ko kaha ja raha hai — isse phone/PC ka control mil jata hai.");
    var urls = t.match(/https?:\/\/[^\s]+|www\.[^\s]+/g) || [];
    urls.forEach(function (u) {
      var a = checkUrl(u.indexOf("http") === 0 ? u : "https://" + u);
      a.signals.forEach(function (s) { signals.push(s); });
    });
    if (/(bit\.ly|tinyurl|cutt\.ly|rb\.gy|shorturl)/.test(t))
      add("short_link", 55, 0.7, "Chhota (shortened) link hai — asli website chhupi hui hai, kholne se pehle check karo.");
    return evaluateRisk(signals);
  }

  /* ---------- UI wiring (demo only) ---------- */
  function verdictMeta(verdict) {
    if (verdict === "Dangerous") return { cls: "dangerous", label: "🔴 Dangerous — Khatra hai", advice: "Is link/message par click, reply ya paise bilkul mat bhejo. Sender ko block/report karo." };
    if (verdict === "Suspicious") return { cls: "suspicious", label: "🟠 Suspicious — Shak hai", advice: "Ruko aur pehle official app/website ya bank ke official number se khud verify karo. OTP/PIN kabhi mat do." };
    return { cls: "safe", label: "🟢 No risk signals found", advice: "Is check me koi known scam pattern nahi mila — lekin ye safety ki guarantee nahi hai. Hamesha official app/website khud kholkar verify karo." };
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

    // PWA share target (Android): WhatsApp/SMS se "Share → SurakshaAI"
    // karne par ?text= / ?title= / ?url= yahan aata hai — prefill + auto-check.
    // (iOS Safari share target support nahi karta; wahan message copy-paste karo.)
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
    } catch (e) { /* share params optional hain */ }

    document.querySelectorAll("[data-example]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var kind = btn.getAttribute("data-example");
        if (kind === "url") {
          urlInput.value = "http://sbi-kyc-verify-now.example-login.in";
          runUrl();
        } else {
          textInput.value = "Aapka khata band ho jayega, turant KYC update karo aur OTP share karo. UPI collect request approve karke paise pao!";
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
