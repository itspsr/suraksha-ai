/**
 * SurakshaAI local rules — self-contained JS port of the essentials of
 * src/lib/risk.ts (checkUrl + checkScamText + parseUpiPayload).
 * Everything runs on-device: no network, no history collection.
 * Keep brand list / severities in sync with risk.ts and suraksha-web.
 */
(function () {
  "use strict";
  var BRANDS = {
    sbi: ["sbi.co.in", "onlinesbi.sbi"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"],
    axis: ["axisbank.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"],
    gpay: ["pay.google.com", "google.com"], amazon: ["amazon.in", "amazon.com"],
    flipkart: ["flipkart.com"], irctc: ["irctc.co.in"],
    uidai: ["uidai.gov.in"], aadhaar: ["uidai.gov.in"]
  };

  function assess(signals) {
    var survival = 1;
    signals.forEach(function (s) { survival *= 1 - (s.severity * s.confidence) / 100; });
    var score = Math.round(100 * (1 - survival));
    return {
      score: score,
      verdict: score >= 70 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe",
      reasons: signals.slice().sort(function (a, b) {
        return b.severity * b.confidence - a.severity * a.confidence;
      }).map(function (s) { return s.evidence; }),
      signals: signals
    };
  }

  function checkUrl(raw) {
    var signals = [];
    function add(kind, severity, confidence, evidence) {
      signals.push({ kind: kind, severity: severity, confidence: confidence, evidence: evidence });
    }
    var url;
    try { url = new URL(String(raw).trim()); } catch (e) {
      add("invalid_url", 40, 0.6, "Ye sahi web address nahi lag raha.");
      return assess(signals);
    }
    var host = url.hostname.toLowerCase();
    if (url.protocol !== "https:") add("no_https", 45, 0.8, "Website HTTPS (taala) par nahi hai — password/OTP mat dalo.");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("ip_host", 70, 0.85, "Website ka naam nahi, seedha IP number hai — bank/company aise link nahi bhejti.");
    if (host.indexOf("xn--") !== -1) add("punycode", 70, 0.85, "Domain me chhupa hua nakli akshar (punycode) hai — asli site jaisa dikhne ki koshish.");
    if (url.username) add("at_trick", 75, 0.9, "Link me '@' wala trick hai — asli website '@' ke baad wali hai.");
    for (var b in BRANDS) {
      var official = BRANDS[b].some(function (d) { return host === d || host.endsWith("." + d); });
      if (host.indexOf(b) !== -1 && !official) {
        add("lookalike_brand", 85, 0.9, "Domain me '" + b + "' naam hai lekin ye uski official website nahi lagti — nakli (look-alike) site ho sakti hai.");
        break;
      }
    }
    if ((host.match(/-/g) || []).length >= 3) add("many_hyphens", 35, 0.6, "Domain me bahut saare '-' hain — nakli sites me ye aam hai.");
    var result = assess(signals);
    result.host = host;
    return result;
  }

  /** Strong page-level triggers for the interstitial (mere http is not enough). */
  function shouldWarnPage(raw) {
    var r = checkUrl(raw);
    var kinds = r.signals.map(function (s) { return s.kind; });
    var strong = ["lookalike_brand", "ip_host", "punycode", "at_trick"];
    var hasStrong = kinds.some(function (k) { return strong.indexOf(k) !== -1; });
    var bankishNoHttps = kinds.indexOf("no_https") !== -1 &&
      /(bank|pay|upi|kyc|login|secure|wallet)/i.test(r.host || "");
    return { warn: hasStrong || bankishNoHttps, result: r };
  }

  function checkText(text) {
    var t = String(text).toLowerCase();
    var signals = [];
    function add(kind, severity, confidence, evidence) {
      signals.push({ kind: kind, severity: severity, confidence: confidence, evidence: evidence });
    }
    if (/\b(otp|pin|cvv)\b/.test(t) && /(share|bata|bhejo|send|enter|dalo|de do)/.test(t))
      add("otp_request", 90, 0.9, "OTP/PIN maanga ja raha hai — bank kabhi OTP nahi maangta.");
    if (/(digital arrest|डिजिटल अरेस्ट)/.test(t) || /(cbi|police officer|पुलिस).{0,60}(arrest|giraftar|warrant|video call)/.test(t))
      add("digital_arrest", 92, 0.9, "Digital arrest kanoon me nahi hota — police/CBI video call par paise nahi maangti. Call kaato.");
    if (/(courier|parcel|पार्सल|customs|कस्टम|fedex|dhl).{0,70}(seized|drugs|pakda|clearance|customs duty|fee)/.test(t))
      add("courier_customs", 85, 0.85, "Courier/customs ke naam par fee maangna scam pattern hai.");
    if (/(work from home|ghar baithe|part[- ]?time job|telegram task|youtube task).{0,70}(earn|kamai|per day|deposit|registration fee)/.test(t))
      add("job_task_fraud", 85, 0.85, "Job/task ke naam par deposit/fee ya pakki kamai ka waada — task fraud hai.");
    if (/(stock tip|trading group|whatsapp group|telegram group|investment group).{0,70}(join|guaranteed|return|double|deposit)/.test(t) || /(guaranteed return|paisa double|पैसा डबल)/.test(t))
      add("investment_group", 85, 0.85, "Guaranteed return / paisa double ka waada scam hai.");
    if (/(collect request|paise (pane|milne) ke liye.{0,20}(pin|approve))/.test(t))
      add("upi_collect", 85, 0.85, "Paise pane ke liye UPI PIN/approve kabhi nahi lagta.");
    if (/(anydesk|teamviewer|screen share|quicksupport)/.test(t))
      add("remote_access", 85, 0.85, "Remote-access app install karne ko kaha ja raha hai.");
    if (/(bit\.ly|tinyurl|cutt\.ly|rb\.gy)/.test(t))
      add("short_link", 55, 0.7, "Shortened link hai — asli website chhupi hai.");
    var urls = t.match(/https?:\/\/[^\s]+|www\.[^\s]+/g) || [];
    urls.forEach(function (u) {
      checkUrl(u.indexOf("http") === 0 ? u : "https://" + u).signals.forEach(function (s) { signals.push(s); });
    });
    return assess(signals);
  }

  function parseUpi(text) {
    var m = String(text).match(/upi:\/\/[^\s]+/i);
    if (!m) return null;
    var params;
    try { params = new URL(m[0]).searchParams; } catch (e) { return { isUpi: true, warnings: ["UPI link sahi se padha nahi ja raha."] }; }
    var pa = params.get("pa") || undefined;
    var pn = params.get("pn") || undefined;
    var am = params.get("am");
    var amount = am ? Number(am) : undefined;
    var signals = [];
    function add(kind, severity, confidence, evidence) {
      signals.push({ kind: kind, severity: severity, confidence: confidence, evidence: evidence });
    }
    if (!pa) add("upi_missing_payee", 65, 0.8, "UPI link me pane wale ki ID (pa) nahi hai.");
    else if (!/^[\w.\-+]{2,}@[a-zA-Z][\w.\-]*$/.test(pa)) add("upi_bad_vpa", 70, 0.85, "Payee ID '" + pa + "' sahi UPI ID jaisi nahi lagti.");
    if (amount && amount > 0)
      add("upi_amount_prefilled", 45, 0.75, "Amount pehle se ₹" + amount + " bhara hai — PIN dalne se paise JAYENGE, khud check karo.");
    var surrounding = (params.get("tn") || "") + " " + (pn || "") + " " + String(text).replace(m[0], "");
    if (/(refund|cashback|collect|receive|claim|prize|inaam|jeeta|lottery|reward|वापसी|इनाम)/i.test(surrounding))
      add("upi_collect_language", 88, 0.88, "Refund/inaam ke saath UPI link hai — paise pane ke liye PIN kabhi nahi lagta.");
    if (pn && pa && pa.indexOf("@") !== -1) {
      var local = pa.split("@")[0].toLowerCase().replace(/[^a-z0-9]/g, "");
      var tokens = pn.toLowerCase().split(/[^a-z0-9]+/).filter(function (w) { return w.length >= 3; });
      if (!/^\d+$/.test(local) && tokens.length && !tokens.some(function (w) { return local.indexOf(w) !== -1; })) {
        var brand = /\b(sbi|hdfc|icici|axis|paytm|phonepe|bank|govt|police|customs)\b/i.test(pn);
        add("upi_name_vpa_mismatch", brand ? 80 : 55, brand ? 0.85 : 0.6,
          "Naam '" + pn + "' UPI ID '" + pa + "' se match nahi karta — confirm karke hi payment karo.");
      }
    }
    var result = assess(signals);
    return { isUpi: true, payeeVpa: pa, payeeName: pn, amount: amount, note: params.get("tn") || undefined, warnings: result.reasons, result: result };
  }

  /** Route pasted input: UPI / URL / message text. */
  function checkAny(text) {
    var t = String(text).trim();
    if (!t) return { kind: "empty", result: assess([]) };
    if (/upi:\/\//i.test(t)) {
      var upi = parseUpi(t);
      return { kind: "upi", upi: upi, result: upi.result };
    }
    if (/^https?:\/\/\S+$/i.test(t) || /^www\.\S+$/i.test(t))
      return { kind: "url", result: checkUrl(t.indexOf("www.") === 0 ? "https://" + t : t) };
    return { kind: "text", result: checkText(t) };
  }

  globalThis.SurakshaRules = {
    checkUrl: checkUrl, shouldWarnPage: shouldWarnPage,
    checkText: checkText, parseUpi: parseUpi, checkAny: checkAny
  };
})();
