/*
 * SurakshaAI website tools — plain-JS port of the web-feasible subset of
 * src/lib/features-scam-ai.ts (v0.4.0, Agent A):
 *   1 scam number checker, 2 fake app detector, 4 investment calculator,
 *   5 courier/customs checker, 8 UPI ID verifier, 9 QR unmasker,
 *   10 daily scam alert, 32 scam assistant (offline rules, NOT an LLM),
 *   35 Hindi voice + senior mode, 36 scam practice simulator.
 * 100% on-device: nothing typed here is sent anywhere. Rules only — these
 * are heuristics, NOT a guarantee that anything is safe. There is no
 * national scam-number database; the reported list is the user's own.
 * Self-contained (includes its own Brain scoring port) so load order with
 * checker.js does not matter. Exposes window.SurakshaTools / module.exports.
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
    var survival = 1;
    clean.forEach(function (s) { survival *= 1 - (s.severity * s.confidence) / 100; });
    var score = Math.round(100 * (1 - survival));
    var confirmed = clean.some(function (s) {
      return s.kind === "hash_match" && s.severity >= 95 && s.confidence >= 0.99;
    });
    if (confirmed) score = Math.max(score, 95);
    var verdict = score >= 70 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe";
    var isFile = clean.some(function (s) { return s.targetKind === "file"; });
    var action = verdict === "Safe" ? "allow" : verdict === "Suspicious" ? "warn" : isFile ? "quarantine" : "block";
    var reasons = clean.slice()
      .sort(function (a, b) { return b.severity * b.confidence - a.severity * a.confidence; })
      .map(function (s) { return s.evidence; });
    if (reasons.length === 0) reasons.push("No risk signals were found in this check.");
    return { score: score, verdict: verdict, action: action, reasons: reasons, signals: clean };
  }

  function sig(kind, severity, confidence, evidence) {
    return { agent: "web", kind: kind, severity: severity, confidence: confidence, evidence: evidence, targetKind: "text" };
  }

  /* Minimal scam-text rules needed by the tools below (subset of risk.ts). */
  function checkScamTextLite(text) {
    var t = String(text || "").toLowerCase();
    var signals = [];
    var add = function (kind, sev, conf, ev) { signals.push(sig(kind, sev, conf, ev)); };
    if (/\b(otp|one[- ]time password|pin|cvv)\b/.test(t) && /(share|bata|bhejo|send|enter|dalo|bataye|de do)/.test(t))
      add("otp_request", 90, 0.9, "An OTP/PIN is being requested — no bank or company ever asks for your OTP.");
    if (/(collect request|upi.{0,20}(approve|accept|pin)|paise (pane|milne) ke liye.{0,20}(pin|approve))/.test(t))
      add("upi_collect", 85, 0.85, "Receiving money on UPI never requires a PIN or approval — this looks like a request to send money.");
    if (/(digital arrest|डिजिटल अरेस्ट)/.test(t))
      add("digital_arrest", 92, 0.9, "There is no such thing as a digital arrest in law — hang up and report the number on 1930.");
    if (/(trai|sim (band|block|deactivat))/.test(t) && /(turant|abhi|press 9|9 dabao|verify)/.test(t))
      add("trai_sim_threat", 88, 0.88, "This is the TRAI/SIM-disconnection threat pattern — TRAI never makes such calls.");
    if (/(anydesk|teamviewer|screen share|quicksupport)/.test(t))
      add("remote_access", 85, 0.85, "You are being asked to install a remote-access app — that hands over control of your phone or PC.");
    if (/(bit\.ly|tinyurl|cutt\.ly|rb\.gy|shorturl)/.test(t))
      add("short_link", 55, 0.7, "This is a shortened link — the real website is hidden.");
    return evaluateRisk(signals);
  }

  function checkUrlLite(raw) {
    var signals = [];
    var add = function (kind, sev, conf, ev) {
      signals.push({ agent: "web", kind: kind, severity: sev, confidence: conf, evidence: ev, target: raw, targetKind: "web" });
    };
    var url;
    try { url = new URL(String(raw).trim()); } catch (e) {
      add("invalid_url", 40, 0.6, "This does not look like a valid web address.");
      return evaluateRisk(signals);
    }
    var host = url.hostname.toLowerCase();
    if (url.protocol !== "https:") add("no_https", 45, 0.8, "This website is not on HTTPS (no padlock) — do not enter a password or OTP.");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("ip_host", 70, 0.85, "The link uses a raw IP number instead of a website name.");
    if (host.indexOf("xn--") !== -1) add("punycode", 70, 0.85, "The domain hides look-alike characters (punycode).");
    if (url.username) add("at_trick", 75, 0.9, "The link uses the '@' trick — the real website is the part after the '@'.");
    var official = {
      sbi: ["sbi.co.in", "onlinesbi.sbi"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"],
      axis: ["axisbank.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"],
      amazon: ["amazon.in", "amazon.com"], flipkart: ["flipkart.com"], irctc: ["irctc.co.in"],
      uidai: ["uidai.gov.in"], aadhaar: ["uidai.gov.in"], gpay: ["pay.google.com", "google.com"]
    };
    Object.keys(official).forEach(function (b) {
      var domains = official[b];
      var isOfficial = domains.some(function (d) { return host === d || host.endsWith("." + d); });
      if (host.indexOf(b) !== -1 && !isOfficial && !signals.some(function (s) { return s.kind === "lookalike_brand"; })) {
        add("lookalike_brand", 85, 0.9, "The domain contains '" + b + "' but does not appear to be its official website — this may be a fake site.");
      }
    });
    return evaluateRisk(signals);
  }

  /* ---------- 1. Scam number checker ---------- */
  var SAMPLE_REPORTED_NUMBERS = []; // intentionally empty: no fake national DB
  var OFFICIAL_HELPLINES = {
    "1930": "1930 is the National Cyber Crime helpline — if money has gone, call this number immediately.",
    "112": "112 is the national emergency number.",
    "100": "100 is the police emergency number (in many states it connects to 112)."
  };
  var IMPERSONATION_CONTEXT = /\b(trai|bank|rbi|reserve bank|police|cbi|customs|income tax|electricity board|bijli vibhag|sim band|account band|kyc)\b/i;

  function normalizePhoneNumber(raw) {
    var trimmed = String(raw || "").trim();
    var hasPlus = trimmed.charAt(0) === "+";
    var digits = trimmed.replace(/\D/g, "");
    if (!digits) return "";
    if (hasPlus) return "+" + digits;
    if (digits.indexOf("0091") === 0) digits = digits.slice(2);
    if (digits.length === 12 && digits.indexOf("91") === 0) return "+" + digits;
    if (digits.length === 11 && digits.charAt(0) === "0") return "+91" + digits.slice(1);
    if (digits.length === 10 && /^[6-9]/.test(digits)) return "+91" + digits;
    return digits;
  }

  function checkScamNumber(raw, opts) {
    opts = opts || {};
    var normalized = normalizePhoneNumber(raw);
    var signals = [];
    var notes = [];
    var bare = normalized.replace(/^\+91/, "").replace(/^\+/, "");
    if (OFFICIAL_HELPLINES[bare] && normalized.charAt(0) !== "+") {
      notes.push(OFFICIAL_HELPLINES[bare]);
      return { input: raw, normalized: normalized, kind: "official-helpline", assessment: evaluateRisk([]), notes: notes };
    }
    var reported = (opts.userReported || []).map(normalizePhoneNumber);
    if (normalized && reported.indexOf(normalized) !== -1) {
      signals.push(sig("user_reported_number", 88, 0.9, "This number is on your own reported list — do not trust it."));
    }
    var kind = "invalid";
    var isIndian = normalized.indexOf("+91") === 0;
    var indianBody = isIndian ? normalized.slice(3) : "";
    if (normalized.charAt(0) === "+" && !isIndian) {
      kind = "international";
      signals.push(sig("international_number", 40, 0.6, "This is an international number. It may be a relative or NRI, but if it claims to be a bank, TRAI or the police, it is almost certainly a scam."));
    } else if (isIndian && /^[6-9]\d{9}$/.test(indianBody)) {
      kind = "indian-mobile";
      notes.push("This looks like an ordinary Indian mobile number. A correct-looking number does not make the caller genuine — numbers can be spoofed.");
    } else if (/^1800\d{6,7}$/.test(bare)) {
      kind = "tollfree-1800";
      notes.push("This is in the 1800 toll-free series. Still compare it with the official number — the displayed number can be faked.");
    } else if (/^1860\d{6,7}$/.test(bare)) {
      kind = "chargeable-1860";
      signals.push(sig("chargeable_1860", 45, 0.65, "Calls to the 1860 series are chargeable. If it claims to be a bank helpline, verify it on the official website or your card."));
    } else if (/^140\d{7,8}$/.test(bare)) {
      kind = "telemarketing-140";
      signals.push(sig("telemarketing_140", 50, 0.8, "The 140 series is for TRAI-registered telemarketing calls — this is not a bank or police call."));
    } else if (/^160\d{7,8}$/.test(bare)) {
      kind = "transactional-160";
      notes.push("The 160 series is for service/transactional calls. Even so, never share an OTP or PIN over the phone.");
    } else if (/^\d{3,6}$/.test(bare)) {
      kind = "short-code";
      notes.push("This is a short code number. If it asks for money or an OTP, treat it as a scam.");
    } else if (/^\d{10,11}$/.test(bare)) {
      kind = "landline-ish";
      notes.push("This looks like a landline/STD number. The number alone cannot tell you whether the caller is genuine.");
    } else {
      signals.push(sig("invalid_number", 55, 0.7, "This does not look like a valid phone number (too few or too many digits)."));
    }
    if (/^(\d)\1{9}$/.test(bare) || bare === "1234567890" || bare === "0123456789") {
      signals.push(sig("fake_digit_pattern", 50, 0.65, "The number repeats one digit or runs in a simple sequence — such numbers are often fake."));
    }
    var context = opts.context || "";
    if (context && IMPERSONATION_CONTEXT.test(context)) {
      if (kind === "international") {
        signals.push(sig("impersonation_international", 92, 0.92, "An international number impersonating a bank, TRAI, the police or customs — almost certainly a scam. Hang up."));
      } else if (kind === "indian-mobile") {
        signals.push(sig("impersonation_personal_mobile", 78, 0.8, "This call claims to be a bank, TRAI or the police but comes from a personal mobile. Hang up and call the official number yourself."));
      }
      checkScamTextLite(context).signals.forEach(function (s) { signals.push(s); });
    }
    if (signals.length === 0) {
      notes.push("No local red flag was found for this number — that does not mean the caller is genuine. Never share an OTP or PIN.");
    }
    return { input: raw, normalized: normalized, kind: kind, assessment: evaluateRisk(signals), notes: notes };
  }

  /* ---------- 2. Fake app detector ---------- */
  var KNOWN_APP_BRANDS = [
    { brand: "SBI / YONO", tokens: ["sbi", "yono"], officialPackages: ["com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus"], developerTokens: ["state bank", "sbi"] },
    { brand: "HDFC Bank", tokens: ["hdfc"], officialPackages: ["com.snapwork.hdfc"], developerTokens: ["hdfc"] },
    { brand: "ICICI / iMobile", tokens: ["icici", "imobile"], officialPackages: ["com.csam.icici.bank.imobile"], developerTokens: ["icici"] },
    { brand: "Axis Bank", tokens: ["axis"], officialPackages: ["com.axis.mobile"], developerTokens: ["axis"] },
    { brand: "Paytm", tokens: ["paytm"], officialPackages: ["net.one97.paytm"], developerTokens: ["one97", "paytm"] },
    { brand: "PhonePe", tokens: ["phonepe"], officialPackages: ["com.phonepe.app"], developerTokens: ["phonepe"] },
    { brand: "Google Pay", tokens: ["gpay", "googlepay"], officialPackages: ["com.google.android.apps.nbu.paisa.user"], developerTokens: ["google"] },
    { brand: "Amazon", tokens: ["amazon"], officialPackages: ["in.amazon.mShop.android.shopping", "com.amazon.mShop.android.shopping"], developerTokens: ["amazon"] },
    { brand: "BHIM UPI", tokens: ["bhim"], officialPackages: ["in.org.npci.upeapp"], developerTokens: ["npci", "national payments"] },
    { brand: "WhatsApp", tokens: ["whatsapp"], officialPackages: ["com.whatsapp"], developerTokens: ["whatsapp", "meta"] }
  ];

  function foldLookalike(s) {
    return String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "")
      .replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
      .replace(/5/g, "s").replace(/rn/g, "m");
  }

  function levenshtein(a, b) {
    var dp = [];
    for (var i = 0; i <= a.length; i++) { dp.push([i]); for (var j = 1; j <= b.length; j++) dp[i].push(0); }
    for (var j2 = 0; j2 <= b.length; j2++) dp[0][j2] = j2;
    for (var x = 1; x <= a.length; x++) {
      for (var y = 1; y <= b.length; y++) {
        dp[x][y] = Math.min(dp[x - 1][y] + 1, dp[x][y - 1] + 1, dp[x - 1][y - 1] + (a[x - 1] === b[y - 1] ? 0 : 1));
      }
    }
    return dp[a.length][b.length];
  }

  function brandSimilarity(candidate, token) {
    var c = foldLookalike(candidate), t = foldLookalike(token);
    if (!c || !t) return 0;
    if (c === t || c.indexOf(t) !== -1) return 1;
    return Math.max(0, 1 - levenshtein(c, t) / Math.max(c.length, t.length));
  }

  function checkFakeApp(input) {
    input = input || {};
    var signals = [], notes = [];
    var name = String(input.name || "");
    var nameFolded = foldLookalike(name);
    var pkg = String(input.packageId || "").trim();
    var pkgFolded = foldLookalike(pkg);
    var matchedBrand, officialPackage = false;
    KNOWN_APP_BRANDS.forEach(function (b) {
      if (pkg && b.officialPackages.some(function (p) { return p.toLowerCase() === pkg.toLowerCase(); })) {
        officialPackage = true; matchedBrand = b.brand;
        notes.push("The package ID matches the official " + b.brand + " app. Still, only ever install it from the official store.");
      }
    });
    if (!officialPackage) {
      for (var i = 0; i < KNOWN_APP_BRANDS.length; i++) {
        var b = KNOWN_APP_BRANDS[i];
        var nameHit = b.tokens.some(function (t) { return nameFolded.indexOf(foldLookalike(t)) !== -1; });
        var pkgHit = pkg !== "" && b.tokens.some(function (t) { return pkgFolded.indexOf(foldLookalike(t)) !== -1; });
        var words = name.split(/[^A-Za-z0-9]+/).filter(Boolean);
        var nearMiss = words.some(function (w) {
          return b.tokens.some(function (t) { var s = brandSimilarity(w, t); return s >= 0.75 && s < 1; });
        });
        if (nameHit || pkgHit) {
          matchedBrand = b.brand;
          signals.push(sig("brand_name_unofficial_package", 85, 0.85,
            "The app name/package contains '" + b.brand + "' but the package ID does not match the official app — this may be a fake app. Install banking apps only from the official store, after checking the developer name."));
          break;
        }
        if (nearMiss) {
          matchedBrand = b.brand;
          signals.push(sig("brand_lookalike_spelling", 75, 0.8,
            "The app name closely resembles '" + b.brand + "' but the spelling is slightly different — fake apps commonly use exactly this trick."));
          break;
        }
      }
    }
    if (matchedBrand && input.developer && !officialPackage) {
      var brand = KNOWN_APP_BRANDS.filter(function (b) { return b.brand === matchedBrand; })[0];
      var dev = String(input.developer).toLowerCase();
      if (brand && !brand.developerTokens.some(function (t) { return dev.indexOf(t) !== -1; })) {
        signals.push(sig("developer_mismatch", 70, 0.8, "The developer is '" + input.developer + "', which does not look like the official " + matchedBrand + " developer."));
      }
    }
    if (/(kyc|reward|loan approval|free money|earn money|customer care|helpline)/i.test(name) && matchedBrand) {
      signals.push(sig("brand_plus_lure_words", 70, 0.8, "A bank/UPI name combined with lure words like KYC, reward or loan — a genuine banking app name never looks like this."));
    }
    if (input.source === "apk-link" || input.source === "whatsapp") {
      signals.push(sig("sideloaded_apk", 85, 0.9, "This app arrived via an APK link or WhatsApp. Never install a banking/UPI app this way — only from the Play Store or App Store."));
    }
    if (signals.length === 0 && !officialPackage) {
      notes.push("No imitation of a known bank/UPI brand was detected. That is not a guarantee — check the developer, downloads and reviews yourself.");
    }
    return { assessment: evaluateRisk(signals), matchedBrand: matchedBrand, officialPackage: officialPackage, notes: notes };
  }

  /* ---------- 4. Job/investment scam calculator ---------- */
  function assessInvestmentOffer(input) {
    input = input || {};
    var amountInr = input.amountInr, promisedTotalInr = input.promisedTotalInr, days = input.days;
    if (!(amountInr > 0) || !(promisedTotalInr > 0) || !(days > 0)) {
      return { valid: false, profitInr: 0, returnPercent: 0, annualisedSimplePercent: 0, annualisedCompoundPercent: 0,
        verdict: "Please enter valid figures — the amount invested, the amount promised back, and the number of days are all required.",
        redFlags: [], assessment: evaluateRisk([]) };
    }
    var profitInr = promisedTotalInr - amountInr;
    var returnPercent = (profitInr / amountInr) * 100;
    var annualisedSimplePercent = returnPercent * (365 / days);
    var annualisedCompoundPercent = Math.min((Math.pow(promisedTotalInr / amountInr, 365 / days) - 1) * 100, 1e9);
    var signals = [], redFlags = [], a = annualisedSimplePercent;
    if (a > 60) {
      signals.push(sig("absurd_annualised_return", 92, 0.92, "The promised return works out to roughly " + Math.round(a) + "% per year. Bank fixed deposits pay ~7% and the stock market ~12% over the long term, with no guarantee. No genuine scheme can pay this much."));
      redFlags.push("A promised return of ~" + Math.round(a) + "% per year — impossible.");
    } else if (a > 25) {
      signals.push(sig("very_high_annualised_return", 80, 0.85, "The promised return works out to roughly " + Math.round(a) + "% per year — far above fixed deposits (~7%) and the stock market (~12%, unguaranteed)."));
      redFlags.push("A promised return of ~" + Math.round(a) + "% per year — far too high.");
    } else if (a > 12) {
      signals.push(sig("high_annualised_return", 55, 0.7, "The promised return works out to roughly " + Math.round(a) + "% per year — above fixed deposits, and hard to achieve without risk. First verify whether the scheme is SEBI/RBI registered."));
      redFlags.push("~" + Math.round(a) + "% per year — above fixed deposits; verify carefully.");
    }
    if (input.guaranteed && a > 8) {
      signals.push(sig("guaranteed_return_claim", 75, 0.85, "A 'guaranteed return' is being claimed. Even a SEBI-registered adviser cannot guarantee returns."));
      redFlags.push("A guaranteed-return claim.");
    }
    if ((input.upfrontFeeInr || 0) > 0) {
      signals.push(sig("upfront_fee", 80, 0.85, "An upfront fee/deposit of ₹" + input.upfrontFeeInr + " is being demanded. Genuine jobs and investments never ask you to pay first."));
      redFlags.push("An upfront fee/deposit is being demanded.");
    }
    if (input.viaTelegramOrWhatsappGroup) {
      signals.push(sig("chat_group_investment", 70, 0.8, "The investment/job offer came through a Telegram/WhatsApp group — task fraud and fake trading-app scams operate exactly this way."));
      redFlags.push("An offer via a Telegram/WhatsApp group.");
    }
    var verdict = a > 60 ? "An impossible return — almost certainly a scam. Do not invest."
      : a > 25 ? "An excessively high promised return — very likely a scam."
      : a > 12 ? "The return is high — do not invest without verifying."
      : "The return figure alone is not impossible, but this calculator cannot tell you whether the scheme is genuine. Verify the registration and the company yourself.";
    return { valid: true, profitInr: profitInr, returnPercent: returnPercent,
      annualisedSimplePercent: annualisedSimplePercent, annualisedCompoundPercent: annualisedCompoundPercent,
      verdict: verdict, redFlags: redFlags, assessment: evaluateRisk(signals) };
  }

  /* ---------- 5. Courier/customs scam checker ---------- */
  var COURIER_BRANDS = /(fedex|blue ?dart|delhivery|dtdc|india post|dhl|ups|ecom express|xpressbees|कूरियर|पार्सल)/i;

  function checkCourierScam(text) {
    var t = String(text || "").toLowerCase();
    var signals = [], matched = [];
    function add(kind, sev, conf, evidence, label) { signals.push(sig(kind, sev, conf, evidence)); matched.push(label); }
    var hasBrand = COURIER_BRANDS.test(t);
    if (hasBrand && /(parcel|package|shipment|consignment|पार्सल|पैकेज).{0,60}(held|seized|stuck|roka|rok liya|atka|customs|clearance|illegal|drugs|narcotics|pakda)/.test(t))
      add("courier_parcel_held", 85, 0.85, "A parcel is claimed to be held or seized. Genuine courier companies and customs never threaten or demand a fee this way over the phone.", "Parcel held/seized claim");
    if (/(customs|कस्टम).{0,50}(duty|fee|charge|clearance|payment|pay|bharo|jama)/.test(t) ||
        /(duty|clearance fee|customs fee).{0,40}(upi|link|pay|bhejo|bharo)/.test(t))
      add("customs_fee_demand", 88, 0.88, "You are being asked to pay customs duty or a fee over the phone or via a link — genuine customs duty is paid through the official portal/challan, never a UPI link.", "Customs fee demand");
    if (hasBrand && /(press 9|9 dabao|press 1|1 dabao|officer se baat|customs officer|verification ke liye)/.test(t))
      add("courier_ivr_officer", 80, 0.85, "A 'press a number / speak to an officer' setup in a courier company's name — the pattern of a fake call centre.", "IVR/officer routing");
    if (/(aadhaar|aadhar|आधार).{0,50}(parcel|package|पार्सल|linked|juda|use hua|misuse)/.test(t) ||
        /(parcel|पार्सल).{0,50}(aadhaar|aadhar|आधार)/.test(t))
      add("aadhaar_parcel_link", 82, 0.85, "You are being frightened with a claim that your Aadhaar is linked to a parcel — this is how the digital-arrest scam begins. Hang up.", "Aadhaar-linked parcel scare");
    if (/(address|pata|delivery).{0,50}(update|confirm|galat|wrong|fail).{0,60}(link|fee|charge|pay|₹|rs\.?)/.test(t) ||
        /(delivery|redelivery).{0,30}(fee|charge).{0,40}(link|upi|pay)/.test(t))
      add("redelivery_fee_link", 78, 0.82, "A fee is being demanded via a link for an address update or redelivery — genuine courier companies do not send payment links for small fees.", "Redelivery/address fee link");
    if (/(drugs|narcotics|illegal items|contraband|नशीला|गैरकानूनी).{0,60}(parcel|package|name par|aapke naam)/.test(t))
      add("illegal_parcel_accusation", 90, 0.9, "A parcel in your name is accused of containing drugs or illegal items — police and customs never build a case this way over the phone. Hang up and report it on 1930.", "Illegal parcel accusation");
    var seen = {};
    signals.forEach(function (s) { seen[s.kind] = true; });
    checkScamTextLite(text).signals.forEach(function (s) { if (!seen[s.kind]) signals.push(s); });
    return { assessment: evaluateRisk(signals), matchedPatterns: matched,
      advice: "For genuine parcel information, enter the tracking number yourself on the courier company's official website or app — never trust a link or number given in a call or message. If money has gone, call 1930 immediately." };
  }

  /* ---------- 8. UPI ID verifier ---------- */
  var UPI_HANDLES = {
    okhdfcbank: { app: "Google Pay", bank: "HDFC Bank" },
    okaxis: { app: "Google Pay", bank: "Axis Bank" },
    okicici: { app: "Google Pay", bank: "ICICI Bank" },
    oksbi: { app: "Google Pay", bank: "State Bank of India" },
    okbizaxis: { app: "Google Pay (business)", bank: "Axis Bank" },
    ybl: { app: "PhonePe", bank: "Yes Bank" },
    ibl: { app: "PhonePe", bank: "ICICI Bank" },
    axl: { app: "PhonePe", bank: "Axis Bank" },
    paytm: { app: "Paytm", bank: "Paytm Payments Bank" },
    ptyes: { app: "Paytm", bank: "Yes Bank" },
    ptsbi: { app: "Paytm", bank: "State Bank of India" },
    apl: { app: "Amazon Pay", bank: "Axis Bank" },
    upi: { app: "BHIM / any UPI app" },
    sbi: { app: "SBI / BHIM SBI Pay", bank: "State Bank of India" },
    hdfcbank: { app: "HDFC Bank app", bank: "HDFC Bank" },
    icici: { app: "ICICI Bank app", bank: "ICICI Bank" },
    axisbank: { app: "Axis Bank app", bank: "Axis Bank" },
    kotak: { app: "Kotak Bank app", bank: "Kotak Mahindra Bank" },
    jupiteraxis: { app: "Jupiter", bank: "Axis Bank" },
    fbl: { app: "Fi / Federal Bank apps", bank: "Federal Bank" },
    cbin: { app: "Central Bank apps", bank: "Central Bank of India" },
    pnb: { app: "PNB apps", bank: "Punjab National Bank" },
    barodampay: { app: "Bank of Baroda apps", bank: "Bank of Baroda" }
  };
  var BRAND_CLAIM = /\b(sbi|hdfc|icici|axis|paytm|phonepe|gpay|googlepay|amazon|bank|govt|sarkar|police|customs|refund|support|helpline|customer ?care)\b/i;

  function verifyUpiId(vpaRaw, expectedName) {
    var vpa = String(vpaRaw || "").trim().toLowerCase();
    var signals = [], notes = [], checklist = [];
    var formatValid = /^[a-z0-9][a-z0-9._\-+]{1,63}@[a-z][a-z0-9.\-]{1,63}$/.test(vpa);
    checklist.push({ label: "The UPI ID format is valid (like name@bank)", ok: formatValid });
    if (!formatValid) {
      signals.push(sig("upi_id_bad_format", 65, 0.8, "'" + String(vpaRaw || "").trim() + "' does not look like a valid UPI ID — a valid ID has a name/number before the @ and a bank/app handle after it."));
      return { vpa: vpa, formatValid: false, checklist: checklist, assessment: evaluateRisk(signals), notes: notes };
    }
    var parts = vpa.split("@");
    var localPart = parts[0], handle = parts[1];
    var handleInfo = UPI_HANDLES[handle];
    checklist.push({
      label: handleInfo
        ? "Handle @" + handle + " recognised: " + handleInfo.app + (handleInfo.bank ? " / " + handleInfo.bank : "")
        : "Handle @" + handle + " is not in this local table (that does not make it fake — new handles exist)",
      ok: handleInfo ? true : null
    });
    if (!handleInfo) {
      signals.push(sig("upi_unknown_handle", 30, 0.5, "The @" + handle + " handle was not recognised. Check the name shown on the payment screen especially carefully."));
    }
    if (/^[6-9]\d{9}$/.test(localPart)) {
      notes.push("The ID contains a mobile number. Call to confirm the number belongs to the person you intend to pay.");
      checklist.push({ label: "This is a mobile-number ID — confirm the number belongs to the right person", ok: null });
    }
    if (BRAND_CLAIM.test(localPart) && !handleInfo) {
      signals.push(sig("upi_brand_claim_unknown_handle", 72, 0.8, "The ID contains a bank/company-like name but the handle was not recognised — this may be a fake 'bank/support' ID."));
    } else if (/\b(refund|support|helpline|customercare|customer\.care)\b/.test(localPart.replace(/[._\-+]/g, ""))) {
      signals.push(sig("upi_support_claim", 72, 0.8, "The ID contains a word like refund, support or helpline — a genuine company never asks you to send money to a UPI ID for a refund."));
    }
    if (expectedName) {
      var nameTokens = String(expectedName).toLowerCase().split(/[^a-z0-9]+/).filter(function (w) { return w.length >= 3; });
      var localFolded = localPart.replace(/[^a-z0-9]/g, "");
      var echoes = nameTokens.some(function (w) { return localFolded.indexOf(w) !== -1; });
      checklist.push({
        label: echoes ? "Part of the name '" + expectedName + "' appears in the ID"
          : "The name '" + expectedName + "' does not appear in the ID — match the bank-registered name on the payment screen",
        ok: echoes ? true : null
      });
      if (!echoes && !/^\d+$/.test(localFolded)) {
        signals.push(sig("upi_name_not_in_id", 45, 0.6, "The name of the person you intend to pay (" + expectedName + ") does not appear in the ID. Always match the registered name before entering your PIN."));
      }
    }
    checklist.push({ label: "The registered name on the payment screen belongs to the right person/company", ok: null });
    checklist.push({ label: "You entered the amount yourself; it was not pre-filled by someone's link/QR", ok: null });
    notes.push("Remember: receiving money never requires a PIN. Entering your PIN means money will leave your account.");
    return { vpa: vpa, formatValid: true, localPart: localPart, handle: handle, handleInfo: handleInfo,
      checklist: checklist, assessment: evaluateRisk(signals), notes: notes };
  }

  /* ---------- 9. QR unmasker ---------- */
  function parseUpiLite(payload) {
    var match = payload.match(/upi:\/\/[^\s]+/i);
    if (!match) return null;
    var params;
    try { params = new URL(match[0]).searchParams; } catch (e) { return { unparseable: true }; }
    var amountRaw = params.get("am");
    var amount = amountRaw ? Number(amountRaw) : undefined;
    return {
      payeeVpa: params.get("pa") || undefined,
      payeeName: params.get("pn") || undefined,
      note: params.get("tn") || undefined,
      amount: amount !== undefined && isFinite(amount) ? amount : undefined
    };
  }

  function unmaskQrPayload(payloadRaw) {
    var payload = String(payloadRaw || "").trim();
    if (!payload) return { kind: "empty", summary: "The QR payload is empty.", details: {}, assessment: evaluateRisk([]) };

    if (/upi:\/\//i.test(payload)) {
      var upi = parseUpiLite(payload);
      var signals = [];
      if (!upi || upi.unparseable) {
        signals.push(sig("upi_unparseable", 60, 0.7, "The UPI link could not be read properly — do not pay using such a QR code or link."));
        return { kind: "upi", summary: "This looks like a UPI payment QR but cannot be read properly — do not pay.",
          details: {}, assessment: evaluateRisk(signals) };
      }
      if (!upi.payeeVpa) signals.push(sig("upi_missing_payee", 65, 0.8, "The UPI link has no payee ID (pa) at all — such a QR code cannot be trusted."));
      if (upi.amount && upi.amount > 0) {
        signals.push(sig("upi_amount_prefilled", 45, 0.75, "The amount is pre-filled as ₹" + upi.amount + ". Entering your PIN will SEND money from your account."));
      }
      var surrounding = (upi.note || "") + " " + (upi.payeeName || "");
      if (/(refund|cashback|collect|receive|claim|prize|inaam|jeeta|won|lottery|reward)/i.test(surrounding)) {
        signals.push(sig("upi_collect_language", 88, 0.88, "A UPI link combined with talk of a refund, prize or receiving money — receiving money never requires a PIN; this sends money away."));
      }
      if (upi.payeeVpa) {
        var seen = {};
        signals.forEach(function (s) { seen[s.kind] = true; });
        verifyUpiId(upi.payeeVpa, upi.payeeName).assessment.signals.forEach(function (s) {
          if (!seen[s.kind]) signals.push(s);
        });
      }
      var who = upi.payeeName || upi.payeeVpa || "unknown";
      var summary = upi.amount
        ? "This is a payment QR: entering your PIN will send ₹" + upi.amount + " to '" + who + "' (" + (upi.payeeVpa || "no ID found") + "). Money will leave, not arrive."
        : "This is a payment QR: you will enter the amount, and your PIN will send the money to '" + who + "' (" + (upi.payeeVpa || "no ID found") + ").";
      var details = {};
      if (upi.payeeVpa) details.payeeVpa = upi.payeeVpa;
      if (upi.payeeName) details.payeeName = upi.payeeName;
      if (upi.amount !== undefined) details.amountInr = String(upi.amount);
      if (upi.note) details.note = upi.note;
      return { kind: "upi", summary: summary, details: details, assessment: evaluateRisk(signals) };
    }

    if (/^wifi:/i.test(payload)) {
      var fields = {};
      payload.slice(5).split(";").forEach(function (part) {
        var idx = part.indexOf(":");
        if (idx > 0) fields[part.slice(0, idx).toUpperCase()] = part.slice(idx + 1);
      });
      var wSignals = [];
      var ssid = fields.S || "(name not found)";
      var security = (fields.T || "").toUpperCase();
      if (!security || security === "NOPASS") {
        wSignals.push(sig("wifi_open_network", 55, 0.75, "This is an open Wi-Fi network with no password — never use banking/UPI apps on such a network."));
      }
      if (/free|railway|airport|bank|sbi|hdfc|jio|airtel/i.test(ssid) && ["WPA", "WPA2", "WPA3"].indexOf(security) === -1) {
        wSignals.push(sig("wifi_lookalike_ssid", 60, 0.7, "The Wi-Fi name '" + ssid + "' resembles a major place or company but its security is weak — this may be a fake hotspot."));
      }
      return { kind: "wifi",
        summary: "This is a Wi-Fi QR: scanning it will connect your phone to the '" + ssid + "' network" + (fields.P ? " (the password is inside the QR)" : "") + ".",
        details: { ssid: ssid, security: security || "open/none", hidden: fields.H || "false" },
        assessment: evaluateRisk(wSignals) };
    }

    if (/^tel:/i.test(payload)) {
      var number = payload.slice(4).trim();
      var check = checkScamNumber(number);
      return { kind: "tel", summary: "This is a call QR: scanning it will call " + number + ". Recognise the number before calling.",
        details: { number: number, normalized: check.normalized, numberKind: check.kind }, assessment: check.assessment };
    }

    if (/^(sms|smsto):/i.test(payload)) {
      var rest = payload.replace(/^(sms|smsto):/i, "");
      var splitAt = rest.indexOf(":");
      var smsNumber = splitAt === -1 ? rest : rest.slice(0, splitAt);
      var body = splitAt === -1 ? "" : rest.slice(splitAt + 1).replace(/^body=/i, "");
      var sSignals = [];
      if (body) {
        checkScamTextLite(body).signals.forEach(function (s) { sSignals.push(s); });
        if (/(otp|pin|password|code)/i.test(body)) {
          sSignals.push(sig("sms_prefilled_secret", 70, 0.8, "The SMS is pre-filled with something like an OTP/PIN/code — read it before sending."));
        }
      }
      return { kind: "sms",
        summary: "This is an SMS QR: an SMS will go to " + smsNumber + (body ? ", with a pre-filled message: \"" + body.slice(0, 80) + "\"" : "") + ". Read the message before sending.",
        details: { number: smsNumber, body: body }, assessment: evaluateRisk(sSignals) };
    }

    if (/^mailto:/i.test(payload)) {
      var email = payload.slice(7).split("?")[0];
      return { kind: "mailto", summary: "This is an email QR: it will open a screen to write an email to " + email + ".",
        details: { email: email }, assessment: evaluateRisk([]) };
    }

    if (/^geo:/i.test(payload)) {
      return { kind: "geo", summary: "This is a location QR: a place will open on the map. Recognise the place before going there.",
        details: { coordinates: payload.slice(4) }, assessment: evaluateRisk([]) };
    }

    if (/^https?:\/\/\S+$/i.test(payload) || /^www\.\S+$/i.test(payload)) {
      var url = payload.indexOf("www.") === 0 ? "https://" + payload : payload;
      var host = url;
      try { host = new URL(url).hostname; } catch (e) { /* keep raw */ }
      return { kind: "url",
        summary: "This is a website QR: scanning it will open '" + host + "'. Read the website name carefully before entering a password or OTP.",
        details: { url: url, host: host }, assessment: checkUrlLite(url) };
    }

    return { kind: "text",
      summary: "This is a plain-text QR — no payment or call will happen; only text will be shown. If the text contains a link or number, check it separately.",
      details: { text: payload.slice(0, 200) }, assessment: checkScamTextLite(payload) };
  }

  /* ---------- 10. Daily scam alert (30 rotating) ---------- */
  var DAILY_SCAM_ALERTS = [
  { id: 1, title: "Never share your OTP", tip: "No genuine company — bank, police or courier — ever asks for an OTP over the phone. If someone asks, it is a scam." },
  { id: 2, title: "Receiving money never needs a PIN", tip: "On UPI, a refund or prize never requires a PIN or approval. Entering your PIN sends money away." },
  { id: 3, title: "Digital arrest is a lie", tip: "Police and the CBI never arrest anyone over a video call. Hang up on such a call and report it on 1930." },
  { id: 4, title: "TRAI never disconnects your SIM", tip: "TRAI does not call ordinary people to threaten SIM disconnection. Hang up and report the number on Chakshu." },
  { id: 5, title: "Parcel / customs fee scam", tip: "Customs never demands a fee over UPI on a phone call. Check parcel details yourself by entering tracking on the official website." },
  { id: 6, title: "No fee for a genuine job", tip: "A real job never asks for a joining fee or security deposit. Money demanded first means a scam." },
  { id: 7, title: "Guaranteed returns are a lie", tip: "Nobody can guarantee returns in shares or trading. A promise to double your money means a scam." },
  { id: 8, title: "Never install AnyDesk/TeamViewer on request", tip: "Installing a remote-access app at someone's request hands them complete control of your phone." },
  { id: 9, title: "Scanning a QR sends money", tip: "Scanning a QR and entering your PIN sends money; it never receives it. There is no such thing as a refund QR." },
  { id: 10, title: "Never take a customer-care number from search", tip: "Fake helpline numbers in search results are common. Always take the number from your card or the official app." },
  { id: 11, title: "The electricity-bill threat", tip: "“Your power will be cut tonight, pay on this link” is a scam. Pay bills only through the official app or website." },
  { id: 12, title: "KYC update links", tip: "Banks do not send KYC links over SMS or WhatsApp. KYC happens at a branch or in the official app." },
  { id: 13, title: "Prize and lottery fees", tip: "If a fee is demanded before a prize, it is not a prize — it is a trap." },
  { id: 14, title: "Call-forwarding codes", tip: "Refuse any request to dial a code like *21* — your calls and OTPs would go to the fraudster." },
  { id: 15, title: "A screenshot is not proof", tip: "A “payment done” screenshot can be fake. Confirm money arrived by checking your own bank balance." },
  { id: 16, title: "Voice cloning", tip: "If a relative's voice asks for money, first call them back on their real number. Keep a family code word." },
  { id: 17, title: "Fake banking apps", tip: "Install banking apps only from the Play Store/App Store and check the developer name. Never install an APK received on WhatsApp." },
  { id: 18, title: "Beware shortened links", tip: "A short link like bit.ly hides the real website. Check it in SurakshaAI before opening." },
  { id: 19, title: "No banking during screen sharing", tip: "Never open a banking or UPI app while a video call or screen share is running." },
  { id: 20, title: "Money gone? Call 1930 immediately", tip: "If money is lost to a scam, call 1930 within the first hour — that is when the chance of freezing it is highest." },
  { id: 21, title: "Never share your Aadhaar OTP", tip: "An Aadhaar OTP can be used to open SIMs, loans and accounts. Enter it only for your own work." },
  { id: 22, title: "Task jobs are a trap", tip: "“Like videos, earn ₹3,000 a day” pays a little first, then demands a deposit. That is task fraud." },
  { id: 23, title: "There is no safe account", tip: "“Send the money to a safe/verification account” — no such account exists; the money goes straight to the fraudster." },
  { id: 24, title: "Match the name on a UPI ID", tip: "Before entering your PIN, read the name on the payment screen — that is the real recipient." },
  { id: 25, title: "No banking on free Wi-Fi", tip: "Never use banking/UPI apps on free or fake Wi-Fi at stations and cafés." },
  { id: 26, title: "A different password everywhere", tip: "If one password leaks, every account opens. Keep bank and email passwords longest and unique." },
  { id: 27, title: "Turn on two-step verification", tip: "Keep two-step verification/PIN switched on for WhatsApp, Gmail and banking apps." },
  { id: 28, title: "Video calls from unknown numbers", tip: "Showing your face on an unknown video call can become a recording/blackmail trap. Hang up." },
  { id: 29, title: "Verify investment apps", tip: "Check whether a trading app is SEBI-registered first. Being on the Play Store is not enough." },
  { id: 30, title: "Pressure to hurry is a red flag", tip: "“Do it now or your account closes” — anyone who gives you no time to think is almost always a fraudster. Pause and ask your family." },
];

  function getDailyScamAlert(date) {
    date = date || new Date();
    var start = new Date(date.getFullYear(), 0, 0);
    var dayOfYear = Math.floor((date.getTime() - start.getTime()) / 86400000);
    return DAILY_SCAM_ALERTS[((dayOfYear % 30) + 30) % 30];
  }

  /* ---------- 32. Scam assistant (offline rules, NOT an LLM) ---------- */
  var ASSISTANT_DISCLAIMER = "I am an offline, rule-based assistant, not an AI/LLM. Answers are general guidance — always verify before any decision involving money or an OTP.";
  var ASSISTANT_INTENTS = [
    { intent: "money-gone", pattern: /(paisa|paise|rakam).{0,30}(gaya|gaye|kat gaya|chala gaya|bhej diya|transfer ho gaya)|scam ho gaya|thag liya|fraud ho gaya/,
      answer: "Call 1930 immediately — reporting within the first hour gives the best chance of freezing the money. Also call your bank to dispute the transaction, and file a complaint at cybercrime.gov.in.",
      suggestedChecker: "guide:report-scam-1930" },
    { intent: "digital-arrest", pattern: /(digital arrest|video call).{0,40}(police|cbi|arrest|giraftar)|police.{0,30}(video call|arrest|warrant)/,
      answer: "There is no such thing as a digital arrest in law. Police and the CBI never arrest anyone over a video call. Hang up immediately, tell your family, and report the number on 1930/Chakshu.",
      suggestedChecker: "number-checker" },
    { intent: "otp", pattern: /\botp\b|one time password/,
      answer: "Never share your OTP with anyone — no genuine bank, police officer, courier or company asks for it over the phone. If you already shared it, call your bank immediately to freeze the account and report it on 1930.",
      suggestedChecker: "message-checker" },
    { intent: "upi-collect", pattern: /(upi|qr).{0,40}(refund|collect|approve|pin|paise pane|paisa pane)|refund.{0,30}(upi|qr|pin)/,
      answer: "Receiving money on UPI never requires a PIN or approval. Entering your PIN means money leaves your account. A refund QR/link is a scam — put it through the QR unmasker first to see who would be paid.",
      suggestedChecker: "qr-unmasker" },
    { intent: "upi-id", pattern: /upi id|upi address|@ok|@ybl|@paytm|vpa/,
      answer: "Check it in the UPI ID verifier: whether the format is valid and which app/bank the handle belongs to. Most importantly, match the registered name on the payment screen before entering your PIN.",
      suggestedChecker: "upi-id-verifier" },
    { intent: "courier", pattern: /(parcel|courier|customs|fedex|blue ?dart|delivery).{0,50}(fee|held|roka|seized|charge|duty|aadhaar)|customs/,
      answer: "The parcel-held and customs-fee scam is very common. Genuine customs never demands a fee over UPI on a phone call. Enter tracking yourself on the official website.",
      suggestedChecker: "courier-checker" },
    { intent: "job-investment", pattern: /(job|naukri|work from home|task|investment|trading|share market|paisa double|guaranteed return|earn|kamai)/,
      answer: "A genuine job never asks for a joining fee or deposit, and nobody can guarantee investment returns. Put the offer through the calculator — an annualised return above 25% is almost certainly a scam.",
      suggestedChecker: "investment-calculator" },
    { intent: "link", pattern: /(link|website|url).{0,30}(check|asli|nakli|safe|sahi)|ye link/,
      answer: "Run the link through the link checker before opening it. A website with a bank-like misspelling, or a short bit.ly link, is a red flag. Enter passwords/OTPs only in the official app or website.",
      suggestedChecker: "link-checker" },
    { intent: "call-number", pattern: /(call aaya|call aayi|number se call|unknown number|anjaan number|trai|sim band)/,
      answer: "TRAI never calls about SIM disconnection, and banks never ask for an OTP from a personal mobile or international number. Put the number through the number checker, hang up, and call the official number yourself.",
      suggestedChecker: "number-checker" },
    { intent: "fake-app", pattern: /(app).{0,30}(asli|nakli|fake|install|apk)|apk/,
      answer: "Install banking/UPI apps only from the Play Store/App Store and check the developer name. Never install an APK received via WhatsApp or a link.",
      suggestedChecker: "fake-app-checker" },
    { intent: "report", pattern: /(report|shikayat|complaint).{0,30}(kaise|kahan|karu|karun|karna)|1930|cybercrime/,
      answer: "If money has gone, call 1930 first, then ask your bank for a freeze/dispute. Complaints are filed at cybercrime.gov.in, and scam numbers are reported on Chakshu (sancharsaathi.gov.in).",
      suggestedChecker: "guide:report-scam-1930" },
    { intent: "aadhaar", pattern: /aadhaar|aadhar/,
      answer: "Never share your Aadhaar OTP. Turn on the biometric lock via uidai.gov.in or the mAadhaar app, and check SIMs registered in your name at sancharsaathi.gov.in.",
      suggestedChecker: "guide:aadhaar-lock" },
    { intent: "password", pattern: /password|pin badalna|2.?step|two factor/,
      answer: "Keep bank and email passwords long (12–16 characters) and unique, and turn on two-step verification. Never share a password over a phone call or message.",
      suggestedChecker: "password-checker" },
    { intent: "greeting", pattern: /^(hi|hello|namaste|namaskar|hey|bhai)\b/,
      answer: "Hello! I help you stay safe from scams. OTPs, UPI, fake calls, links or apps, parcels or job offers — whatever you suspect, ask me or run it through a checker.",
      suggestedChecker: null }
  ];

  function askAssistant(question) {
    var q = String(question || "").toLowerCase().trim();
    for (var i = 0; i < ASSISTANT_INTENTS.length; i++) {
      var rule = ASSISTANT_INTENTS[i];
      if (rule.pattern.test(q)) {
        return { intent: rule.intent, answer: rule.answer, suggestedChecker: rule.suggestedChecker, disclaimer: ASSISTANT_DISCLAIMER };
      }
    }
    return { intent: "fallback",
      answer: "My offline rules do not cover that question. Put the suspicious message, link or number through a checker. If money has gone, call 1930.",
      suggestedChecker: "message-checker", disclaimer: ASSISTANT_DISCLAIMER };
  }

  /* ---------- 35. Hindi voice + senior mode ---------- */
  var DEFAULT_SENIOR_MODE = { enabled: false, fontScale: 1, voiceResults: false, highContrast: false, simpleLayout: false };
  function seniorModePreset() {
    return { enabled: true, fontScale: 1.3, voiceResults: true, highContrast: true, simpleLayout: true };
  }
  function normaliseSeniorMode(partial) {
    var merged = {};
    var k;
    for (k in DEFAULT_SENIOR_MODE) merged[k] = DEFAULT_SENIOR_MODE[k];
    partial = partial || {};
    for (k in partial) merged[k] = partial[k];
    merged.fontScale = Math.min(1.6, Math.max(0.9, Number(merged.fontScale) || 1));
    return merged;
  }

  function speakHindi(text, opts) {
    opts = opts || {};
    if (typeof window === "undefined" || !window.speechSynthesis || typeof SpeechSynthesisUtterance === "undefined") {
      return { spoken: false, lang: "hi-IN", reason: "Speech is not available in this device/browser." };
    }
    var utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = "hi-IN";
    utterance.rate = Math.min(1.2, Math.max(0.7, opts.rate || 0.95));
    var hindiVoice = window.speechSynthesis.getVoices().filter(function (v) {
      return v.lang && v.lang.toLowerCase().indexOf("hi") === 0;
    })[0];
    var reason;
    if (hindiVoice) utterance.voice = hindiVoice;
    else reason = "No Hindi voice was found on this device — it will be read in the default voice.";
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(utterance);
    return { spoken: true, lang: "hi-IN", reason: reason };
  }

  function spokenVerdict(assessment) {
    var head = assessment.verdict === "Dangerous" ? "Danger. This looks like a scam."
      : assessment.verdict === "Suspicious" ? "Be careful. This looks suspicious."
      : "No specific danger was found, but stay alert anyway.";
    return (head + " " + (assessment.reasons[0] || "")).trim();
  }

  /* ---------- 36. Scam practice simulator (20 scenarios) ---------- */
  var SCAM_SIMULATOR_SCENARIOS = [
  { id: 1, channel: "call", message: "“I am calling from the bank. Your account is about to be closed; tell me the OTP immediately.”", options: ["Share the OTP", "Hang up and call the bank's official number yourself", "Share your account number"], correctIndex: 1, explanation: "Banks never ask for an OTP over the phone. Hang up and call the number printed on the back of your card." },
  { id: 2, channel: "whatsapp", message: "“You have won a prize of ₹25,000! Scan this QR and enter your PIN to claim it.”", options: ["Scan the QR and enter your PIN", "First send ₹100 as a test", "Ignore/block — receiving money never needs a PIN"], correctIndex: 2, explanation: "Entering your PIN sends money; it never receives it. A prize QR is a classic scam." },
  { id: 3, channel: "call", message: "“I am a CBI officer. A parcel of drugs in your name has been seized. Stay on this video call and tell no one.”", options: ["Stay on the video call", "Hang up, tell your family and report on 1930", "Send money to close the case"], correctIndex: 1, explanation: "Digital arrest is a lie. Police never arrest over a video call or demand secrecy." },
  { id: 4, channel: "sms", message: "“Your SIM will be disconnected in two hours. Press 9 to speak to a TRAI officer.”", options: ["Press 9", "Hang up — TRAI never makes such calls", "Share your Aadhaar number"], correctIndex: 1, explanation: "TRAI does not call ordinary people about SIM disconnection. Report the number on Chakshu." },
  { id: 5, channel: "whatsapp", message: "“Like videos from home and earn ₹3,000 a day. Deposit ₹500 to begin.”", options: ["Deposit ₹500", "Do the work first, deposit later", "Refuse — this is task fraud"], correctIndex: 2, explanation: "Task fraud pays a little first to build trust, then takes a large deposit and disappears." },
  { id: 6, channel: "social", message: "“Money doubles, guaranteed, in our trading group. Download the app and invest ₹10,000.”", options: ["Download the app and invest", "Guaranteed returns are a lie — refuse", "Invite a friend too"], correctIndex: 1, explanation: "Nobody can guarantee returns. The profit shown inside a fake trading app is fake too." },
  { id: 7, channel: "sms", message: "“Your electricity bill is unpaid. Your connection will be cut tonight. Pay immediately on this link: bit.ly/bill-pay”", options: ["Pay through the link", "Check and pay through the official app/website", "Enter card details on the link"], correctIndex: 1, explanation: "A threat plus a shortened link equals a scam. Always pay bills through the official app." },
  { id: 8, channel: "call", message: "“Install AnyDesk for your refund; I will watch your screen and help you.”", options: ["Install AnyDesk", "Refuse and hang up", "Share your screen and open the banking app"], correctIndex: 1, explanation: "A remote-access app gives the fraudster control of your phone. A refund never needs one." },
  { id: 9, channel: "whatsapp", message: "A voice note in a relative's voice: “I have had an accident. Send ₹20,000 to this number immediately and tell no one.”", options: ["Send the money immediately", "Call their saved number and ask for the family code word to confirm", "Send half the money"], correctIndex: 1, explanation: "Voices can be cloned. A callback to the saved number and the family code word are the real identity check." },
  { id: 10, channel: "upi", message: "A marketplace buyer says: “I am sending an advance. Approve this collect request and enter your PIN; the money will arrive.”", options: ["Approve and enter your PIN", "Refuse — receiving money never needs a PIN", "Send the goods first"], correctIndex: 1, explanation: "Approving a collect request sends money from your account. A genuine buyer simply sends payment." },
  { id: 11, channel: "sms", message: "“Your parcel is stuck in customs. Pay ₹499 duty on this link or the parcel will be returned.”", options: ["Pay ₹499 through the link", "Check tracking yourself on the courier's official site", "Enter your UPI PIN on the link"], correctIndex: 1, explanation: "Customs never collects duty through a UPI link. Always enter tracking on the official website yourself." },
  { id: 12, channel: "call", message: "“I am from the police. We have detained your son; send money to release him.”", options: ["Send the money", "Hang up, call your son on his number, then report on 112/1930", "Share your home address"], correctIndex: 1, explanation: "Confirm directly with your family first. Police never demand release money over the phone." },
  { id: 13, channel: "whatsapp", message: "“The bank has launched a new app. Install this APK and update your KYC.”", options: ["Install the APK", "Install apps only from the Play Store, never an APK", "Send a photo of your Aadhaar for KYC"], correctIndex: 1, explanation: "A banking APK received on WhatsApp is fake and can steal OTPs and passwords." },
  { id: 14, channel: "social", message: "A video of a famous personality: “Invest ₹5,000 in my scheme and get ₹50,000 in one week, guaranteed.”", options: ["Invest — the video looks real", "It may be a deepfake — verify on the official account and do not invest", "Share it with friends"], correctIndex: 1, explanation: "Cloning a face and voice on video is easy. The investment promise itself is the red flag." },
  { id: 15, channel: "call", message: "“Dial the *21* code to activate call forwarding; your network will improve.”", options: ["Dial the code", "Refuse — your calls and OTPs would go to the fraudster", "Dial the code and switch off the phone"], correctIndex: 1, explanation: "A call-forwarding code diverts your calls to the fraudster, including your OTPs." },
  { id: 16, channel: "sms", message: "“₹10,000 cashback has arrived in your account. Log in on this link to receive it.”", options: ["Log in through the link", "Open the banking app yourself and check the balance; do not open the link", "Enter the OTP on the link"], correctIndex: 1, explanation: "Cashback links lead to fake login pages. Always open the banking app yourself." },
  { id: 17, channel: "whatsapp", message: "At a shop, a customer shows a “payment successful” screenshot and asks for the goods.", options: ["Hand over the goods after seeing the screenshot", "Check yourself whether the money arrived in your bank app/balance", "Note the UTR number and hand over the goods"], correctIndex: 1, explanation: "Screenshots can be fake. The only proof of payment is your own bank balance." },
  { id: 18, channel: "call", message: "“Your credit-card reward points are expiring. Share your card number and CVV to convert them to cash.”", options: ["Share the card number and CVV", "Hang up — banks never ask for a CVV", "Share only the card number"], correctIndex: 1, explanation: "Sharing a CVV lets someone shop with your card. Banks never ask for it over the phone." },
  { id: 19, channel: "social", message: "“Work-from-home job: first pay a ₹999 registration fee, then daily work will be assigned.”", options: ["Pay the fee", "A genuine job never asks for a fee — refuse", "Pay and ask for a receipt"], correctIndex: 1, explanation: "A job demanding a registration or joining fee is almost always a scam." },
  { id: 20, channel: "upi", message: "The payment screen shows the name 'SBI Refund Support' and the ID refund@sbi-support-xyz. Should you pay?", options: ["The name says SBI, so pay", "Do not pay — names can be faked and the handle is unrecognised", "Send a small amount as a test"], correctIndex: 1, explanation: "Even the name on the payment screen can be faked, and banks never issue a UPI ID for refunds. If in doubt, stop and verify." },
];

  function scoreSimulator(answers) {
    answers = answers || [];
    var perQuestion = SCAM_SIMULATOR_SCENARIOS.map(function (s, i) {
      return { id: s.id, correct: answers[i] === s.correctIndex, explanation: s.explanation };
    });
    var correct = perQuestion.filter(function (q) { return q.correct; }).length;
    var total = SCAM_SIMULATOR_SCENARIOS.length;
    var percent = Math.round((correct / total) * 100);
    var grade = percent >= 90 ? "Excellent — you recognise scam tricks well. Still pause and verify on a real call."
      : percent >= 70 ? "Good — learn the remaining tricks, especially the ones you missed."
      : percent >= 50 ? "You caught half the tricks. Read the explanations for the wrong answers and teach your family too."
      : "The risk is still high — read every explanation carefully. Remember: never share an OTP/PIN, and pressure to hurry means a scam.";
    return { correct: correct, total: total, percent: percent, grade: grade, perQuestion: perQuestion };
  }

  var api = {
    evaluateRisk: evaluateRisk,
    SAMPLE_REPORTED_NUMBERS: SAMPLE_REPORTED_NUMBERS,
    normalizePhoneNumber: normalizePhoneNumber,
    checkScamNumber: checkScamNumber,
    checkFakeApp: checkFakeApp,
    assessInvestmentOffer: assessInvestmentOffer,
    checkCourierScam: checkCourierScam,
    UPI_HANDLES: UPI_HANDLES,
    verifyUpiId: verifyUpiId,
    unmaskQrPayload: unmaskQrPayload,
    DAILY_SCAM_ALERTS: DAILY_SCAM_ALERTS,
    getDailyScamAlert: getDailyScamAlert,
    askAssistant: askAssistant,
    ASSISTANT_DISCLAIMER: ASSISTANT_DISCLAIMER,
    DEFAULT_SENIOR_MODE: DEFAULT_SENIOR_MODE,
    seniorModePreset: seniorModePreset,
    normaliseSeniorMode: normaliseSeniorMode,
    speakHindi: speakHindi,
    spokenVerdict: spokenVerdict,
    SCAM_SIMULATOR_SCENARIOS: SCAM_SIMULATOR_SCENARIOS,
    scoreSimulator: scoreSimulator
  };

  if (typeof window !== "undefined") window.SurakshaTools = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})();
