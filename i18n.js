/*
 * SurakshaAI website i18n (feature 50) — plain-JS port of I18N_STRINGS in
 * src/lib/features-pro.ts (the single source; regenerate this file from it
 * when strings change). hi/en are full; bn/ta/te/mr carry key strings and
 * fall back to English for the rest. No network requests; the chosen
 * language is remembered in localStorage only.
 *
 * Usage in HTML:
 *   <h2 data-i18n="checkerTitle"></h2>
 *   <input data-i18n-placeholder="urlPlaceholder">
 *   <button data-i18n-aria-label="checkLink"></button>
 *   <div data-i18n-switcher></div>   <!-- language <select> is built here -->
 * Then: SurakshaI18n.init();  // or SurakshaI18n.setLanguage("hi")
 */
(function () {
  "use strict";

  var STRINGS = {
  "en": {
    "appName": "SurakshaAI",
    "tagline": "Free scam checker — runs on your phone, nothing is sent anywhere",
    "checkerTitle": "Check a suspicious link or message",
    "checkerSubtitle": "Paste it here first. Click later.",
    "urlLabel": "Suspicious link (URL)",
    "urlPlaceholder": "Paste the link, e.g. sbi-kyc-update.xyz",
    "checkLink": "Check link",
    "messageLabel": "Suspicious message (SMS / WhatsApp)",
    "messagePlaceholder": "Paste the full message here…",
    "checkMessage": "Check message",
    "resultSafe": "Looks safe — no scam signal found",
    "resultSuspicious": "Suspicious — be careful",
    "resultDangerous": "Dangerous — do not click or pay",
    "riskScore": "Risk score",
    "disclaimer": "This is a heuristic check, not a guarantee. When in doubt, open your bank's official app yourself.",
    "emergencyTitle": "Money already gone?",
    "call1930": "Call 1930 immediately (cyber fraud helpline)",
    "otpWarning": "Never share OTP, PIN or CVV — banks never ask.",
    "digitalArrestWarning": "Police never arrest on a video call. Hang up and tell your family.",
    "qrWarning": "Scanning a QR sends money, it never receives a refund.",
    "familyTitle": "Family Shield",
    "familySubtitle": "Keep your family's safety status in one place",
    "proTitle": "SurakshaAI Pro",
    "proLaunchingSoon": "Pro launching soon",
    "proNote": "Core safety features stay free forever.",
    "installTitle": "Install SurakshaAI",
    "privacyNote": "100% on-device. Your links and messages never leave this phone.",
    "language": "Language",
    "checkAgain": "Check another",
    "shareResult": "Share this warning",
    "helplineNote": "Complaint: cybercrime.gov.in · Helpline: 1930"
  },
  "hi": {
    "appName": "SurakshaAI — सुरक्षा AI",
    "tagline": "Muft scam checker — phone par hi chalta hai, kuch bahar nahi jata",
    "checkerTitle": "Shak wala link ya message check karo",
    "checkerSubtitle": "Pehle yahan paste karo. Click baad me.",
    "urlLabel": "Shak wala link (URL)",
    "urlPlaceholder": "Link paste karo, jaise sbi-kyc-update.xyz",
    "checkLink": "Link check karo",
    "messageLabel": "Shak wala message (SMS / WhatsApp)",
    "messagePlaceholder": "Pura message yahan paste karo…",
    "checkMessage": "Message check karo",
    "resultSafe": "Theek lag raha hai — koi scam signal nahi mila",
    "resultSuspicious": "Shak hai — sambhal kar",
    "resultDangerous": "Khatarnak hai — click ya payment bilkul mat karo",
    "riskScore": "Risk score",
    "disclaimer": "Ye ek anumaan wala check hai, guarantee nahi. Shak ho to bank ka official app khud kholo.",
    "emergencyTitle": "Paise chale gaye?",
    "call1930": "Turant 1930 par call karo (cyber fraud helpline)",
    "otpWarning": "OTP, PIN ya CVV kisi ko mat do — bank kabhi nahi maangta.",
    "digitalArrestWarning": "Police video call par arrest nahi karti. Phone kaato, ghar walo ko batao.",
    "qrWarning": "QR scan karne se paisa jata hai, refund kabhi nahi aata.",
    "familyTitle": "Family Shield",
    "familySubtitle": "Parivaar ki suraksha sthiti ek jagah",
    "proTitle": "SurakshaAI Pro",
    "proLaunchingSoon": "Pro launching soon",
    "proNote": "Core safety features hamesha muft rahenge.",
    "installTitle": "SurakshaAI install karo",
    "privacyNote": "100% phone par. Aapke link/message is phone se bahar nahi jate.",
    "language": "Bhasha",
    "checkAgain": "Ek aur check karo",
    "shareResult": "Ye chetaavni share karo",
    "helplineNote": "Complaint: cybercrime.gov.in · Helpline: 1930"
  },
  "bn": {
    "appName": "SurakshaAI",
    "tagline": "বিনামূল্যে স্ক্যাম চেকার — ফোনেই চলে, কিছুই বাইরে যায় না",
    "checkerTitle": "সন্দেহজনক লিঙ্ক বা মেসেজ যাচাই করুন",
    "checkLink": "লিঙ্ক যাচাই করুন",
    "checkMessage": "মেসেজ যাচাই করুন",
    "resultSafe": "নিরাপদ মনে হচ্ছে — কোনো স্ক্যাম সংকেত পাওয়া যায়নি",
    "resultSuspicious": "সন্দেহজনক — সাবধান থাকুন",
    "resultDangerous": "বিপজ্জনক — ক্লিক বা পেমেন্ট করবেন না",
    "emergencyTitle": "টাকা চলে গেছে?",
    "call1930": "এখনই 1930-এ কল করুন (সাইবার জালিয়াতি হেল্পলাইন)",
    "otpWarning": "OTP, PIN বা CVV কাউকে দেবেন না — ব্যাংক কখনো চায় না।",
    "qrWarning": "QR স্ক্যান করলে টাকা যায়, রিফান্ড আসে না।",
    "proLaunchingSoon": "Pro শীঘ্রই আসছে",
    "language": "ভাষা"
  },
  "ta": {
    "appName": "SurakshaAI",
    "tagline": "இலவச மோசடி சோதனை — உங்கள் போனிலேயே இயங்கும், எதுவும் வெளியே செல்லாது",
    "checkerTitle": "சந்தேகமான இணைப்பு அல்லது செய்தியைச் சோதிக்கவும்",
    "checkLink": "இணைப்பைச் சோதி",
    "checkMessage": "செய்தியைச் சோதி",
    "resultSafe": "பாதுகாப்பாகத் தெரிகிறது — மோசடி அறிகுறி இல்லை",
    "resultSuspicious": "சந்தேகம் — கவனமாக இருங்கள்",
    "resultDangerous": "ஆபத்து — கிளிக் செய்யவோ பணம் செலுத்தவோ வேண்டாம்",
    "emergencyTitle": "பணம் போய்விட்டதா?",
    "call1930": "உடனே 1930-ஐ அழைக்கவும் (சைபர் மோசடி உதவி எண்)",
    "otpWarning": "OTP, PIN, CVV யாருக்கும் கொடுக்காதீர்கள் — வங்கி கேட்காது.",
    "qrWarning": "QR ஸ்கேன் செய்தால் பணம் போகும், ரீஃபண்ட் வராது.",
    "proLaunchingSoon": "Pro விரைவில் வருகிறது",
    "language": "மொழி"
  },
  "te": {
    "appName": "SurakshaAI",
    "tagline": "ఉచిత స్కామ్ చెకర్ — మీ ఫోన్‌లోనే నడుస్తుంది, ఏదీ బయటకు వెళ్లదు",
    "checkerTitle": "అనుమానాస్పద లింక్ లేదా మెసేజ్‌ను తనిఖీ చేయండి",
    "checkLink": "లింక్ తనిఖీ చేయి",
    "checkMessage": "మెసేజ్ తనిఖీ చేయి",
    "resultSafe": "సురక్షితంగా ఉంది — స్కామ్ సంకేతం కనబడలేదు",
    "resultSuspicious": "అనుమానం — జాగ్రత్తగా ఉండండి",
    "resultDangerous": "ప్రమాదం — క్లిక్ చేయవద్దు, డబ్బు పంపవద్దు",
    "emergencyTitle": "డబ్బు పోయిందా?",
    "call1930": "వెంటనే 1930కు కాల్ చేయండి (సైబర్ మోసం హెల్ప్‌లైన్)",
    "otpWarning": "OTP, PIN, CVV ఎవరికీ ఇవ్వవద్దు — బ్యాంకు ఎప్పుడూ అడగదు.",
    "qrWarning": "QR స్కాన్ చేస్తే డబ్బు వెళ్తుంది, రీఫండ్ రాదు.",
    "proLaunchingSoon": "Pro త్వరలో వస్తోంది",
    "language": "భాష"
  },
  "mr": {
    "appName": "SurakshaAI",
    "tagline": "मोफत स्कॅम चेकर — फोनवरच चालते, काहीही बाहेर जात नाही",
    "checkerTitle": "संशयास्पद लिंक किंवा मेसेज तपासा",
    "checkLink": "लिंक तपासा",
    "checkMessage": "मेसेज तपासा",
    "resultSafe": "सुरक्षित वाटते — स्कॅमचा संकेत सापडला नाही",
    "resultSuspicious": "संशय आहे — काळजी घ्या",
    "resultDangerous": "धोकादायक — क्लिक किंवा पेमेंट करू नका",
    "emergencyTitle": "पैसे गेले का?",
    "call1930": "लगेच 1930 वर कॉल करा (सायबर फसवणूक हेल्पलाइन)",
    "otpWarning": "OTP, PIN किंवा CVV कोणालाही देऊ नका — बँक कधीही मागत नाही.",
    "qrWarning": "QR स्कॅन केल्याने पैसे जातात, रिफंड येत नाही.",
    "proLaunchingSoon": "Pro लवकरच येत आहे",
    "language": "भाषा"
  }
};

  var LANGUAGES = [
    { code: "hi", nativeName: "\u0939\u093f\u0928\u094d\u0926\u0940", coverage: "full" },
    { code: "en", nativeName: "English", coverage: "full" },
    { code: "bn", nativeName: "\u09ac\u09be\u0982\u09b2\u09be", coverage: "key-strings" },
    { code: "ta", nativeName: "\u0ba4\u0bae\u0bbf\u0bb4\u0bcd", coverage: "key-strings" },
    { code: "te", nativeName: "\u0c24\u0c46\u0c32\u0c41\u0c17\u0c41", coverage: "key-strings" },
    { code: "mr", nativeName: "\u092e\u0930\u093e\u0920\u0940", coverage: "key-strings" }
  ];
  var STORAGE_KEY = "suraksha-lang";
  var current = "en";

  function resolveLanguage(input) {
    if (!input) return "en";
    var code = String(input).trim().toLowerCase().split(/[-_]/)[0];
    for (var i = 0; i < LANGUAGES.length; i++) {
      if (LANGUAGES[i].code === code) return code;
    }
    return "en";
  }

  function t(lang, key, vars) {
    var code = resolveLanguage(lang);
    var text = (STRINGS[code] && STRINGS[code][key]) || STRINGS.en[key] || key;
    if (vars) {
      Object.keys(vars).forEach(function (name) {
        text = text.split("{" + name + "}").join(String(vars[name]));
      });
    }
    return text;
  }

  function apply(root, lang) {
    root = root || document;
    var code = resolveLanguage(lang || current);
    current = code;
    root.querySelectorAll("[data-i18n]").forEach(function (el) {
      el.textContent = t(code, el.getAttribute("data-i18n"));
    });
    root.querySelectorAll("[data-i18n-placeholder]").forEach(function (el) {
      el.setAttribute("placeholder", t(code, el.getAttribute("data-i18n-placeholder")));
    });
    root.querySelectorAll("[data-i18n-aria-label]").forEach(function (el) {
      el.setAttribute("aria-label", t(code, el.getAttribute("data-i18n-aria-label")));
    });
    if (root === document && document.documentElement) {
      document.documentElement.lang = code;
    }
    root.querySelectorAll("[data-i18n-switcher] select").forEach(function (sel) {
      sel.value = code;
    });
    return code;
  }

  function buildSwitcher(root) {
    (root || document).querySelectorAll("[data-i18n-switcher]").forEach(function (host) {
      if (host.querySelector("select")) return;
      var sel = document.createElement("select");
      sel.setAttribute("aria-label", t(current, "language"));
      LANGUAGES.forEach(function (l) {
        var opt = document.createElement("option");
        opt.value = l.code;
        opt.textContent = l.nativeName;
        sel.appendChild(opt);
      });
      sel.value = current;
      sel.addEventListener("change", function () { setLanguage(sel.value); });
      host.appendChild(sel);
    });
  }

  function setLanguage(lang) {
    var code = apply(document, lang);
    try { localStorage.setItem(STORAGE_KEY, code); } catch (e) { /* private mode */ }
    return code;
  }

  function init() {
    var saved = null;
    try { saved = localStorage.getItem(STORAGE_KEY); } catch (e) { /* ignore */ }
    current = resolveLanguage(saved || (navigator.language || "en"));
    buildSwitcher(document);
    apply(document, current);
    return current;
  }

  var api = {
    strings: STRINGS,
    languages: LANGUAGES,
    resolveLanguage: resolveLanguage,
    t: t,
    apply: apply,
    buildSwitcher: buildSwitcher,
    setLanguage: setLanguage,
    init: init,
    current: function () { return current; }
  };

  if (typeof window !== "undefined") window.SurakshaI18n = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})();
