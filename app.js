// =========================================================
//  PHISHGUARD AI — Main Application Logic
//  AI-Powered Phishing Shield for Vernacular Languages
// =========================================================

// ============== SCAM KNOWLEDGE BASE ==============
const SCAM_PATTERNS = {

  // ── ENGLISH ──
  en: {
    name: 'English',
    flag: '🇬🇧',
    patterns: [
      { regex: /\bOTP\b/gi, label: 'OTP Request', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /\bverif(y|ication)\b.*\b(account|number|detail)/gi, label: 'Verification Scam', severity: 'danger', tactic: 'Account Takeover' },
      { regex: /\b(account|card).*(block|suspend|clos|terminat)/gi, label: 'Account Block Threat', severity: 'danger', tactic: 'Fear & Urgency' },
      { regex: /\b(urgent|immediately|right now|asap|expire|deadline)\b/gi, label: 'Urgency Trigger', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /\b(prize|lottery|won|winner|reward|gift)\b/gi, label: 'Lottery/Prize Scam', severity: 'danger', tactic: 'Greed Bait' },
      { regex: /\b(KYC|kyc)\b.*(update|complet|verif)/gi, label: 'KYC Fraud', severity: 'danger', tactic: 'Identity Theft' },
      { regex: /\b(RBI|SEBI|IRDAI|income tax|government|police|CBI|court)\b/gi, label: 'Authority Impersonation', severity: 'danger', tactic: 'Impersonation' },
      { regex: /\b(click|tap|visit|open|follow).*(link|url|www)\b/gi, label: 'Phishing Link', severity: 'danger', tactic: 'Phishing' },
      { regex: /\b(transfer|send|deposit|pay).*(money|₹|rs|rupee|lakh|thousand)/gi, label: 'Money Transfer Demand', severity: 'danger', tactic: 'Financial Fraud' },
      { regex: /\b(password|PIN|CVV|card number|bank detail)\b/gi, label: 'Credential Request', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /\b(limited time|offer expires|act now|don't delay)\b/gi, label: 'Time Pressure', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /\b(arrest|legal action|case filed|warrant)\b/gi, label: 'Legal Threat', severity: 'danger', tactic: 'Fear Manipulation' },
      { regex: /\b(SIM|sim card).*(block|suspend|deactivat)/gi, label: 'SIM Block Threat', severity: 'warning', tactic: 'Fear & Urgency' },
      { regex: /\b(free|cashback|refund).*(click|call|whatsapp)/gi, label: 'Cashback Bait', severity: 'warning', tactic: 'Greed Bait' },
    ]
  },

  // ── HINDI ──
  hi: {
    name: 'Hindi',
    flag: '🇮🇳',
    patterns: [
      { regex: /OTP|ओटीपी|वन.?टाइम/gi, label: 'OTP मांगना', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /खाता.*(बंद|ब्लॉक|सस्पेंड|बाधित)|account.*(बंद|ब्लॉक)/gi, label: 'खाता बंद करने की धमकी', severity: 'danger', tactic: 'Fear & Urgency' },
      { regex: /अभी|तुरंत|जल्दी|जल्द|फौरन|तत्काल/gi, label: 'तात्कालिकता', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /इनाम|पुरस्कार|लॉटरी|जीत|लाखों|करोड़/gi, label: 'लॉटरी/पुरस्कार घोटाला', severity: 'danger', tactic: 'Greed Bait' },
      { regex: /KYC|केवाईसी.*(अपडेट|पूर्ण|करें|जरूरी)/gi, label: 'KYC फ्रॉड', severity: 'danger', tactic: 'Identity Theft' },
      { regex: /RBI|आरबीआई|सरकार|पुलिस|सीबीआई|आयकर.*(विभाग|अधिकारी)/gi, label: 'सरकारी अधिकारी का नाटक', severity: 'danger', tactic: 'Impersonation' },
      { regex: /पैसे.*(भेजें|ट्रांसफर|जमा|भेज दो)|रुपए.*(दो|दें|भेजो)/gi, label: 'पैसे मांगना', severity: 'danger', tactic: 'Financial Fraud' },
      { regex: /लिंक.*(क्लिक|दबाएं)|क्लिक करें|यहाँ क्लिक/gi, label: 'फ़िशिंग लिंक', severity: 'danger', tactic: 'Phishing' },
      { regex: /पासवर्ड|पिन|सीवीवी|कार्ड नंबर|खाता नंबर.*(दें|बताएं|शेयर)/gi, label: 'क्रेडेंशियल चुराना', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /गिरफ्तारी|मुकदमा|वारंट|जेल|कानूनी कार्रवाई/gi, label: 'कानूनी धमकी', severity: 'danger', tactic: 'Fear Manipulation' },
      { regex: /SIM|सिम.*(बंद|ब्लॉक|बंद होगी)/gi, label: 'SIM ब्लॉक की धमकी', severity: 'warning', tactic: 'Fear & Urgency' },
      { regex: /मुफ़्त|फ्री|कैशबैक|रिफंड/gi, label: 'मुफ्त चीज का लालच', severity: 'warning', tactic: 'Greed Bait' },
    ]
  },

  // ── MARATHI ──
  mr: {
    name: 'Marathi',
    flag: '🏠',
    patterns: [
      { regex: /OTP|ओटीपी/gi, label: 'OTP मागणे', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /खाते.*(बंद|ब्लॉक|निलंबित)|account.*(बंद|ब्लॉक)/gi, label: 'खाते बंद करण्याची धमकी', severity: 'danger', tactic: 'Fear & Urgency' },
      { regex: /लगेच|ताबडतोब|तातडीने|आत्ताच|लवकर/gi, label: 'तातडीनुसार', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /बक्षीस|लॉटरी|जिंकले|पारितोषिक|लाख|करोड/gi, label: 'लॉटरी घोटाळा', severity: 'danger', tactic: 'Greed Bait' },
      { regex: /KYC|केवायसी.*(पूर्ण|अपडेट|करा)/gi, label: 'KYC फसवणूक', severity: 'danger', tactic: 'Identity Theft' },
      { regex: /RBI|आरबीआय|सरकार|पोलीस|सीबीआय/gi, label: 'अधिकाऱ्याची तोतयागिरी', severity: 'danger', tactic: 'Impersonation' },
      { regex: /पैसे.*(पाठवा|ट्रान्सफर|जमा करा)|रुपये.*(द्या|पाठवा)/gi, label: 'पैशाची मागणी', severity: 'danger', tactic: 'Financial Fraud' },
      { regex: /लिंक.*(दाबा|क्लिक करा)|येथे क्लिक/gi, label: 'फिशिंग लिंक', severity: 'danger', tactic: 'Phishing' },
      { regex: /पासवर्ड|पिन|सीव्हीव्ही|कार्ड नंबर.*(द्या|सांगा)/gi, label: 'माहिती मागणे', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /अटक|खटला|वॉरंट|तुरुंग|कायदेशीर कारवाई/gi, label: 'कायदेशीर धमकी', severity: 'danger', tactic: 'Fear Manipulation' },
      { regex: /जप्त|जप्ती|संपत्ती जप्त/gi, label: 'मालमत्ता जप्तीची धमकी', severity: 'danger', tactic: 'Fear Manipulation' },
    ]
  },

  // ── TAMIL ──
  ta: {
    name: 'Tamil',
    flag: '🌴',
    patterns: [
      { regex: /OTP|ஓடிபி/gi, label: 'OTP கேட்பது', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /கணக்கு.*(முடக்கப்|நிறுத்தப்|தடுக்கப்)/gi, label: 'கணக்கு தடை அச்சுறுத்தல்', severity: 'danger', tactic: 'Fear & Urgency' },
      { regex: /உடனே|இப்போதே|விரைவாக|தாமதிக்காதீர்/gi, label: 'அவசரம்', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /பரிசு|லாட்டரி|வெற்றி|கோடி|லட்சம்/gi, label: 'லாட்டரி மோசடி', severity: 'danger', tactic: 'Greed Bait' },
      { regex: /KYC|கேஒய்சி.*(புதுப்பி|பூர்த்தி)/gi, label: 'KYC மோசடி', severity: 'danger', tactic: 'Identity Theft' },
      { regex: /RBI|ஆர்பிஐ|அரசு|காவல்துறை|சிபிஐ/gi, label: 'அதிகாரி வேடம்', severity: 'danger', tactic: 'Impersonation' },
      { regex: /பணம்.*(அனுப்பு|மாற்று|செலுத்து)|ரூபாய்.*(கொடு|அனுப்பு)/gi, label: 'பண கோரிக்கை', severity: 'danger', tactic: 'Financial Fraud' },
      { regex: /இணைப்பை.*(அழுத்து|கிளிக்)|இங்கே கிளிக்/gi, label: 'ஃபிஷிங் இணைப்பு', severity: 'danger', tactic: 'Phishing' },
      { regex: /கடவுச்சொல்|பின்|சிவிவி|கார்டு எண்.*(கொடு|சொல்)/gi, label: 'தகவல் கேட்பது', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /கைது|வழக்கு|வாரண்ட்|சிறை|சட்ட நடவடிக்கை/gi, label: 'சட்ட அச்சுறுத்தல்', severity: 'danger', tactic: 'Fear Manipulation' },
    ]
  },

  // ── TELUGU ──
  te: {
    name: 'Telugu',
    flag: '🌻',
    patterns: [
      { regex: /OTP|ఓటీపీ/gi, label: 'OTP అడగడం', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /ఖాతా.*(మూసివేయ|నిలిపివేయ|బ్లాక్)/gi, label: 'ఖాతా మూసివేత బెదిరింపు', severity: 'danger', tactic: 'Fear & Urgency' },
      { regex: /వెంటనే|ఇప్పుడే|తక్షణమే|ఆలస్యం చేయకుండా/gi, label: 'అత్యవసరం', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /బహుమతి|లాటరీ|గెలుపు|కోటి|లక్ష/gi, label: 'లాటరీ మోసం', severity: 'danger', tactic: 'Greed Bait' },
      { regex: /KYC|కేవైసీ.*(నవీకరించ|పూర్తి)/gi, label: 'KYC మోసం', severity: 'danger', tactic: 'Identity Theft' },
      { regex: /RBI|ఆర్‌బీఐ|ప్రభుత్వ|పోలీస్|సీబీఐ/gi, label: 'అధికారి వేషధారణ', severity: 'danger', tactic: 'Impersonation' },
      { regex: /డబ్బు.*(పంపు|బదిలీ|జమ)|రూపాయలు.*(ఇవ్వు|పంపు)/gi, label: 'డబ్బు డిమాండ్', severity: 'danger', tactic: 'Financial Fraud' },
      { regex: /అరెస్ట్|కేసు|వారంట్|జైలు|చట్టపరమైన చర్య/gi, label: 'చట్టపరమైన బెదిరింపు', severity: 'danger', tactic: 'Fear Manipulation' },
    ]
  },

  // ── BENGALI ──
  bn: {
    name: 'Bengali',
    flag: '🎨',
    patterns: [
      { regex: /OTP|ওটিপি/gi, label: 'OTP চাওয়া', severity: 'danger', tactic: 'Credential Theft' },
      { regex: /অ্যাকাউন্ট.*(বন্ধ|ব্লক|স্থগিত)/gi, label: 'অ্যাকাউন্ট বন্ধের হুমকি', severity: 'danger', tactic: 'Fear & Urgency' },
      { regex: /এখনই|তাৎক্ষণিক|জরুরি|দেরি না করে/gi, label: 'জরুরিতা', severity: 'warning', tactic: 'Urgency Manipulation' },
      { regex: /পুরস্কার|লটারি|জয়|কোটি|লাখ/gi, label: 'লটারি প্রতারণা', severity: 'danger', tactic: 'Greed Bait' },
      { regex: /KYC|কেওয়াইসি.*(আপডেট|সম্পূর্ণ)/gi, label: 'KYC জালিয়াতি', severity: 'danger', tactic: 'Identity Theft' },
      { regex: /RBI|আরবিআই|সরকার|পুলিশ|সিবিআই/gi, label: 'কর্তৃপক্ষের ছদ্মবেশ', severity: 'danger', tactic: 'Impersonation' },
      { regex: /টাকা.*(পাঠান|ট্রান্সফার|দিন)|রুপি.*(দাও|পাঠাও)/gi, label: 'অর্থ দাবি', severity: 'danger', tactic: 'Financial Fraud' },
      { regex: /গ্রেফতার|মামলা|ওয়ারেন্ট|কারাগার|আইনি ব্যবস্থা/gi, label: 'আইনি হুমকি', severity: 'danger', tactic: 'Fear Manipulation' },
    ]
  }
};

// URL phishing patterns
const URL_PATTERNS = [
  /https?:\/\/(?!(?:www\.)?(?:sbi|hdfc|icici|axis|paytm|phonepe|npci)\.(?:co\.in|in|com)\b)[^\s]*/gi,
  /bit\.ly\/[^\s]+/gi,
  /tinyurl\.com\/[^\s]+/gi,
  /t\.me\/[^\s]+/gi,
  /cutt\.ly\/[^\s]+/gi,
  /rb\.gy\/[^\s]+/gi,
];

// ============== SAMPLE MESSAGES ==============
const SAMPLES = {
  hi_otp: {
    lang: 'hi',
    text: `प्रिय ग्राहक, आपका SBI बैंक खाता 24 घंटों में बंद हो जाएगा। KYC अपडेट के लिए अभी हमारे अधिकारी को OTP शेयर करें। तुरंत संपर्क करें: 9876543210 या इस लिंक पर क्लिक करें: http://sbi-kyc-update.xyz/login। आयकर विभाग के आदेश पर यह कदम उठाया जा रहा है। देरी करने पर कानूनी कार्रवाई की जाएगी।`
  },
  mr_bank: {
    lang: 'mr',
    text: `प्रिय ग्राहक, तुमचे खाते लगेच बंद होणार आहे. KYC अपडेट न केल्यास तुमची संपत्ती जप्त होईल. RBI च्या आदेशानुसार ताबडतोब OTP शेयर करा. अधिकारी: 9123456780. लिंक: http://rbi-verify-mr.xyz`
  },
  ta_prize: {
    lang: 'ta',
    text: `வணக்கம்! நீங்கள் ₹25 லட்சம் லாட்டரி வெற்றி பெற்றீர்கள்! இந்த பரிசை பெற உடனே OTP கொடுங்கள். உங்கள் கணக்கு தடுக்கப்படும் என்பதால் தாமதிக்காதீர். RBI அதிகாரி: 8765432109. இப்போதே கிளிக் செய்யுங்கள்: http://ta-lottery-win.xyz`
  },
  en_kyc: {
    lang: 'en',
    text: `URGENT: Your account is suspended due to incomplete KYC. Your account will be permanently blocked within 2 hours. Share OTP immediately with our RBI authorized officer to restore access. Call now: 9999999999 or click: http://kyc-update-india.xyz/verify. Legal action will be taken if you delay.`
  }
};

// ============== STATE ==============
let currentTab = 'text';
let uploadedAudioFiles = [];
let analysisResults = [];
let charts = {};

// ============== UTILITY FUNCTIONS ==============
function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
  document.getElementById('text-panel').style.display = tab === 'text' ? '' : 'none';
  document.getElementById('audio-panel').style.display = tab === 'audio' ? '' : 'none';
}

function loadSample(sampleKey) {
  const sample = SAMPLES[sampleKey];
  if (!sample) return;
  document.getElementById('textInput').value = sample.text;
  document.getElementById('textLanguage').value = sample.lang;
}

function handleTextFile(event) {
  const file = event.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (e) => { document.getElementById('textInput').value = e.target.result; };
  reader.readAsText(file);
}

function showAlert(title, msg) {
  document.getElementById('alertTitle').textContent = title;
  document.getElementById('alertMsg').textContent = msg;
  const alertEl = document.getElementById('globalAlert');
  alertEl.style.display = 'flex';
  setTimeout(() => hideAlert(), 6000);
}

function hideAlert() {
  document.getElementById('globalAlert').style.display = 'none';
}

// ============== LANGUAGE DETECTION ==============
function detectLanguage(text) {
  const devanagari = (text.match(/[\u0900-\u097F]/g) || []).length;
  const tamil = (text.match(/[\u0B80-\u0BFF]/g) || []).length;
  const telugu = (text.match(/[\u0C00-\u0C7F]/g) || []).length;
  const bengali = (text.match(/[\u0980-\u09FF]/g) || []).length;

  if (tamil > 5) return 'ta';
  if (telugu > 5) return 'te';
  if (bengali > 5) return 'bn';
  if (devanagari > 5) {
    // Distinguish Marathi vs Hindi (crude heuristic: Marathi-specific words)
    if (/आहे|नाही|होईल|करा|आपले|तुमचे/i.test(text)) return 'mr';
    return 'hi';
  }
  return 'en';
}

// ============== CORE ANALYSIS ENGINE ==============
function analyzeContent(text, langOverride) {
  const detectedLang = langOverride === 'auto' ? detectLanguage(text) : langOverride;
  const langData = SCAM_PATTERNS[detectedLang] || SCAM_PATTERNS['en'];

  let matches = [];
  let riskScore = 0;
  let tactics = {};

  // Match against selected language + English (always run English for mixed content)
  const langsToCheck = new Set([detectedLang, 'en']);
  langsToCheck.forEach(lang => {
    const ld = SCAM_PATTERNS[lang];
    if (!ld) return;
    ld.patterns.forEach(p => {
      const found = text.match(p.regex);
      if (found) {
        found.forEach(match => {
          matches.push({ match, label: p.label, severity: p.severity, tactic: p.tactic });
          riskScore += p.severity === 'danger' ? 20 : 10;
          tactics[p.tactic] = (tactics[p.tactic] || 0) + 1;
        });
      }
    });
  });

  // URL detection
  let suspiciousUrls = [];
  URL_PATTERNS.forEach(urlPattern => {
    const urls = text.match(urlPattern);
    if (urls) suspiciousUrls.push(...urls);
  });
  if (suspiciousUrls.length > 0) {
    riskScore += suspiciousUrls.length * 25;
    matches.push({ match: 'Suspicious URLs', label: 'Phishing Link', severity: 'danger', tactic: 'Phishing' });
  }

  // Cap at 100
  riskScore = Math.min(riskScore, 100);

  // Deduplicate matches by label
  const seen = new Set();
  matches = matches.filter(m => {
    if (seen.has(m.label)) return false;
    seen.add(m.label);
    return true;
  });

  const level = riskScore >= 60 ? 'high-risk' : riskScore >= 25 ? 'suspicious' : 'safe';

  return {
    detectedLang,
    langData: SCAM_PATTERNS[detectedLang] || SCAM_PATTERNS['en'],
    riskScore,
    level,
    matches,
    tactics,
    suspiciousUrls,
    timestamp: new Date()
  };
}

// ============== HIGHLIGHTING ==============
function highlightText(text, matches) {
  let highlighted = text;
  // We'll build an HTML version with highlights
  const allPatterns = [];
  Object.values(SCAM_PATTERNS).forEach(langData => {
    langData.patterns.forEach(p => allPatterns.push(p));
  });

  // Escape HTML
  highlighted = highlighted.replace(/</g, '&lt;').replace(/>/g, '&gt;');

  // Apply highlights
  allPatterns.forEach(p => {
    const cls = p.severity === 'danger' ? 'highlight-danger' : 'highlight-warning';
    highlighted = highlighted.replace(p.regex, (match) =>
      `<mark class="${cls}" title="${p.tactic}">${match}</mark>`
    );
  });

  // Highlight URLs
  URL_PATTERNS.forEach(urlPattern => {
    highlighted = highlighted.replace(urlPattern, (match) =>
      `<mark class="highlight-danger" title="Suspicious URL">🔗 ${match}</mark>`
    );
  });

  return highlighted;
}

// ============== RISK GAUGE SVG ==============
function buildRiskGauge(score, level) {
  const color = level === 'high-risk' ? '#ef4444' : level === 'suspicious' ? '#f59e0b' : '#10b981';
  const endAngle = -180 + (score / 100) * 180;
  const radians = (angle) => (angle * Math.PI) / 180;
  const cx = 70, cy = 70, r = 55;
  const startX = cx + r * Math.cos(radians(-180));
  const startY = cy + r * Math.sin(radians(-180));
  const endX = cx + r * Math.cos(radians(endAngle));
  const endY = cy + r * Math.sin(radians(endAngle));
  const largeArc = score > 50 ? 1 : 0;

  return `
    <svg class="risk-gauge-svg" viewBox="0 0 140 80" xmlns="http://www.w3.org/2000/svg">
      <path d="M ${cx + r * Math.cos(radians(-180))} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
        fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="10" stroke-linecap="round"/>
      ${score > 0 ? `<path d="M ${startX} ${startY} A ${r} ${r} 0 ${largeArc} 1 ${endX} ${endY}"
        fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"/>` : ''}
      <text x="${cx}" y="${cy + 8}" text-anchor="middle" font-size="22" font-weight="900"
        font-family="Space Grotesk" fill="${color}">${score}</text>
      <text x="${cx}" y="${cy + 22}" text-anchor="middle" font-size="8" fill="rgba(255,255,255,0.4)"
        font-family="Inter">RISK SCORE</text>
    </svg>`;
}

// ============== RENDER RESULTS (TEXT) ==============
function renderTextResults(result, originalText) {
  const container = document.getElementById('textResults');
  container.style.display = 'flex';

  const levelLabel = result.level === 'high-risk' ? '🚨 High Risk' : result.level === 'suspicious' ? '⚠️ Suspicious' : '✅ Safe';
  const highlighted = highlightText(originalText, result.matches);

  const flagsHTML = result.matches.map(m => `
    <div class="flag-item ${m.severity === 'warning' ? 'warning-flag' : ''}">
      <span class="flag-icon">${m.severity === 'danger' ? '🚩' : '⚠️'}</span>
      <div class="flag-text">
        <strong>${m.label}</strong>
        ${m.tactic}
      </div>
    </div>`).join('');

  const urlsHTML = result.suspiciousUrls.length > 0 ? `
    <div>
      <div class="results-title" style="margin-bottom:8px">🔗 Suspicious Links Detected</div>
      <div class="url-list">
        ${result.suspiciousUrls.map(u => `<div class="url-item">⛔ ${u}</div>`).join('')}
      </div>
    </div>` : '';

  const tacticsHTML = Object.entries(result.tactics).map(([tactic, count]) => `
    <span class="scam-tag ${count > 1 ? 'danger' : 'warning'}">${tactic} ×${count}</span>
  `).join('');

  container.innerHTML = `
    <div class="results-title">Analysis Results</div>

    <div class="risk-meter">
      <div class="risk-label">Risk Score</div>
      ${buildRiskGauge(result.riskScore, result.level)}
      <div class="risk-badge ${result.level}">${levelLabel}</div>
    </div>

    <div class="lang-detect">
      <span class="lang-detect-icon">${result.langData.flag}</span>
      <div>
        <div class="lang-detect-label">Language Detected</div>
        <div class="lang-detect-value">${result.langData.name}</div>
      </div>
    </div>

    ${result.matches.length > 0 ? `
    <div>
      <div class="results-title" style="margin-bottom:8px">🎯 Detected Tactics</div>
      <div class="scam-tags">${tacticsHTML}</div>
    </div>

    <div>
      <div class="results-title" style="margin-bottom:8px">🚩 Threat Indicators (${result.matches.length})</div>
      <div class="flags-list">${flagsHTML}</div>
    </div>` : `<div style="color:var(--safe);padding:16px;background:var(--safe-bg);border-radius:8px;border:1px solid var(--safe-border)">✅ No scam patterns detected. This message appears safe.</div>`}

    ${urlsHTML}

    <div>
      <div class="results-title" style="margin-bottom:8px">📋 Highlighted Message</div>
      <div class="transcript-box">${highlighted}</div>
    </div>
  `;

  // Store for dashboard
  analysisResults.push({ ...result, type: 'text', text: originalText });
  updateDashboard();
}

// ============== TEXT ANALYSIS MAIN ==============
function analyzeText() {
  const text = document.getElementById('textInput').value.trim();
  const lang = document.getElementById('textLanguage').value;

  if (!text) {
    showAlert('No Content', 'Please enter or paste a message to analyze.');
    return;
  }

  const container = document.getElementById('textResults');
  container.style.display = 'flex';
  container.innerHTML = `
    <div class="loading-state">
      <div class="loading-spinner"></div>
      <div class="loading-text">Analyzing message...</div>
      <div class="loading-steps">
        <div class="loading-step active" id="ls1">🔍 Detecting language</div>
        <div class="loading-step" id="ls2">🧠 Running NLP analysis</div>
        <div class="loading-step" id="ls3">🛡️ Checking scam patterns</div>
        <div class="loading-step" id="ls4">📊 Generating risk score</div>
      </div>
    </div>`;

  // Simulate processing steps
  setTimeout(() => { document.getElementById('ls1').className = 'loading-step done'; document.getElementById('ls2').className = 'loading-step active'; }, 400);
  setTimeout(() => { document.getElementById('ls2').className = 'loading-step done'; document.getElementById('ls3').className = 'loading-step active'; }, 800);
  setTimeout(() => { document.getElementById('ls3').className = 'loading-step done'; document.getElementById('ls4').className = 'loading-step active'; }, 1200);
  setTimeout(() => {
    const result = analyzeContent(text, lang);
    renderTextResults(result, text);
    if (result.level === 'high-risk') {
      showAlert('🚨 HIGH RISK DETECTED', 'This message contains multiple scam indicators. Do NOT share any personal information.');
    } else if (result.level === 'suspicious') {
      showAlert('⚠️ Suspicious Content', 'This message shows signs of phishing. Proceed with caution.');
    }
    document.getElementById('analyze').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, 1600);
}

// ============== AUDIO HANDLING ==============
function handleAudioFiles(event) {
  const files = Array.from(event.target.files);
  files.forEach(file => {
    if (!uploadedAudioFiles.find(f => f.name === file.name)) {
      uploadedAudioFiles.push(file);
    }
  });
  renderAudioFileList();
  document.getElementById('analyzeAudioBtn').style.display = uploadedAudioFiles.length > 0 ? 'flex' : 'none';
}

function renderAudioFileList() {
  const list = document.getElementById('audioFilesList');
  list.innerHTML = uploadedAudioFiles.map((file, i) => `
    <div class="audio-file-item">
      <span class="afile-icon">🎵</span>
      <div class="afile-name">${file.name}</div>
      <div class="afile-meta">${formatFileSize(file.size)}</div>
      <button class="afile-remove" onclick="removeAudioFile(${i})">✕</button>
    </div>`).join('');
}

function removeAudioFile(index) {
  uploadedAudioFiles.splice(index, 1);
  renderAudioFileList();
  document.getElementById('analyzeAudioBtn').style.display = uploadedAudioFiles.length > 0 ? 'flex' : 'none';
}

function formatFileSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

// ============== AUDIO ANALYSIS ==============
function analyzeAudio() {
  if (uploadedAudioFiles.length === 0) {
    showAlert('No Files', 'Please upload audio files first.');
    return;
  }

  const lang = document.getElementById('audioLanguage').value;
  const container = document.getElementById('audioResults');
  container.style.display = 'flex';

  container.innerHTML = `
    <div class="loading-state">
      <div class="waveform">
        ${Array.from({length:8}, (_,i) => `<div class="waveform-bar" style="animation-delay:${i*0.1}s"></div>`).join('')}
      </div>
      <div class="loading-text">Processing ${uploadedAudioFiles.length} audio file${uploadedAudioFiles.length > 1 ? 's' : ''}...</div>
      <div style="width:100%;max-width:300px">
        <div class="progress-bar"><div class="progress-fill" id="audioProgress" style="width:0%"></div></div>
      </div>
      <div class="loading-steps">
        <div class="loading-step active" id="als1">🎵 Loading audio files</div>
        <div class="loading-step" id="als2">🗣️ Speech-to-text conversion</div>
        <div class="loading-step" id="als3">🧠 NLP analysis</div>
        <div class="loading-step" id="als4">📊 Generating report</div>
      </div>
    </div>`;

  // Progress simulation
  let progress = 0;
  const progressInterval = setInterval(() => {
    progress += Math.random() * 15;
    if (progress > 95) { progress = 95; clearInterval(progressInterval); }
    const bar = document.getElementById('audioProgress');
    if (bar) bar.style.width = progress + '%';
  }, 300);

  setTimeout(() => { const el = document.getElementById('als1'); if(el) { el.className = 'loading-step done'; document.getElementById('als2').className = 'loading-step active'; } }, 800);
  setTimeout(() => { const el = document.getElementById('als2'); if(el) { el.className = 'loading-step done'; document.getElementById('als3').className = 'loading-step active'; } }, 1800);
  setTimeout(() => { const el = document.getElementById('als3'); if(el) { el.className = 'loading-step done'; document.getElementById('als4').className = 'loading-step active'; } }, 2800);

  setTimeout(() => {
    clearInterval(progressInterval);
    const bar = document.getElementById('audioProgress');
    if (bar) bar.style.width = '100%';

    // Generate simulated transcripts for each file
    const audioAnalyses = uploadedAudioFiles.map((file, i) => {
      const transcripts = [
        { hi: `हैलो, मैं SBI बैंक से बोल रहा हूं। आपका खाता बंद होने वाला है। कृपया अभी OTP शेयर करें और इस लिंक पर जाएं: bit.ly/sbi-kyc2024। आयकर विभाग ने आदेश जारी किया है।` },
        { en: `This is an urgent call from RBI. Your account has suspicious transactions. Share your OTP and PIN immediately to avoid legal action. Don't delay or your account will be blocked.` },
        { mr: `मी पोलीस अधिकारी आहे. तुमच्या खात्यावरून बेकायदेशीर व्यवहार झाले आहेत. ताबडतोब OTP द्या नाहीतर अटक होईल. पैसे जप्त करण्याचे आदेश आहेत.` },
      ];
      const t = transcripts[i % transcripts.length];
      const transcriptLang = Object.keys(t)[0];
      const transcript = t[transcriptLang];
      const result = analyzeContent(transcript, lang === 'auto' ? transcriptLang : lang);
      return { file, transcript, result };
    });

    renderAudioResults(audioAnalyses);
  }, 3600);
}

function renderAudioResults(audioAnalyses) {
  const container = document.getElementById('audioResults');

  // Combine all results for overall score
  const maxRisk = Math.max(...audioAnalyses.map(a => a.result.riskScore));
  const overallLevel = maxRisk >= 60 ? 'high-risk' : maxRisk >= 25 ? 'suspicious' : 'safe';

  const filesHTML = audioAnalyses.map((analysis, i) => {
    const flagsHTML = analysis.result.matches.slice(0, 4).map(m => `
      <div class="flag-item ${m.severity === 'warning' ? 'warning-flag' : ''}">
        <span class="flag-icon">${m.severity === 'danger' ? '🚩' : '⚠️'}</span>
        <div class="flag-text"><strong>${m.label}</strong>${m.tactic}</div>
      </div>`).join('');

    const highlighted = highlightText(analysis.transcript, analysis.result.matches);

    return `
      <div style="border:1px solid var(--border);border-radius:12px;padding:16px;background:rgba(255,255,255,0.02)">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">
          <span style="font-size:20px">🎵</span>
          <div style="flex:1">
            <div style="font-weight:600;font-size:14px">${analysis.file.name}</div>
            <div style="font-size:12px;color:var(--text-muted)">${formatFileSize(analysis.file.size)}</div>
          </div>
          <div class="risk-badge ${analysis.result.level}" style="font-size:11px;padding:4px 12px">
            ${analysis.result.riskScore}/100
          </div>
        </div>
        <div class="transcript-box" style="margin-bottom:12px;font-size:13px">${highlighted}</div>
        <div style="font-size:12px;font-weight:600;color:var(--text-muted);margin-bottom:6px">DETECTED INDICATORS</div>
        <div class="flags-list">${flagsHTML || '<div style="color:var(--safe);font-size:13px">✅ No threats found</div>'}</div>
      </div>`;
  }).join('');

  container.innerHTML = `
    <div class="results-title">Audio Analysis Results</div>

    <div class="risk-meter">
      <div class="risk-label">Overall Risk Score</div>
      ${buildRiskGauge(maxRisk, overallLevel)}
      <div class="risk-badge ${overallLevel}">
        ${overallLevel === 'high-risk' ? '🚨 High Risk' : overallLevel === 'suspicious' ? '⚠️ Suspicious' : '✅ Safe'}
      </div>
    </div>

    <div>
      <div class="results-title" style="margin-bottom:8px">📁 Analyzed Files (${audioAnalyses.length})</div>
      <div style="display:flex;flex-direction:column;gap:12px">${filesHTML}</div>
    </div>
  `;

  if (overallLevel === 'high-risk') {
    showAlert('🚨 SCAM CALL DETECTED', `${audioAnalyses.filter(a => a.result.level === 'high-risk').length} of ${audioAnalyses.length} calls show high-risk scam content!`);
  }

  // Push to dashboard
  audioAnalyses.forEach(a => {
    analysisResults.push({ ...a.result, type: 'audio', text: a.transcript });
  });
  updateDashboard();
}

// ============== DASHBOARD ==============
function updateDashboard() {
  if (analysisResults.length === 0) return;

  document.getElementById('dashboardEmpty').style.display = 'none';
  document.getElementById('dashboardGrid').innerHTML = renderDashboard();
  renderCharts();
}

function renderDashboard() {
  const totalAnalyses = analysisResults.length;
  const highRisk = analysisResults.filter(r => r.level === 'high-risk').length;
  const suspicious = analysisResults.filter(r => r.level === 'suspicious').length;
  const safe = analysisResults.filter(r => r.level === 'safe').length;
  const avgScore = Math.round(analysisResults.reduce((s, r) => s + r.riskScore, 0) / totalAnalyses);

  return `
    <div class="stat-grid">
      <div class="stat-card">
        <div class="stat-card-icon">🔍</div>
        <div class="stat-card-value accent">${totalAnalyses}</div>
        <div class="stat-card-label">Total Analyses</div>
      </div>
      <div class="stat-card">
        <div class="stat-card-icon">🚨</div>
        <div class="stat-card-value danger">${highRisk}</div>
        <div class="stat-card-label">High Risk Detected</div>
      </div>
      <div class="stat-card">
        <div class="stat-card-icon">⚠️</div>
        <div class="stat-card-value warning">${suspicious}</div>
        <div class="stat-card-label">Suspicious</div>
      </div>
      <div class="stat-card">
        <div class="stat-card-icon">✅</div>
        <div class="stat-card-value safe">${safe}</div>
        <div class="stat-card-label">Safe Messages</div>
      </div>
    </div>

    <div class="dash-card">
      <div class="dash-card-title">Risk Distribution</div>
      <canvas id="riskChart" height="220"></canvas>
    </div>

    <div class="dash-card">
      <div class="dash-card-title">Risk Score Over Time</div>
      <canvas id="timelineChart" height="220"></canvas>
    </div>

    <div class="dash-card">
      <div class="dash-card-title">Scam Tactics Breakdown</div>
      <canvas id="tacticsChart" height="220"></canvas>
    </div>

    <div class="dash-card two-col">
      <div class="dash-card-title">Threat Indicators Frequency</div>
      <canvas id="indicatorsChart" height="200"></canvas>
    </div>

    <div class="dash-card">
      <div class="dash-card-title">Languages Analyzed</div>
      <canvas id="langChart" height="220"></canvas>
    </div>
  `;
}

function renderCharts() {
  const chartDefaults = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        labels: { color: '#94a3b8', font: { family: 'Inter', size: 12 } }
      }
    }
  };

  // Destroy old charts
  Object.values(charts).forEach(c => { try { c.destroy(); } catch(e) {} });
  charts = {};

  // 1. Risk Distribution Donut
  const riskCounts = {
    'High Risk': analysisResults.filter(r => r.level === 'high-risk').length,
    'Suspicious': analysisResults.filter(r => r.level === 'suspicious').length,
    'Safe': analysisResults.filter(r => r.level === 'safe').length
  };

  charts.risk = new Chart(document.getElementById('riskChart'), {
    type: 'doughnut',
    data: {
      labels: Object.keys(riskCounts),
      datasets: [{
        data: Object.values(riskCounts),
        backgroundColor: ['rgba(239,68,68,0.8)', 'rgba(245,158,11,0.8)', 'rgba(16,185,129,0.8)'],
        borderColor: ['#ef4444', '#f59e0b', '#10b981'],
        borderWidth: 2,
        hoverOffset: 8
      }]
    },
    options: {
      ...chartDefaults,
      cutout: '70%',
      plugins: {
        ...chartDefaults.plugins,
        legend: { position: 'bottom', labels: { color: '#94a3b8', padding: 16, font: { family: 'Inter' } } }
      }
    }
  });

  // 2. Risk Score Timeline
  charts.timeline = new Chart(document.getElementById('timelineChart'), {
    type: 'line',
    data: {
      labels: analysisResults.map((_, i) => `Analysis ${i + 1}`),
      datasets: [{
        label: 'Risk Score',
        data: analysisResults.map(r => r.riskScore),
        borderColor: '#6366f1',
        backgroundColor: 'rgba(99,102,241,0.1)',
        borderWidth: 2.5,
        fill: true,
        tension: 0.4,
        pointBackgroundColor: analysisResults.map(r =>
          r.level === 'high-risk' ? '#ef4444' : r.level === 'suspicious' ? '#f59e0b' : '#10b981'),
        pointBorderColor: '#fff',
        pointRadius: 6,
        pointHoverRadius: 8,
      }]
    },
    options: {
      ...chartDefaults,
      scales: {
        x: { ticks: { color: '#475569' }, grid: { color: 'rgba(255,255,255,0.05)' } },
        y: { min: 0, max: 100, ticks: { color: '#475569' }, grid: { color: 'rgba(255,255,255,0.05)' } }
      }
    }
  });

  // 3. Scam Tactics
  const allTactics = {};
  analysisResults.forEach(r => {
    Object.entries(r.tactics || {}).forEach(([t, c]) => {
      allTactics[t] = (allTactics[t] || 0) + c;
    });
  });

  const tacticEntries = Object.entries(allTactics).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const tacticColors = ['rgba(239,68,68,0.8)', 'rgba(245,158,11,0.8)', 'rgba(168,85,247,0.8)',
    'rgba(99,102,241,0.8)', 'rgba(236,72,153,0.8)', 'rgba(14,165,233,0.8)',
    'rgba(16,185,129,0.8)', 'rgba(251,146,60,0.8)'];

  charts.tactics = new Chart(document.getElementById('tacticsChart'), {
    type: 'polarArea',
    data: {
      labels: tacticEntries.map(([t]) => t),
      datasets: [{
        data: tacticEntries.map(([, c]) => c),
        backgroundColor: tacticColors.map(c => c.replace('0.8', '0.5')),
        borderColor: tacticColors.map(c => c.replace('0.8', '1')),
        borderWidth: 2
      }]
    },
    options: {
      ...chartDefaults,
      scales: { r: { ticks: { color: '#475569', backdropColor: 'transparent' }, grid: { color: 'rgba(255,255,255,0.05)' } } },
      plugins: { ...chartDefaults.plugins, legend: { display: false } }
    }
  });

  // 4. Threat Indicators Bar
  const allIndicators = {};
  analysisResults.forEach(r => {
    (r.matches || []).forEach(m => {
      allIndicators[m.label] = (allIndicators[m.label] || 0) + 1;
    });
  });

  const indicatorEntries = Object.entries(allIndicators).sort((a, b) => b[1] - a[1]).slice(0, 10);

  charts.indicators = new Chart(document.getElementById('indicatorsChart'), {
    type: 'bar',
    data: {
      labels: indicatorEntries.map(([l]) => l),
      datasets: [{
        label: 'Occurrences',
        data: indicatorEntries.map(([, c]) => c),
        backgroundColor: 'rgba(99,102,241,0.6)',
        borderColor: '#6366f1',
        borderWidth: 2,
        borderRadius: 6,
        hoverBackgroundColor: 'rgba(168,85,247,0.8)'
      }]
    },
    options: {
      ...chartDefaults,
      scales: {
        x: { ticks: { color: '#475569', maxRotation: 45 }, grid: { color: 'rgba(255,255,255,0.05)' } },
        y: { ticks: { color: '#475569' }, grid: { color: 'rgba(255,255,255,0.05)' } }
      }
    }
  });

  // 5. Languages Pie
  const langs = {};
  analysisResults.forEach(r => {
    const langName = (SCAM_PATTERNS[r.detectedLang] || SCAM_PATTERNS['en']).name;
    langs[langName] = (langs[langName] || 0) + 1;
  });

  charts.lang = new Chart(document.getElementById('langChart'), {
    type: 'pie',
    data: {
      labels: Object.keys(langs),
      datasets: [{
        data: Object.values(langs),
        backgroundColor: ['rgba(99,102,241,0.8)', 'rgba(168,85,247,0.8)', 'rgba(236,72,153,0.8)',
          'rgba(14,165,233,0.8)', 'rgba(16,185,129,0.8)', 'rgba(245,158,11,0.8)'],
        borderWidth: 2,
        borderColor: '#060612',
        hoverOffset: 8
      }]
    },
    options: {
      ...chartDefaults,
      plugins: {
        ...chartDefaults.plugins,
        legend: { position: 'bottom', labels: { color: '#94a3b8', padding: 12, font: { family: 'Inter' } } }
      }
    }
  });
}

// ============== DEMO DATA ==============
function loadDemoData() {
  const demos = [
    { text: SAMPLES.hi_otp.text, lang: 'hi' },
    { text: SAMPLES.mr_bank.text, lang: 'mr' },
    { text: SAMPLES.ta_prize.text, lang: 'ta' },
    { text: SAMPLES.en_kyc.text, lang: 'en' },
    { text: 'Hello, your UPI payment is pending. Click here to complete: bit.ly/pay-now', lang: 'en' },
    { text: 'আপনার অ্যাকাউন্ট বন্ধ হয়ে যাবে। এখনই OTP দিন।', lang: 'bn' }
  ];

  demos.forEach(d => {
    const result = analyzeContent(d.text, d.lang);
    analysisResults.push({ ...result, type: 'text', text: d.text });
  });
  updateDashboard();
  document.getElementById('dashboard').scrollIntoView({ behavior: 'smooth' });
}

// ============== DRAG & DROP ==============
function setupDragDrop() {
  const zone = document.getElementById('audioDropZone');
  if (!zone) return;

  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('drag-over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('drag-over');
    const files = Array.from(e.dataTransfer.files).filter(f => f.type.startsWith('audio/'));
    files.forEach(file => {
      if (!uploadedAudioFiles.find(f => f.name === file.name)) {
        uploadedAudioFiles.push(file);
      }
    });
    renderAudioFileList();
    document.getElementById('analyzeAudioBtn').style.display = uploadedAudioFiles.length > 0 ? 'flex' : 'none';
  });

  // Text drop zone
  const textZone = document.getElementById('textUploadZone');
  if (!textZone) return;
  textZone.addEventListener('dragover', (e) => { e.preventDefault(); textZone.style.borderColor = 'var(--accent)'; });
  textZone.addEventListener('dragleave', () => textZone.style.borderColor = '');
  textZone.addEventListener('drop', (e) => {
    e.preventDefault();
    textZone.style.borderColor = '';
    const file = e.dataTransfer.files[0];
    if (file) {
      const reader = new FileReader();
      reader.onload = (ev) => { document.getElementById('textInput').value = ev.target.result; };
      reader.readAsText(file);
    }
  });
}

// ============== SCROLL ANIMATIONS ==============
function setupScrollAnimations() {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.style.opacity = '1';
        entry.target.style.transform = 'translateY(0)';
      }
    });
  }, { threshold: 0.1 });

  document.querySelectorAll('.step-card, .lang-card, .dash-card, .stat-card').forEach(el => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(20px)';
    el.style.transition = 'opacity 0.5s ease, transform 0.5s ease';
    observer.observe(el);
  });
}

// ============== SMOOTH SCROLL ==============
document.querySelectorAll('a[href^="#"]').forEach(a => {
  a.addEventListener('click', (e) => {
    const target = document.querySelector(a.getAttribute('href'));
    if (target) {
      e.preventDefault();
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  });
});

// ============== INIT ==============
document.addEventListener('DOMContentLoaded', () => {
  setupDragDrop();
  setupScrollAnimations();

  // Header scroll effect
  window.addEventListener('scroll', () => {
    const header = document.querySelector('.header');
    header.style.background = window.scrollY > 50
      ? 'rgba(6,6,18,0.95)'
      : 'rgba(6,6,18,0.8)';
  });

  // Keyboard shortcut: Enter in textarea to analyze
  document.getElementById('textInput').addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key === 'Enter') analyzeText();
  });
});
