// State Management
let apiKey = localStorage.getItem('sg_api_key') || '';
const views = ['home', 'checker', 'victim', 'settings'];

// UI Elements
const elements = {
    views: views.reduce((acc, v) => ({ ...acc, [v]: document.getElementById(`view-${v}`) }), {}),
    inputs: {
        checker: document.getElementById('checker-input'),
        apiKey: document.getElementById('input-api-key')
    },
    buttons: {
        navChecker: document.getElementById('nav-checker'),
        navVictim: document.getElementById('nav-victim'),
        settings: document.getElementById('btn-settings'),
        back: document.querySelectorAll('.back-btn'),
        analyze: document.getElementById('btn-analyze'),
        victimNext: document.getElementById('btn-victim-next'),
        victimReset: document.getElementById('btn-victim-reset'),
        saveSettings: document.getElementById('btn-save-settings')
    },
    display: {
        result: document.getElementById('checker-result'),
        reportHub: document.getElementById('report-hub')
    }
};

// Navigation
function switchView(target) {
    Object.values(elements.views).forEach(v => v.classList.remove('active'));
    elements.views[target].classList.add('active');

    // Scroll to top
    document.querySelector('.app-wrapper').scrollTop = 0;

    // Clear checker results if going home or checker
    if (target === 'home' || target === 'checker') {
        if (target === 'home') {
            elements.display.result.classList.add('hidden');
            elements.display.result.innerHTML = '';
            elements.inputs.checker.value = '';
        }
    }
}

elements.buttons.navChecker.onclick = () => switchView('checker');
elements.buttons.navVictim.onclick = () => switchView('victim');
elements.buttons.settings.onclick = () => switchView('settings');
elements.buttons.back.forEach(b => b.onclick = () => switchView('home'));

// Settings
elements.inputs.apiKey.value = apiKey;
elements.buttons.saveSettings.onclick = () => {
    apiKey = elements.inputs.apiKey.value.trim();
    localStorage.setItem('sg_api_key', apiKey);
    showNotification('Settings updated successfully!');
    switchView('home');
};

function showNotification(msg) {
    const div = document.createElement('div');
    div.style = "position:fixed; bottom:20px; left:50%; transform:translateX(-50%); background:var(--primary); color:white; padding:10px 20px; border-radius:100px; font-size:0.8rem; z-index:1000; box-shadow:0 10px 20px rgba(0,0,0,0.5);";
    div.innerText = msg;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 3000);
}

// --- SCAM DETECTOR LOGIC ---
elements.buttons.analyze.onclick = async () => {
    const text = elements.inputs.checker.value.trim();
    if (!text) return;

    const btn = elements.buttons.analyze;
    const btnText = document.getElementById('btn-text');
    const loader = document.getElementById('btn-loader');

    btn.disabled = true;
    btnText.classList.add('hidden');
    loader.classList.remove('hidden');

    try {
        let result;
        if (apiKey) {
            result = await analyzeWithGemini(text);
        } else {
            result = analyzeLocally(text);
        }
        showResult(result);
    } catch (e) {
        console.error(e);
        showResult(analyzeLocally(text, true));
    } finally {
        btn.disabled = false;
        btnText.classList.remove('hidden');
        loader.classList.add('hidden');
    }
};

function analyzeLocally(text, errorFallback = false) {
    const msg = text.toLowerCase();
    const triggers = [];

    // 1. MUST NOT contain links
    const forbiddenLinkTerms = ["http://", "https://", ".com", ".in", ".live", ".xyz", ".online"];
    const hasForbiddenLink = forbiddenLinkTerms.some(term => msg.includes(term));
    if (hasForbiddenLink) triggers.push("Contains prohibited link terms.");

    // 2. MUST NOT ask for action
    const actionWords = ["click", "activate", "verify", "update", "login", "call", "approve", "confirm", "re-enable", "submit"];
    const hasActionRequest = actionWords.some(word => msg.includes(word));
    if (hasActionRequest) triggers.push("Requests user action (click, verify, etc.).");

    // 3. MUST NOT ask for sensitive info
    const sensitiveTerms = ["otp", "pin", "password", "cvv", "aadhar", "pan", "upi"];
    const hasSensitiveRequest = sensitiveTerms.some(term => msg.includes(term));
    if (hasSensitiveRequest) triggers.push("Requests sensitive credentials.");

    // 4. MUST indicate a completed action (Condition for SAFE)
    const completionPhrases = ["payment successful", "received", "debited", "credited", "transaction id", "thank you", "has been processed"];
    const isCompletedAction = completionPhrases.some(phrase => msg.includes(phrase));
    if (!isCompletedAction) {
        // Not necessarily a scam trigger for High risk, but disqualifies for SAFE
        triggers.push("Does not explicitly confirm a completed action.");
    }

    // 5. MUST NOT contain urgency or fear
    const urgencyWords = ["urgent", "immediately", "today", "blocked", "suspended", "last chance", "avoid"];
    const hasUrgencyOrFear = urgencyWords.some(word => msg.includes(word));
    if (hasUrgencyOrFear) triggers.push("Uses urgency or fear-based language.");

    // CLASSIFICATION LOGIC
    let classification = "SCAM";
    let confidence = "HIGH";
    let riskScore = 100;

    // Strict SAFE Criteria: Rules 1, 2, 3, 5 must be FALSE and Rule 4 must be TRUE
    const passesSafeChecks = !hasForbiddenLink && !hasActionRequest && !hasSensitiveRequest && isCompletedAction && !hasUrgencyOrFear;

    if (passesSafeChecks) {
        classification = "SAFE";
        confidence = "HIGH";
        riskScore = 0;
    } else {
        // Default risk assessment based on fails
        if (hasForbiddenLink || hasSensitiveRequest) {
            classification = "SCAM";
            confidence = "HIGH";
            riskScore = 100;
        } else if (hasActionRequest || hasUrgencyOrFear) {
            classification = "LIKELY SCAM";
            confidence = "MEDIUM";
            riskScore = 75;
        } else {
            classification = "UNKNOWN";
            confidence = "LOW";
            riskScore = 40;
        }
    }

    const advice = classification === "SAFE" ?
        "This looks like a legitimate receipt/transaction update. No action needed." :
        (classification === "SCAM" ? "DELETE IMMEDIATELY. Contains multiple high-risk fraud triggers." :
            "Proceed with extreme caution. Do not click links or share data.");

    if (errorFallback) triggers.unshift("API offline. Strict local validation active.");

    return {
        classification,
        confidence,
        reasons: triggers,
        userAdvice: advice,
        riskScore
    };
}

async function analyzeWithGemini(text) {
    const prompt = `You are a FINANCIAL FRAUD & SCAM DETECTION ENGINE.
    Your PRIMARY GOAL is to PREVENT FINANCIAL LOSS.
    DEFAULT STATE: ALL MESSAGES ARE SCAMS.
    
    MESSAGE: "${text}"
    
    STRICT NON-SCAM CRITERIA (A message is SAFE only if ALL 5 conditions are met):
    1. NO links (http, https, .com, .in, .live, .xyz, .online).
    2. NO action requests (click, activate, verify, update, login, call, etc).
    3. NO sensitive terms (OTP, PIN, Password, CVV, Aadhaar, PAN, UPI).
    4. MUST indicate a COMPLETED action (payment successful, received, debited, credited, transaction id, thank you, has been processed).
    5. NO urgency or fear (urgent, immediately, blocked, suspended, etc).
    
    CLASSIFICATION RULES:
    - Mark SAFE ONLY if all 5 conditions are met.
    - If it has links or requests sensitive data → classify as SCAM.
    - If it has action requests or urgency → classify as LIKELY SCAM.
    - If it fails the "Completed action" check but has no other triggers → classify as UNKNOWN.
    
    OUTPUT FORMAT (EXACT JSON):
    {
        "classification": "SCAM" | "LIKELY SCAM" | "SAFE" | "UNKNOWN",
        "confidence": "HIGH" | "MEDIUM" | "LOW",
        "reasons": ["List of specific rule violations or safe markers"],
        "userAdvice": "Direct actionable instruction",
        "riskScore": (0-100 number)
    }`;

    const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent?key=${apiKey}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] })
    });

    if (!resp.ok) throw new Error('API failed');
    const data = await resp.json();
    const raw = data.candidates[0].content.parts[0].text.replace(/```json|```/g, '').trim();
    return JSON.parse(raw);
}

function showResult(data) {
    const res = elements.display.result;
    const isScam = data.classification === 'SCAM' || data.classification === 'LIKELY SCAM';
    const severityClass =
        data.classification === 'SCAM' ? 'verdict-high' :
            data.classification === 'LIKELY SCAM' ? 'verdict-warning' :
                data.classification === 'SAFE' ? 'verdict-low' : 'verdict-unknown';

    res.innerHTML = `
            <div class="result-card">
                <div class="gauge-container">
                    <svg viewBox="0 0 36 36" style="width:100px; height:100px; transform: rotate(-90deg);">
                        <path d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" fill="none" stroke="rgba(255,255,255,0.05)" stroke-width="3" />
                        <path d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" fill="none" stroke="${data.riskScore > 60 ? 'var(--danger)' : (data.riskScore > 30 ? 'var(--warning)' : 'var(--success)')}" stroke-width="3" stroke-dasharray="${data.riskScore}, 100" stroke-linecap="round" />
                    </svg>
                    <div class="gauge-txt">${data.riskScore}%</div>
                </div>
                
                <div style="display:flex; flex-direction:column; align-items:center; gap:4px;">
                    <div class="verdict-tag ${severityClass}">${data.classification}</div>
                    <span style="font-size:0.7rem; color:var(--text-muted); text-transform:uppercase; letter-spacing:1px;">Confidence: <b>${data.confidence}</b></span>
                </div>

                <div class="reasons-list" style="width:100%; text-align:left;">
                    <h5 style="font-size:0.8rem; margin-bottom:8px; color:var(--text-main);">Violated Rules / Triggers:</h5>
                    <ul style="margin:0; padding-left:18px; font-size:0.8rem; color:var(--text-muted); line-height:1.4;">
                        ${data.reasons.map(r => `<li>${r}</li>`).join('')}
                    </ul>
                </div>

                <div class="advice-box" style="width:100%; background:rgba(255,255,255,0.03); padding:12px; border-radius:12px; border:1px solid var(--glass-border);">
                    <h5 style="font-size:0.75rem; color:var(--primary); text-transform:uppercase; letter-spacing:1px; margin-bottom:4px;">User Action:</h5>
                    <p style="font-size:0.85rem; margin:0; line-height:1.4;">${data.userAdvice}</p>
                </div>

                ${isScam ? `
                    <button class="immediate-action-btn" id="btn-take-action">
                        TAKE IMMEDIATE ACTION
                    </button>
                ` : ''}
            </div>
        `;
    res.classList.remove('hidden');

    if (isScam) {
        document.getElementById('btn-take-action').onclick = () => {
            switchView('victim');
        };
    }

    res.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// --- VICTIM SUPPORT LOGIC ---
elements.buttons.victimNext.onclick = () => {
    const method = document.getElementById('victim-method').value;
    const time = document.getElementById('victim-time').value;
    const amount = document.getElementById('victim-amount').value.trim() || '[AMOUNT NOT SPECIFIED]';
    const suspect = document.getElementById('victim-suspect').value.trim() || '[NOT KNOWN]';
    const description = document.getElementById('victim-desc').value.trim() || '[DESCRIPTION PENDING]';

    generateReport(method, time, amount, suspect, description);
    document.getElementById('step-1').classList.remove('active');
    document.getElementById('step-2').classList.add('active');
};

elements.buttons.victimReset.onclick = () => {
    document.getElementById('step-2').classList.remove('active');
    document.getElementById('step-1').classList.add('active');
};

function generateReport(method, time, amount, suspect, description) {
    const hub = elements.display.reportHub;
    const timeText = time === 'now' ? 'within the last 30 minutes' : (time === 'today' ? 'earlier today' : 'more than 24 hours ago');
    const currentDate = new Date().toLocaleDateString('en-IN', { day: 'numeric', month: 'long', year: 'numeric' });

    const steps = [
        {
            title: 'Freeze Your Digital Accounts',
            desc: 'Instantly call your bank or use your banking app to freeze all cards and disable net banking to prevent further unauthorized access.',
            icon: '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>'
        },
        {
            title: 'Report to Authorities',
            desc: 'In India, visit cybercrime.gov.in or call 1930 immediately. If elsewhere, contact your local cyber crime division.',
            icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        }
    ];

    if (method === 'card') {
        steps.push({
            title: 'Initiate a Chargeback',
            desc: 'Contact your card issuer and request a "Fraudulent Transaction Chargeback" to attempt fund recovery.',
            icon: '<path d="M21 12V7H5a2 2 0 0 1 0-4h14v4"/><path d="M3 5v14a2 2 0 0 0 2 2h16v-5"/><path d="M18 12l-3 3 3 3"/>'
        });
    }

    if (method === 'crypto') {
        steps.push({
            title: 'Preserve Transaction Hash',
            desc: 'Record the TXID/Hash immediately. This is permanent evidence for police and exchange investigations.',
            icon: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>'
        });
    }

    hub.innerHTML = steps.map(s => `
            <div class="report-item">
                <div class="icon">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${s.icon}</svg>
                </div>
                <div>
                    <h4>${s.title}</h4>
                    <p>${s.desc}</p>
                </div>
            </div>
        `).join('') + `
            <div style="margin-top: 24px; border-top: 1px solid var(--glass-border); padding-top: 24px;">
                <h4 style="font-size: 1.1rem; margin-bottom: 16px; font-weight: 800; color: #fff; display: flex; align-items: center; gap: 8px;">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>
                    Full Official Complaint Draft
                </h4>
                <div id="complaint-text" class="complaint-box">
To,
The Officer-in-Charge,
Cyber Crime Cell / Local Police Station,
Date: ${currentDate}

<b>Subject: Formal Complaint regarding ${method.toUpperCase()} Financial Fraud of ${amount}</b>

Respected Sir/Madam,

I, [YOUR FULL NAME], resident of [YOUR ADDRESS], wish to file a formal complaint regarding a cyber financial fraud that occurred ${timeText} on ${currentDate}.

<b>1. Incident Summary:</b>
I was targeted by a fraudulent scheme involving ${method}. The total financial loss incurred is approximately <b>${amount}</b>.

<b>2. Details of the Incident:</b>
${description}

<b>3. Fraudster/Suspect Details:</b>
- Name/Alias (if any): [UNKNOWN]
- Contact Number/UPI ID/Website: ${suspect}
- Platform Used: ${method.toUpperCase()}

<b>4. Transaction Details:</b>
- Date/Time: ${currentDate} / ${timeText}
- Transaction Reference ID: [PLEASE PROVIDE TXN ID FROM BANK SMS/STMT]
- Source Bank/Account: [YOUR BANK NAME]

<b>5. Actions Taken:</b>
- I have already informed my bank to freeze the affected accounts/cards.
- I am reporting this incident to the National Cyber Crime Reporting Portal (1930) as well.

I request you to kindly register an FIR/Complaint under the relevant sections of the Information Technology Act and Indian Penal Code. I also request your assistance in tracing the suspect and recovering the defrauded amount.

I have attached screenshots of the communication and transaction receipts as evidence.

Sincerely,

[YOUR FULL NAME]
[YOUR PHONE NUMBER]
[YOUR EMAIL ADDRESS]
                </div>
                <button class="copy-btn" id="btn-copy" style="width:100%; justify-content:center; margin-top:16px;">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                    Copy Full Draft
                </button>
            </div>
        `;

    document.getElementById('btn-copy').onclick = () => {
        const text = document.getElementById('complaint-text').innerText;
        navigator.clipboard.writeText(text).then(() => showNotification('Complaint copied to clipboard!'));
    };
}
