/**
 * ShieldZ — Local AI Engine
 * 100% browser-side phishing & scam detection.
 * Used as primary engine (or fallback when backend is offline).
 */

const LOCAL_AI = (() => {

  // ── Threat rule-sets ──────────────────────────────────────────────────────
  const RULES = [
    {
      type: 'phishing',
      icon: '🎣',
      label: 'Phishing Attack',
      patterns: [/kyc\s*(update|verify|link)/i, /verify\s*your\s*(account|identity)/i,
                 /login\s*(page|link|here)/i, /credential/i, /fake.*bank/i,
                 /account.*suspend/i, /click.*verify/i, /secure.*login/i],
      weight: 22,
    },
    {
      type: 'prize_fraud',
      icon: '🎰',
      label: 'Prize / Lottery Fraud',
      patterns: [/congratulation/i, /lucky\s*winner/i, /won\s*[\u20b9$£€]?\s*\d/i,
                 /claim\s*(your\s*)?(prize|reward|cash)/i, /lottery/i,
                 /lucky\s*draw/i, /selected.*winner/i],
      weight: 20,
    },
    {
      type: 'impersonation',
      icon: '🎭',
      label: 'Identity Impersonation',
      patterns: [/\b(sbi|hdfc|icici|axis|rbi|trai|uidai|nhs|irs|cbi|police)\b/i,
                 /government\s*(of|official)/i, /tax\s*(department|refund)/i,
                 /income\s*tax/i, /cyber\s*crime/i, /official\s*notice/i,
                 /reserve\s*bank/i],
      weight: 18,
    },
    {
      type: 'urgency_manipulation',
      icon: '⏰',
      label: 'Urgency Manipulation',
      patterns: [/within\s*\d+\s*hour/i, /immediately/i, /urgent/i,
                 /last\s*(chance|warning)/i, /expire[sd]?\s*(in|within)/i,
                 /account.*block/i, /legal\s*action/i, /24\s*hour/i,
                 /deadline/i, /act\s*now/i],
      weight: 15,
    },
    {
      type: 'otp_theft',
      icon: '🔓',
      label: 'OTP / Credential Theft',
      patterns: [/\botp\b/i, /\bcvv\b/i, /pin\s*number/i, /share.*password/i,
                 /send.*otp/i, /banking\s*password/i, /atm\s*(pin|card)/i,
                 /net\s*banking/i, /one.time.pass/i],
      weight: 25,
    },
    {
      type: 'investment_fraud',
      icon: '📈',
      label: 'Investment / Crypto Fraud',
      patterns: [/\d{2,4}%\s*(profit|return|roi)/i, /crypto.*invest/i,
                 /bitcoin.*earn/i, /stock\s*tip/i, /mlm/i,
                 /double\s*your\s*money/i, /guaranteed\s*(profit|return)/i,
                 /trading\s*bot/i],
      weight: 20,
    },
    {
      type: 'job_offer',
      icon: '💼',
      label: 'Fake Job / Work-From-Home',
      patterns: [/work\s*from\s*home/i, /part.time\s*(job|earn)/i,
                 /earn\s*[\u20b9$]?\s*\d{3,}/i, /no\s*investment\s*needed/i,
                 /apply\s*now.*earn/i, /daily\s*(earning|income)/i,
                 /registration\s*fee/i, /wfh.*opportunity/i],
      weight: 18,
    },
    {
      type: 'tech_support',
      icon: '💻',
      label: 'Tech Support Scam',
      patterns: [/virus\s*(detected|found)/i, /your\s*(device|computer|phone)\s*is/i,
                 /call.*support.*number/i, /remote\s*access/i,
                 /microsoft\s*support/i, /apple\s*support/i,
                 /malware\s*detected/i, /hack(ed|er)/i],
      weight: 17,
    },
    {
      type: 'romance_scam',
      icon: '💔',
      label: 'Romance / Emotional Scam',
      patterns: [/send\s*money\s*(to\s*me|please)/i, /i\s*love\s*you.*money/i,
                 /emergency.*transfer/i, /stranded.*money/i,
                 /met\s*online.*need/i, /wire\s*transfer/i],
      weight: 16,
    },
    {
      type: 'loan_fraud',
      icon: '💸',
      label: 'Instant Loan Fraud',
      patterns: [/instant\s*(loan|approval)/i, /pre.approved\s*loan/i,
                 /processing\s*fee/i, /loan.*no\s*(document|cibil)/i,
                 /easy\s*loan/i, /bad\s*credit.*loan/i],
      weight: 19,
    },
  ];

  // Suspicious URL shorteners / patterns
  const SUSPICIOUS_URL_RE = /\b(bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|tiny\.cc|is\.gd|buff\.ly|rb\.gy|cutt\.ly|shorturl|1url|snip\.ly|clk\.sh)\b/i;
  const URGENT_WORDS = ['immediately', 'urgent', 'expire', 'block', 'suspend', 'legal', 'penalty', 'last chance', 'deadline', 'act now'];
  const MONEY_RE = /[\u20b9$£€]\s*\d[\d,.]*/;

  // ── Scoring engine ────────────────────────────────────────────────────────
  function analyze(message) {
    const msg = message || '';
    const lower = msg.toLowerCase();

    let topType = 'none';
    let topScore = 0;
    let topWeight = 0;
    const redFlags = [];

    // Match every rule category
    for (const rule of RULES) {
      let hits = 0;
      for (const pat of rule.patterns) {
        if (pat.test(msg)) {
          hits++;
          // Extract matched text as a red flag label
          const m = msg.match(pat);
          if (m) redFlags.push(_flagLabel(rule.type, m[0]));
        }
      }
      const score = hits * rule.weight;
      if (score > topWeight) {
        topWeight = score;
        topType = rule.type;
        topScore = Math.min(30 + score, 98); // base 30 for any match
      }
    }

    // Extra signals
    if (SUSPICIOUS_URL_RE.test(msg)) {
      redFlags.push('Suspicious shortened URL detected');
      topScore = Math.min(topScore + 12, 98);
    }
    const urgentCount = URGENT_WORDS.filter(w => lower.includes(w)).length;
    if (urgentCount > 0) {
      redFlags.push(`Urgency language (×${urgentCount})`);
      topScore = Math.min(topScore + urgentCount * 5, 98);
    }
    if (MONEY_RE.test(msg)) {
      redFlags.push('Monetary amount mentioned');
      topScore = Math.min(topScore + 8, 98);
    }
    if (/https?:\/\//i.test(msg)) {
      redFlags.push('External link present');
      topScore = Math.min(topScore + 5, 98);
    }

    // If no rule fired, it's safe
    if (topType === 'none') topScore = Math.min(topScore, 18);

    const confidence = topType === 'none' ? 0.12 : Math.min(0.55 + (topWeight / 200), 0.97);
    const riskLevel = _riskLevel(topScore);

    const rule = RULES.find(r => r.type === topType);
    const humanShield = _buildHumanShield(topType, rule);

    return {
      risk_score: topScore,
      risk_level: riskLevel,
      confidence: +confidence.toFixed(2),
      scam_type: topType,
      red_flags: [...new Set(redFlags)].slice(0, 8),
      educational_reason: _educationalReason(topType, topScore, msg),
      human_shield: humanShield,
      url_threats: [],
      urls_found: (msg.match(/https?:\/\/[^\s]+/g) || []),
      node_routed: false,
      model_used: 'ShieldZ Local AI v1',
      analysis_id: _uuid(),
      analyzed_at: new Date().toISOString(),
      _local: true,
    };
  }

  // ── Helpers ───────────────────────────────────────────────────────────────
  function _riskLevel(score) {
    if (score >= 75) return 'critical';
    if (score >= 55) return 'high';
    if (score >= 35) return 'medium';
    if (score >= 15) return 'low';
    return 'safe';
  }

  function _flagLabel(type, match) {
    const labels = {
      phishing: 'Phishing keyword',
      prize_fraud: 'Prize/lottery language',
      impersonation: 'Authority impersonation',
      urgency_manipulation: 'Urgency trigger',
      otp_theft: 'OTP/credential request',
      investment_fraud: 'Investment fraud signal',
      job_offer: 'Fake job signal',
      tech_support: 'Tech support scam',
      romance_scam: 'Romance scam signal',
      loan_fraud: 'Loan fraud signal',
    };
    return `${labels[type] || 'Suspicious pattern'}: "${match.slice(0, 30)}"`;
  }

  function _educationalReason(type, score, msg) {
    const reasons = {
      phishing: 'This message uses classic phishing tactics — fake login links or KYC verification requests designed to steal your account credentials. Legitimate banks and services NEVER ask you to verify via WhatsApp links.',
      prize_fraud: 'You cannot win a prize you never entered. Scammers use fake lottery or lucky-draw messages to trick you into sharing personal data or paying a "processing fee" to claim your reward.',
      impersonation: 'This message impersonates a trusted institution (bank, government, telecom). Real authorities never contact you via WhatsApp for urgent account actions.',
      urgency_manipulation: 'Extreme urgency is a classic manipulation tactic. Scammers create fake deadlines to stop you from thinking clearly and verifying the message.',
      otp_theft: 'NEVER share your OTP, CVV, or banking password with anyone — not even bank employees. This message is attempting to steal your credentials.',
      investment_fraud: 'Guaranteed high returns are always a scam. Legitimate investments carry risk; anyone promising fixed profits is running a fraud scheme.',
      job_offer: 'Legitimate employers do not charge registration fees or ask for payment upfront. This is a fake job scam designed to extract money or personal data from you.',
      tech_support: 'Your device cannot be infected simply by receiving a message. Fake "virus detected" alerts are used to make you call a scam support number and grant remote access.',
      romance_scam: 'Scammers build fake emotional connections online and then ask for money citing emergencies. Never send money to someone you have not met in person.',
      loan_fraud: 'Legitimate lenders never charge processing fees upfront. Instant-approval loan offers with no documents required are designed to steal your money and identity.',
      none: 'No significant scam indicators detected. This message appears to be legitimate, but always stay cautious with unsolicited messages.',
    };
    return reasons[type] || reasons['none'];
  }

  function _buildHumanShield(type, rule) {
    const shields = {
      phishing: {
        scam_category: 'Phishing Attack',
        how_it_works: 'Attackers send fake links mimicking real bank or government websites. When you enter your credentials, they are instantly captured by the attacker.',
        what_attacker_wants: 'Your username, password, OTP, and net-banking access.',
        protection_tips: [
          'Never click links in WhatsApp/SMS from unknown numbers',
          'Always type your bank URL directly in the browser',
          'Enable 2-factor authentication on all accounts',
          'Report phishing to cybercrime.gov.in immediately',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      prize_fraud: {
        scam_category: 'Prize / Lottery Fraud',
        how_it_works: 'Criminals send fake "congratulations" messages claiming you won a prize. To claim it, they ask for personal details or a fee — neither of which leads to any real reward.',
        what_attacker_wants: 'Processing fees, personal ID details, or banking info.',
        protection_tips: [
          'You cannot win a contest you never entered',
          'Never pay any fee to claim a prize',
          'Block and report the sender immediately',
          'Warn family and friends about this type of scam',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      impersonation: {
        scam_category: 'Authority Impersonation',
        how_it_works: 'The attacker pretends to be from a bank, RBI, TRAI, or government agency to create fear and urgency, then demands immediate action or payment.',
        what_attacker_wants: 'Money transfers, personal data, or remote access to your device.',
        protection_tips: [
          'Call your bank directly using the number on their official website',
          'Real government agencies do not contact via WhatsApp',
          'Do not share Aadhaar, PAN, or OTP with anyone',
          'File a complaint at cybercrime.gov.in',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      urgency_manipulation: {
        scam_category: 'Urgency / Fear Manipulation',
        how_it_works: 'By creating artificial deadlines and legal threats, scammers prevent you from taking time to verify the message. Panic leads to poor decisions.',
        what_attacker_wants: 'Immediate compliance — clicking a link, sharing OTP, or making a payment.',
        protection_tips: [
          'Take a breath — real deadlines give you more than 24 hours',
          'Call the organisation directly to verify',
          'Do not act on fear; verify first',
          'Share the message with a trusted friend before responding',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      otp_theft: {
        scam_category: 'OTP / Credential Theft',
        how_it_works: 'Scammers initiate a transaction on your account and then trick you into sharing the OTP that authorises it — giving them full control of your funds.',
        what_attacker_wants: 'Your OTP, CVV, ATM PIN, or net-banking password.',
        protection_tips: [
          'NEVER share OTP with anyone — not even bank staff',
          'Banks will NEVER ask for OTP over WhatsApp',
          'If you shared an OTP, call your bank immediately to freeze the account',
          'Enable SMS/email alerts for all transactions',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      investment_fraud: {
        scam_category: 'Investment / Crypto Fraud',
        how_it_works: 'Fraudsters promise huge guaranteed returns on stocks, crypto, or MLM schemes. Early investors receive small payouts (from new victims) before the scheme collapses.',
        what_attacker_wants: 'Your investment money — which is never returned.',
        protection_tips: [
          'No legitimate investment guarantees fixed high returns',
          'Check SEBI registration before investing with anyone',
          'Be extra cautious of crypto investment groups on WhatsApp',
          'Report investment fraud to SEBI at scores.sebi.gov.in',
        ],
        report_links: [{ name: 'SEBI SCORES', url: 'https://scores.sebi.gov.in' }, { name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      job_offer: {
        scam_category: 'Fake Job / WFH Scam',
        how_it_works: 'Scammers post attractive work-from-home jobs with high pay. After you express interest, they ask for a registration or training fee, then disappear.',
        what_attacker_wants: 'Upfront registration fees and your personal documents.',
        protection_tips: [
          'Legitimate employers never charge for job applications',
          'Verify the company on LinkedIn or their official website',
          'Never pay any fee before starting a job',
          'Report fake job ads to cybercrime.gov.in',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      tech_support: {
        scam_category: 'Tech Support Scam',
        how_it_works: 'Fake alerts claim your device is infected. Calling the number leads to scammers who ask to install remote access software, then steal data or money.',
        what_attacker_wants: 'Remote access to your device, banking apps, and personal files.',
        protection_tips: [
          'Microsoft, Apple, and Google never call you about viruses',
          'Never install AnyDesk or TeamViewer for unknown callers',
          'Run a scan with your device\'s built-in security tool',
          'Block and report the number immediately',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      romance_scam: {
        scam_category: 'Romance / Emotional Scam',
        how_it_works: 'Scammers build fake romantic relationships over weeks or months, then claim an emergency (medical, legal, travel) and ask for urgent money transfers.',
        what_attacker_wants: 'Money via wire transfer, gift cards, or crypto.',
        protection_tips: [
          'Never send money to someone you have never met in person',
          'Reverse-image-search profile photos to spot fake accounts',
          'Talk to a trusted friend or family member before transferring any money',
          'Report romance scams to cybercrime.gov.in',
        ],
        report_links: [{ name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      loan_fraud: {
        scam_category: 'Instant Loan Fraud',
        how_it_works: 'Fraudsters promise instant loan approval with no documents or CIBIL check, then collect a "processing fee" and disappear without disbursing any loan.',
        what_attacker_wants: 'Upfront processing/documentation fees and your ID/banking details.',
        protection_tips: [
          'Legitimate lenders NEVER charge fees before loan disbursement',
          'Check RBI registered NBFCs on rbi.org.in',
          'Never share your bank account details for a "loan verification"',
          'Report to cybercrime.gov.in and RBI Sachet portal',
        ],
        report_links: [{ name: 'RBI Sachet', url: 'https://sachet.rbi.org.in' }, { name: 'cybercrime.gov.in', url: 'https://cybercrime.gov.in' }],
      },
      none: {
        scam_category: 'No Threat Detected',
        how_it_works: 'No significant scam patterns were found in this message.',
        what_attacker_wants: 'N/A — message appears legitimate.',
        protection_tips: [
          'Stay cautious with all unsolicited messages',
          'Never share OTPs or passwords',
          'Verify senders independently before acting',
          'Report suspicious messages to cybercrime.gov.in',
        ],
        report_links: [],
      },
    };
    return shields[type] || shields['none'];
  }

  function _uuid() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
      const r = Math.random() * 16 | 0;
      return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
    });
  }

  return { analyze };
})();
