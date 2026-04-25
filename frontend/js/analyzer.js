/**
 * ShieldZ — Analyzer Module
 * Primary: calls FastAPI backend (Claude AI).
 * Fallback: ShieldZ Local AI engine (browser-side, always works).
 */

const API_BASE = 'http://localhost:8000/api/v1';

// ── Client-side Input Validity Rate tracking ──────────────────────────────────
window.ShieldZMetrics = {
  total: 0,
  success: 0,
  failed: 0,
  get ivr() {
    return this.total === 0 ? null : this.success / this.total;
  },
};

function updateIVRMetrics() {
  const m        = window.ShieldZMetrics;
  const bar      = document.getElementById('ivr-metrics-bar');
  const fill     = document.getElementById('ivr-bar-fill');
  const pct      = document.getElementById('ivr-pct');
  const okCount  = document.getElementById('ivr-success-count');
  const failCount= document.getElementById('ivr-fail-count');
  if (!bar) return;
  bar.classList.remove('hidden');
  const rate   = m.ivr ?? 0;
  const pctVal = Math.round(rate * 100);
  let color, pctColor;
  if (pctVal >= 80)      { color = 'linear-gradient(90deg,#39ff14,#00f5ff)'; pctColor = '#39ff14'; }
  else if (pctVal >= 50) { color = 'linear-gradient(90deg,#ffd700,#ff9500)'; pctColor = '#ffd700'; }
  else                   { color = 'linear-gradient(90deg,#ff2d55,#ff6b35)'; pctColor = '#ff6b35'; }
  if (fill)      { fill.style.width = `${pctVal}%`; fill.style.background = color; }
  if (pct)       { pct.textContent = `${pctVal}%`; pct.style.color = pctColor; }
  if (okCount)   okCount.textContent   = `✓ ${m.success} OK`;
  if (failCount) failCount.textContent = `✗ ${m.failed} Failed`;
  const pb = document.getElementById('ivr-progress-bar');
  if (pb) pb.setAttribute('aria-valuenow', pctVal);
}

// ── Attack-type display names & colours ───────────────────────────────────────
const ATTACK_META = {
  phishing:             { label: '🎣 Phishing Attack',           color: '#ff2d55' },
  prize_fraud:          { label: '🎰 Prize / Lottery Fraud',     color: '#ff6b35' },
  impersonation:        { label: '🎭 Authority Impersonation',   color: '#a855f7' },
  urgency_manipulation: { label: '⏰ Urgency Manipulation',      color: '#ff9500' },
  otp_theft:            { label: '🔓 OTP / Credential Theft',   color: '#ff2d55' },
  investment_fraud:     { label: '📈 Investment Fraud',          color: '#ff6b35' },
  job_offer:            { label: '💼 Fake Job / WFH Scam',      color: '#ffd700' },
  tech_support:         { label: '💻 Tech Support Scam',         color: '#a855f7' },
  romance_scam:         { label: '💔 Romance Scam',              color: '#ff2d55' },
  loan_fraud:           { label: '💸 Loan Fraud',                color: '#ff6b35' },
  none:                 { label: '✅ No Threat Detected',         color: '#39ff14' },
};

// ── Main entry point ──────────────────────────────────────────────────────────
async function analyzeMessage(message, source = 'unknown') {
  setAnalyzing(true);
  window.ShieldZMetrics.total++;

  let data = null;

  // 1. Try backend (Claude AI) with 5-second timeout
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const response = await fetch(`${API_BASE}/analyze`, {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify({ message, source }),
      signal : controller.signal,
    });
    clearTimeout(timer);

    if (response.ok) {
      data = await response.json();
      data._local = false;
    }
  } catch (_) {
    // Backend unavailable — fall through to local AI
  }

  // 2. Fallback: local AI engine (always works)
  if (!data) {
    data = LOCAL_AI.analyze(message);
  }

  window.ShieldZMetrics.success++;
  updateIVRMetrics();
  renderResults(data);
  addToLocalHistory(data, message);
  setAnalyzing(false);
}

// ── Render results ─────────────────────────────────────────────────────────────
function renderResults(data) {
  const resultsSection = document.getElementById('results-section');
  if (resultsSection) {
    resultsSection.classList.remove('hidden');
    resultsSection.classList.add('card-animate');
  }

  // 1. Risk Gauge
  updateGauge(data.risk_score, data.risk_level);

  // 2. Attack-type banner (prominent)
  renderAttackTypeBanner(data.scam_type, data.risk_score, data._local);

  // 3. Scam type chip
  const scamChip = document.getElementById('scam-type-chip');
  if (scamChip) {
    const meta = ATTACK_META[data.scam_type] || ATTACK_META.none;
    scamChip.textContent = meta.label;
    scamChip.style.color = meta.color;
    scamChip.style.borderColor = meta.color + '55';
    scamChip.style.background  = meta.color + '18';
  }

  // 4. Confidence bar
  const confFill = document.getElementById('confidence-fill');
  const confPct  = document.getElementById('confidence-pct');
  if (confFill) setTimeout(() => { confFill.style.width = `${Math.round(data.confidence * 100)}%`; }, 300);
  if (confPct) confPct.textContent = `${Math.round(data.confidence * 100)}%`;

  // 5. Educational reason
  const eduBox = document.getElementById('educational-reason');
  if (eduBox) eduBox.textContent = data.educational_reason;

  // 6. Red flags
  renderRedFlags(data.red_flags || []);

  // 7. URL threats
  renderUrlThreats(data.url_threats || []);

  // 8. Node badge
  const nodeBadge = document.getElementById('node-badge');
  if (nodeBadge) {
    nodeBadge.textContent = data._local
      ? '🤖 ShieldZ Local AI'
      : (data.node_routed ? '🌐 Antigravity Node' : '☁️ Anthropic Cloud');
  }

  // 9. Analysis ID
  const idEl = document.getElementById('analysis-id');
  if (idEl) idEl.textContent = (data.analysis_id || '').slice(0, 8).toUpperCase();

  // 10. Human Shield (auto-show for medium+ risk)
  if (data.risk_score >= 35 && data.human_shield) {
    setTimeout(() => showHumanShield(data.human_shield, data.scam_type), 800);
  }

  // 11. Scroll to results
  resultsSection?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ── Attack-type banner ────────────────────────────────────────────────────────
function renderAttackTypeBanner(scamType, riskScore, isLocal) {
  // Remove previous banner
  document.getElementById('attack-type-banner')?.remove();

  const meta    = ATTACK_META[scamType] || ATTACK_META.none;
  const isSafe  = scamType === 'none';
  const section = document.getElementById('results-section');
  if (!section) return;

  const banner = document.createElement('div');
  banner.id = 'attack-type-banner';
  banner.style.cssText = `
    background: linear-gradient(135deg, ${meta.color}22, ${meta.color}08);
    border: 1.5px solid ${meta.color}66;
    border-radius: 14px;
    padding: 18px 22px;
    margin-bottom: 20px;
    display: flex;
    align-items: center;
    gap: 16px;
    animation: fadeSlideUp 0.4s ease;
  `;

  banner.innerHTML = `
    <div style="font-size:2.4rem;flex-shrink:0">${isSafe ? '✅' : '⚠️'}</div>
    <div style="flex:1">
      <div style="font-family:var(--font-display);font-size:0.65rem;letter-spacing:0.2em;
                  color:${meta.color};opacity:0.75;margin-bottom:4px;text-transform:uppercase">
        ${isSafe ? 'SCAN COMPLETE — NO THREAT' : 'THREAT IDENTIFIED'}
      </div>
      <div style="font-family:var(--font-display);font-size:1.15rem;font-weight:800;
                  color:${meta.color};letter-spacing:0.04em">
        ${escHtml(meta.label)}
      </div>
      <div style="font-size:0.75rem;color:rgba(232,234,246,0.45);margin-top:4px;font-family:var(--font-mono)">
        Risk Score: <strong style="color:${meta.color}">${riskScore}/100</strong>
        &nbsp;·&nbsp;
        Engine: <span style="color:rgba(232,234,246,0.6)">${isLocal ? 'ShieldZ Local AI' : 'Claude AI'}</span>
      </div>
    </div>
    ${!isSafe ? `<div style="font-family:var(--font-mono);font-size:0.62rem;color:${meta.color};
                              opacity:0.8;text-align:center;padding:6px 10px;border:1px solid ${meta.color}44;
                              border-radius:8px;background:${meta.color}12;white-space:nowrap">
      DANGEROUS<br>MESSAGE
    </div>` : ''}
  `;

  // Insert at the top of results section
  section.prepend(banner);
}

// ── Supporting renderers ──────────────────────────────────────────────────────
function renderRedFlags(flags) {
  const container = document.getElementById('red-flags-container');
  if (!container) return;
  if (flags.length === 0) {
    container.innerHTML = '<span style="color:rgba(232,234,246,0.3);font-size:0.8rem">No specific flags detected.</span>';
    return;
  }
  container.innerHTML = `
    <div class="flags-list">
      ${flags.map((flag, i) => `
        <span class="flag-tag flag-item" style="animation-delay:${i * 60}ms">${escHtml(flag)}</span>
      `).join('')}
    </div>
  `;
}

function setAnalyzing(active) {
  const btn     = document.getElementById('analyze-btn');
  const btnText = document.getElementById('analyze-btn-text');
  const spinner = document.getElementById('analyze-spinner');
  if (btn)      btn.disabled = active;
  if (btnText)  btnText.textContent = active ? 'SCANNING...' : 'ANALYZE MESSAGE';
  if (spinner)  spinner.classList.toggle('hidden', !active);
}

function formatScamType(type = '') {
  const meta = ATTACK_META[type];
  return meta ? meta.label : type.replace(/_/g, ' ').toUpperCase();
}

// ── Local history ─────────────────────────────────────────────────────────────
function addToLocalHistory(data, message) {
  try {
    const history = JSON.parse(localStorage.getItem('sz_history') || '[]');
    history.unshift({
      id     : data.analysis_id,
      preview: message.slice(0, 70),
      score  : data.risk_score,
      level  : data.risk_level,
      type   : data.scam_type,
      at     : new Date().toISOString(),
    });
    localStorage.setItem('sz_history', JSON.stringify(history.slice(0, 20)));
    renderLocalHistory();
  } catch (_) {}
}

function renderLocalHistory() {
  const container = document.getElementById('history-list');
  if (!container) return;
  let history = [];
  try { history = JSON.parse(localStorage.getItem('sz_history') || '[]'); } catch (_) {}
  if (history.length === 0) {
    container.innerHTML = `<div class="empty-state"><span class="empty-icon">📭</span><div>No analyses yet</div></div>`;
    return;
  }
  const COLORS = { safe:'#39ff14', low:'#a3ff4e', medium:'#ffd700', high:'#ff6b35', critical:'#ff2d55' };
  container.innerHTML = history.map(item => {
    const color  = COLORS[item.level] || '#ffffff';
    const meta   = ATTACK_META[item.type] || ATTACK_META.none;
    const timeAgo = formatTimeAgo(item.at);
    return `
      <div class="history-item card-animate">
        <span class="history-score-pill" style="color:${color};border-color:${color}40;background:${color}14">
          ${item.score}
        </span>
        <span class="history-preview" style="flex:1">${escHtml(item.preview)}…</span>
        <span style="font-size:0.65rem;color:${color};font-family:var(--font-mono);white-space:nowrap">${escHtml(meta.label)}</span>
        <span class="history-time">${timeAgo}</span>
      </div>
    `;
  }).join('');
}

function formatTimeAgo(isoStr) {
  const diff = Date.now() - new Date(isoStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1)  return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24)  return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

function escHtml(str = '') {
  return String(str)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
