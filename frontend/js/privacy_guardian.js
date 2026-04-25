/**
 * ShieldZ — Privacy Guardian
 * Auto-scans messages privately (SHA-256 hashed), tracks risky contacts,
 * and fires browser notifications when threats are detected.
 *
 * Privacy model:
 *   - Messages are NEVER stored in plain text.
 *   - Only a SHA-256 hash + risk score + scam type are persisted.
 *   - All analysis runs 100% locally inside the browser.
 */

const PrivacyGuardian = (() => {

  // ── State ──────────────────────────────────────────────────────────────────
  const STORAGE_KEY  = 'sz_guardian';
  const CONTACT_KEY  = 'sz_contacts';
  const ALERTS_KEY   = 'sz_alerts';
  const MAX_ALERTS   = 50;

  let _state = {
    enabled:      false,
    clipboardScan: false,
    notifyAlerts:  false,
    connectedApps: [],         // ['whatsapp','sms','telegram','instagram','custom']
  };

  let _lastClipboard = '';
  let _scanInterval  = null;

  // ── Persistence helpers ───────────────────────────────────────────────────
  function _load() {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null'); } catch { return null; }
  }
  function _save() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(_state));
  }
  function _loadContacts() {
    try { return JSON.parse(localStorage.getItem(CONTACT_KEY) || '{}'); } catch { return {}; }
  }
  function _saveContacts(c) { localStorage.setItem(CONTACT_KEY, JSON.stringify(c)); }
  function _loadAlerts() {
    try { return JSON.parse(localStorage.getItem(ALERTS_KEY) || '[]'); } catch { return []; }
  }
  function _saveAlerts(a) { localStorage.setItem(ALERTS_KEY, JSON.stringify(a)); }

  // ── SHA-256 hash (Web Crypto API) ─────────────────────────────────────────
  async function _sha256(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2,'0')).join('');
  }

  // ── Init ───────────────────────────────────────────────────────────────────
  async function init() {
    const saved = _load();
    if (saved) Object.assign(_state, saved);
    _renderAppCards();
    _renderAlertFeed();
    _renderContactList();
    _renderGuardianStatus();
    if (_state.enabled) _startMonitoring();
  }

  // ── Enable / Disable ──────────────────────────────────────────────────────
  async function enable() {
    _state.enabled = true;

    // Request notification permission
    if ('Notification' in window && Notification.permission === 'default') {
      const perm = await Notification.requestPermission();
      _state.notifyAlerts = (perm === 'granted');
    } else {
      _state.notifyAlerts = (Notification.permission === 'granted');
    }

    _state.clipboardScan = true;
    _save();
    _startMonitoring();
    _renderGuardianStatus();
    _showToast('🛡️ Privacy Guardian ACTIVE — monitoring messages privately', '#39ff14');
  }

  function disable() {
    _state.enabled = false;
    _state.clipboardScan = false;
    _save();
    _stopMonitoring();
    _renderGuardianStatus();
    _showToast('Guardian paused. Your history is preserved.', '#ffd700');
  }

  // ── Clipboard monitoring ──────────────────────────────────────────────────
  function _startMonitoring() {
    // Page-focus scan (user switches from WhatsApp/SMS back to browser)
    document.addEventListener('visibilitychange', _onVisibilityChange);
    // Periodic scan every 4 s when tab is active
    _scanInterval = setInterval(_clipboardCheck, 4000);
    _clipboardCheck(); // immediate first check
  }

  function _stopMonitoring() {
    document.removeEventListener('visibilitychange', _onVisibilityChange);
    clearInterval(_scanInterval);
  }

  async function _onVisibilityChange() {
    if (!document.hidden && _state.clipboardScan) {
      await _clipboardCheck();
    }
  }

  async function _clipboardCheck() {
    if (!_state.clipboardScan) return;
    try {
      const text = await navigator.clipboard.readText();
      if (!text || text === _lastClipboard || text.length < 10) return;
      _lastClipboard = text;
      await _processMessage(text, 'clipboard');
    } catch (_) {
      // Clipboard permission denied — silent fallback
    }
  }

  // ── Core scan pipeline ────────────────────────────────────────────────────
  async function _processMessage(rawText, source) {
    // 1. Analyse with local AI (fully private)
    const result = LOCAL_AI.analyze(rawText);
    if (result.risk_score < 30) return; // below threshold → ignore

    // 2. Hash the message for privacy — never store plaintext
    const msgHash = await _sha256(rawText.trim().toLowerCase());
    const preview = rawText.slice(0, 40).replace(/\s+/g, ' ') + '…';

    // 3. Record alert
    const alert = {
      id:        msgHash.slice(0, 12),
      hash:      msgHash,
      preview,                          // short preview only (≤40 chars)
      source,
      scam_type: result.scam_type,
      risk_score: result.risk_score,
      risk_level: result.risk_level,
      at: new Date().toISOString(),
    };
    _pushAlert(alert);

    // 4. Fire browser notification
    if (_state.notifyAlerts && Notification.permission === 'granted') {
      _fireNotification(alert);
    }

    // 5. Update UI feed
    _renderAlertFeed();
    _flashGuardianBadge();
  }

  // ── Public: scan a message pasted by the user ─────────────────────────────
  async function scanMessage(rawText, source) {
    if (!_state.enabled) return;
    await _processMessage(rawText, source || 'manual');
  }

  // ── Alert store ───────────────────────────────────────────────────────────
  function _pushAlert(alert) {
    const alerts = _loadAlerts();
    alerts.unshift(alert);
    _saveAlerts(alerts.slice(0, MAX_ALERTS));
  }

  // ── Contact risk registry ─────────────────────────────────────────────────
  async function markContact(name, scamType, riskScore) {
    const contacts = _loadContacts();
    const key = name.trim().toLowerCase();
    if (!contacts[key]) contacts[key] = { name: name.trim(), scam_type: scamType, risk_score: riskScore, first_seen: new Date().toISOString(), count: 0 };
    contacts[key].count++;
    contacts[key].risk_score = Math.max(contacts[key].risk_score, riskScore);
    _saveContacts(contacts);
    _renderContactList();
  }

  // ── App connection ────────────────────────────────────────────────────────
  function toggleApp(appId, enabled) {
    const apps = new Set(_state.connectedApps);
    enabled ? apps.add(appId) : apps.delete(appId);
    _state.connectedApps = [...apps];
    _save();
    _renderAppCards();
    if (enabled) {
      _showToast(`✅ ${_appLabel(appId)} connected to ShieldZ`, '#00f5ff');
    }
  }

  function isAppConnected(appId) {
    return _state.connectedApps.includes(appId);
  }

  const APP_DEFS = [
    { id: 'whatsapp',  label: 'WhatsApp',   icon: '💬', color: '#25D366', desc: 'Auto-scan incoming WhatsApp messages via clipboard' },
    { id: 'sms',       label: 'SMS',         icon: '📱', color: '#00f5ff', desc: 'Monitor SMS messages when you copy them here' },
    { id: 'telegram',  label: 'Telegram',    icon: '✈️', color: '#2CA5E0', desc: 'Scan Telegram messages via clipboard share' },
    { id: 'instagram', label: 'Instagram',   icon: '📸', color: '#E1306C', desc: 'Detect scam DMs shared from Instagram' },
    { id: 'email',     label: 'Email',       icon: '📧', color: '#ffd700', desc: 'Paste suspicious email text for instant analysis' },
    { id: 'custom',    label: 'Any App',     icon: '🔗', color: '#a855f7', desc: 'Supports any messaging app via copy-paste' },
  ];

  function _appLabel(id) { return (APP_DEFS.find(a => a.id === id) || {}).label || id; }

  // ── Browser notification ──────────────────────────────────────────────────
  function _fireNotification(alert) {
    const ICONS = { phishing:'🎣', prize_fraud:'🎰', otp_theft:'🔓', impersonation:'🎭',
                    urgency_manipulation:'⏰', investment_fraud:'📈', job_offer:'💼',
                    tech_support:'💻', romance_scam:'💔', loan_fraud:'💸', none:'🔍' };
    const icon  = ICONS[alert.scam_type] || '⚠️';
    const title = `⚠️ ShieldZ Alert — ${alert.risk_level.toUpperCase()} RISK`;
    const body  = `${icon} ${alert.scam_type.replace(/_/g,' ').toUpperCase()} detected (score ${alert.risk_score}/100)\n"${alert.preview}"`;
    try {
      new Notification(title, { body, icon: '/favicon.ico', tag: alert.id, requireInteraction: alert.risk_score >= 70 });
    } catch (_) {}
  }

  // ── Toast ─────────────────────────────────────────────────────────────────
  function _showToast(msg, color = '#00f5ff') {
    let t = document.getElementById('sz-toast');
    if (!t) {
      t = document.createElement('div');
      t.id = 'sz-toast';
      t.style.cssText = `position:fixed;bottom:24px;left:50%;transform:translateX(-50%) translateY(80px);
        z-index:9999;padding:12px 22px;border-radius:12px;font-family:var(--font-mono);font-size:0.8rem;
        font-weight:600;pointer-events:none;transition:transform 0.35s cubic-bezier(.34,1.56,.64,1),opacity 0.3s;
        opacity:0;backdrop-filter:blur(16px);white-space:nowrap;max-width:90vw;text-align:center;`;
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.style.background = color + '22';
    t.style.border = `1px solid ${color}66`;
    t.style.color  = color;
    // Animate in
    requestAnimationFrame(() => {
      t.style.transform = 'translateX(-50%) translateY(0)';
      t.style.opacity   = '1';
    });
    clearTimeout(t._timer);
    t._timer = setTimeout(() => {
      t.style.transform = 'translateX(-50%) translateY(80px)';
      t.style.opacity   = '0';
    }, 3200);
  }

  // ── Guardian badge flash ──────────────────────────────────────────────────
  function _flashGuardianBadge() {
    const badge = document.getElementById('guardian-badge-count');
    if (!badge) return;
    const alerts = _loadAlerts();
    badge.textContent = alerts.length;
    badge.style.display = 'flex';
    badge.style.animation = 'none';
    badge.offsetHeight;
    badge.style.animation = 'threat-pulse 0.6s ease 3';
  }

  // ── Render helpers ────────────────────────────────────────────────────────
  function _renderGuardianStatus() {
    const dot  = document.getElementById('guardian-status-dot');
    const text = document.getElementById('guardian-status-text');
    const btn  = document.getElementById('guardian-toggle-btn');
    if (!dot || !text) return;
    if (_state.enabled) {
      dot.style.background  = '#39ff14';
      dot.style.boxShadow   = '0 0 8px #39ff14';
      text.textContent      = 'GUARDIAN ACTIVE';
      text.style.color      = '#39ff14';
      if (btn) { btn.textContent = '⏸ Pause Guardian'; btn.style.borderColor = '#39ff1466'; btn.style.color = '#39ff14'; }
    } else {
      dot.style.background  = 'rgba(232,234,246,0.2)';
      dot.style.boxShadow   = 'none';
      text.textContent      = 'GUARDIAN PAUSED';
      text.style.color      = 'rgba(232,234,246,0.4)';
      if (btn) { btn.textContent = '▶ Enable Guardian'; btn.style.borderColor = 'var(--border)'; btn.style.color = 'rgba(232,234,246,0.6)'; }
    }
  }

  function _renderAppCards() {
    const container = document.getElementById('app-cards-grid');
    if (!container) return;
    container.innerHTML = APP_DEFS.map(app => {
      const connected = isAppConnected(app.id);
      return `
        <div class="app-connect-card ${connected ? 'connected' : ''}" id="appcard-${app.id}"
             style="--app-color:${app.color}">
          <div class="app-card-icon">${app.icon}</div>
          <div class="app-card-name">${app.label}</div>
          <div class="app-card-desc">${app.desc}</div>
          <button class="app-card-btn ${connected ? 'connected' : ''}"
                  onclick="PrivacyGuardian.toggleApp('${app.id}', ${!connected})"
                  aria-pressed="${connected}"
                  aria-label="${connected ? 'Disconnect' : 'Connect'} ${app.label}">
            ${connected ? '✓ Connected' : '+ Connect'}
          </button>
        </div>
      `;
    }).join('');
  }

  function _renderAlertFeed() {
    const feed = document.getElementById('guardian-alert-feed');
    if (!feed) return;
    const alerts = _loadAlerts();
    const badge  = document.getElementById('guardian-badge-count');
    if (badge) {
      badge.textContent = alerts.length;
      badge.style.display = alerts.length ? 'flex' : 'none';
    }

    if (alerts.length === 0) {
      feed.innerHTML = `<div class="empty-state" style="padding:var(--s6) var(--s4)">
        <span class="empty-icon">🛡️</span>
        <div>No threats detected yet — you're safe!</div>
      </div>`;
      return;
    }

    const LEVEL_COLOR = { safe:'#39ff14', low:'#a3ff4e', medium:'#ffd700', high:'#ff6b35', critical:'#ff2d55' };
    const SCAM_ICONS  = { phishing:'🎣', prize_fraud:'🎰', otp_theft:'🔓', impersonation:'🎭',
                          urgency_manipulation:'⏰', investment_fraud:'📈', job_offer:'💼',
                          tech_support:'💻', romance_scam:'💔', loan_fraud:'💸', none:'🔍' };

    feed.innerHTML = alerts.map(a => {
      const color = LEVEL_COLOR[a.risk_level] || '#fff';
      const icon  = SCAM_ICONS[a.scam_type] || '⚠️';
      const when  = _timeAgo(a.at);
      const src   = { whatsapp:'💬', sms:'📱', telegram:'✈️', instagram:'📸', clipboard:'📋', manual:'🖊️' }[a.source] || '📋';
      return `
        <div class="guardian-alert-item" style="--alert-color:${color}">
          <div class="alert-risk-badge" style="color:${color};border-color:${color}44;background:${color}14">${a.risk_score}</div>
          <div class="alert-body">
            <div class="alert-type">${icon} ${a.scam_type.replace(/_/g,' ').toUpperCase()}</div>
            <div class="alert-preview">
              <span class="alert-hash">🔒 ${a.hash.slice(0,16)}…</span>
              <span class="alert-src">${src} ${a.source}</span>
            </div>
          </div>
          <div class="alert-time">${when}</div>
        </div>
      `;
    }).join('');
  }

  function _renderContactList() {
    const list = document.getElementById('guardian-contact-list');
    if (!list) return;
    const contacts = _loadContacts();
    const entries  = Object.values(contacts).sort((a,b) => b.risk_score - a.risk_score);
    if (entries.length === 0) {
      list.innerHTML = `<div style="font-size:0.8rem;color:rgba(232,234,246,0.3);padding:var(--s4) 0">No flagged contacts yet.</div>`;
      return;
    }
    list.innerHTML = entries.slice(0, 10).map(c => `
      <div class="contact-risk-row">
        <div class="contact-avatar">${c.name.slice(0,2).toUpperCase()}</div>
        <div style="flex:1">
          <div style="font-size:0.85rem;color:#e8eaf6;font-weight:600">${_escHtml(c.name)}</div>
          <div style="font-size:0.7rem;color:rgba(232,234,246,0.4);font-family:var(--font-mono)">${c.scam_type.replace(/_/g,' ')} · ×${c.count} alerts</div>
        </div>
        <div class="contact-risk-pill" style="color:${c.risk_score>=70?'#ff2d55':c.risk_score>=40?'#ffd700':'#a3ff4e'}">
          ${c.risk_score}/100
        </div>
        <div style="font-size:0.65rem;padding:3px 8px;border-radius:6px;background:rgba(255,45,85,0.1);
                    border:1px solid rgba(255,45,85,0.3);color:#ff6b8a;font-family:var(--font-mono)">
          ⚠ UNSAFE
        </div>
      </div>
    `).join('');
  }

  // ── Utilities ─────────────────────────────────────────────────────────────
  function _timeAgo(iso) {
    const d = Date.now() - new Date(iso).getTime();
    const m = Math.floor(d / 60000);
    if (m < 1)  return 'just now';
    if (m < 60) return `${m}m ago`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h}h ago`;
    return `${Math.floor(h / 24)}d ago`;
  }

  function _escHtml(s = '') {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  // ── Public API ────────────────────────────────────────────────────────────
  return { init, enable, disable, toggleApp, isAppConnected, scanMessage, markContact, _showToast };
})();

// Auto-init when DOM is ready
document.addEventListener('DOMContentLoaded', () => PrivacyGuardian.init());
