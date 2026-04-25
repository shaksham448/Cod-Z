/**
 * ShieldZ — App Controller
 * Matrix rain canvas, event wiring, source selector, main init.
 */

// ── Matrix Rain ───────────────────────────────────────────────────────────────
function initMatrixRain() {
  const canvas = document.getElementById('matrix-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  function resize() {
    canvas.width  = window.innerWidth;
    canvas.height = window.innerHeight;
  }
  resize();
  window.addEventListener('resize', resize);

  const chars = 'シアｶﾖｼ01アイウエオカキクケコ SHIELDZ ₹⚠ABCxyz0189'.split('');
  const fontSize = 13;
  let columns = Math.floor(canvas.width / fontSize);
  let drops = Array(columns).fill(1);

  function draw() {
    ctx.fillStyle = 'rgba(2, 2, 9, 0.05)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.fillStyle = '#00f5ff';
    ctx.font = `${fontSize}px JetBrains Mono, monospace`;

    drops.forEach((y, i) => {
      const char = chars[Math.floor(Math.random() * chars.length)];
      ctx.fillStyle = `rgba(0, 245, 255, ${Math.random() * 0.7 + 0.1})`;
      ctx.fillText(char, i * fontSize, y * fontSize);
      if (y * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i]++;
    });

    columns = Math.floor(canvas.width / fontSize);
    while (drops.length < columns) drops.push(Math.floor(Math.random() * -50));
    drops.length = columns;
  }

  setInterval(draw, 55);
}

// ── Source Selector ───────────────────────────────────────────────────────────
let activeSource = 'unknown';

function initSourceTabs() {
  document.querySelectorAll('.source-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.source-tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      activeSource = tab.dataset.source || 'unknown';
    });
  });
}

// ── Message Input ─────────────────────────────────────────────────────────────
function initMessageInput() {
  const textarea = document.getElementById('message-input');
  if (!textarea) return;

  textarea.addEventListener('input', () => {
    updateUrlPreview(textarea.value);
    updateCharCount(textarea.value.length);
  });

  textarea.addEventListener('paste', () => {
    // Small delay to get pasted content
    setTimeout(() => updateUrlPreview(textarea.value), 50);
  });

  // Demo messages on sample button clicks
  document.querySelectorAll('[data-sample]').forEach(btn => {
    btn.addEventListener('click', () => {
      const samples = {
        scam1: 'Congratulations! You have been selected as a lucky winner of ₹10 Lakh! To claim your prize, update your KYC immediately. Click: bit.ly/claim-prize-now Your account will be BLOCKED if not done within 24 hours. — SBI Bank Team',
        scam2: 'Dear Customer, Your HDFC Bank account has been suspended due to suspicious activity. Verify OTP immediately to restore access: http://hdfc-kyc-update.xyz/verify Ignore this and face legal action.',
        scam3: 'Work from Home OPPORTUNITY! Earn ₹50,000 monthly. No investment needed. Part time work. Apply now: tinyurl.com/wfh-jobs-2025 Limited slots! Reply JOIN to this number.',
        clean: 'Hi! Are you coming to the team meeting at 3pm today? Let me know if you need the conference room link.',
      };
      textarea.value = samples[btn.dataset.sample] || '';
      updateUrlPreview(textarea.value);
      updateCharCount(textarea.value.length);
      textarea.focus();
    });
  });
}

function updateCharCount(len) {
  const el = document.getElementById('char-count');
  if (el) el.textContent = `${len} / 5000`;
}

// ── Analyze Button ────────────────────────────────────────────────────────────
function initAnalyzeButton() {
  const btn = document.getElementById('analyze-btn');
  if (!btn) return;

  btn.addEventListener('click', async () => {
    const textarea = document.getElementById('message-input');
    const message  = textarea?.value?.trim();

    if (!message) {
      shakeElement(textarea);
      return;
    }

    if (message.length > 5000) {
      alert('Message too long (max 5000 characters).');
      return;
    }

    await analyzeMessage(message, activeSource);
    // Let guardian inspect the message too (privacy-safe: local only)
    if (typeof PrivacyGuardian !== 'undefined') {
      await PrivacyGuardian.scanMessage(message, activeSource);
    }
    renderLocalHistory();
  });

  // Enter shortcut (Ctrl/Cmd + Enter)
  document.getElementById('message-input')?.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') btn.click();
  });
}

function shakeElement(el) {
  if (!el) return;
  el.style.animation = 'none';
  el.offsetHeight; // reflow
  el.style.animation = 'glitch-skew 0.4s ease';
  el.style.borderColor = 'var(--risk-critical)';
  setTimeout(() => { el.style.borderColor = ''; el.style.animation = ''; }, 600);
}

// ── Human Shield Button ───────────────────────────────────────────────────────
function initShieldButton() {
  const btn = document.getElementById('open-shield-btn');
  if (btn) {
    btn.addEventListener('click', () => {
      if (window._lastHumanShield) {
        showHumanShield(window._lastHumanShield.data, window._lastHumanShield.type);
      }
    });
  }

  // ── Guardian toggle ──────────────────────────────────────────────────────
  const guardBtn = document.getElementById('guardian-toggle-btn');
  if (guardBtn) {
    guardBtn.addEventListener('click', () => {
      if (typeof PrivacyGuardian === 'undefined') return;
      const isActive = guardBtn.textContent.includes('Pause');
      if (isActive) {
        PrivacyGuardian.disable();
      } else {
        PrivacyGuardian.enable();
      }
    });
  }
}

// ── Health Check ──────────────────────────────────────────────────────────────
async function checkHealth() {
  const statusDot  = document.getElementById('status-dot');
  const statusText = document.getElementById('status-text');

  try {
    const res  = await fetch('http://localhost:8000/api/v1/health', { signal: AbortSignal.timeout(4000) });
    const data = await res.json();

    const isOk = data.status === 'operational';
    if (statusDot)  { statusDot.style.background  = isOk ? 'var(--risk-safe)' : 'var(--risk-medium)'; }
    if (statusText) { statusText.textContent = isOk ? 'ONLINE' : 'DEGRADED'; }
  } catch {
    if (statusDot)  statusDot.style.background  = 'var(--risk-critical)';
    if (statusText) statusText.textContent = 'OFFLINE';
  }
}

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initMatrixRain();
  initSourceTabs();
  initMessageInput();
  initAnalyzeButton();
  initShieldButton();
  renderLocalHistory();
  checkHealth();

  // Re-check health every 30s
  setInterval(checkHealth, 30000);
});
