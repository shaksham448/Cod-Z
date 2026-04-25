/**
 * ShieldZ — Human Shield Modal
 * Educational overlay that explains scam tactics when risk >= MEDIUM.
 */

const SCAM_ICONS = {
  phishing:              '🎣',
  prize_fraud:           '🎰',
  impersonation:         '🎭',
  urgency_manipulation:  '⏰',
  investment_fraud:      '📈',
  romance_scam:          '💔',
  tech_support:          '💻',
  job_offer:             '💼',
  otp_theft:             '🔓',
  loan_fraud:            '💸',
  none:                  '🔍',
};

let _currentData = null;
let _onClose = null;

/**
 * Show the Human Shield modal with scam education data.
 * @param {Object} humanShield - HumanShieldData from API response
 * @param {string} scamType    - ScamType enum value
 */
function showHumanShield(humanShield, scamType) {
  if (!humanShield) return;

  _currentData = { humanShield, scamType };
  const icon = SCAM_ICONS[scamType] || '🛡️';

  // Build modal DOM
  const backdrop = document.createElement('div');
  backdrop.id = 'human-shield-modal';
  backdrop.className = 'modal-backdrop';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  backdrop.setAttribute('aria-labelledby', 'shield-modal-title');

  backdrop.innerHTML = `
    <div class="modal-sheet" id="shield-modal-sheet">
      <div class="modal-header">
        <div class="modal-icon threat-pulse">${icon}</div>
        <div>
          <div class="modal-title" id="shield-modal-title">⚡ Human Shield Alert</div>
          <div class="modal-category">${escHtml(humanShield.scam_category)}</div>
        </div>
        <button class="modal-close" id="shield-modal-close" aria-label="Close shield modal">✕</button>
      </div>

      <div class="modal-body">

        <div>
          <div class="modal-section-label">🎯 How This Scam Works</div>
          <p class="modal-section-text">${escHtml(humanShield.how_it_works)}</p>
        </div>

        <div>
          <div class="modal-section-label">🏴‍☠️ What the Attacker Wants</div>
          <p class="modal-section-text">${escHtml(humanShield.what_attacker_wants)}</p>
        </div>

        <div>
          <div class="modal-section-label">🛡️ How to Protect Yourself</div>
          <div class="protection-tips" id="shield-tips">
            ${humanShield.protection_tips.map((tip, i) => `
              <div class="tip-item flag-item" style="animation-delay:${i * 80}ms">
                <span class="tip-number">0${i + 1}</span>
                <span>${escHtml(tip)}</span>
              </div>
            `).join('')}
          </div>
        </div>

        <div>
          <div class="modal-section-label">🚨 Report This Scam</div>
          <div class="report-links">
            ${(humanShield.report_links || []).map(link => `
              <a href="${escHtml(link.url)}" target="_blank" rel="noopener noreferrer" class="report-link">
                ↗ ${escHtml(link.name)}
              </a>
            `).join('')}
          </div>
        </div>

      </div>
    </div>
  `;

  document.body.appendChild(backdrop);

  // Close handlers
  document.getElementById('shield-modal-close').addEventListener('click', closeHumanShield);
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) closeHumanShield();
  });
  document.addEventListener('keydown', _escapeHandler);

  // Trap focus
  const sheet = document.getElementById('shield-modal-sheet');
  sheet?.focus();
}

function closeHumanShield() {
  const modal = document.getElementById('human-shield-modal');
  if (modal) {
    modal.style.opacity = '0';
    modal.style.transition = 'opacity 0.2s ease';
    setTimeout(() => modal.remove(), 220);
  }
  document.removeEventListener('keydown', _escapeHandler);
  if (typeof _onClose === 'function') _onClose();
}

function _escapeHandler(e) {
  if (e.key === 'Escape') closeHumanShield();
}

function escHtml(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
