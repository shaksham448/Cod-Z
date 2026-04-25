/**
 * ShieldZ — Risk Gauge (Animated SVG)
 * Draws an animated arc that fills from 0 to the risk score.
 */

const GAUGE_RADIUS = 80;
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * GAUGE_RADIUS; // ~502.65

const RISK_COLORS = {
  safe:     '#39ff14',
  low:      '#a3ff4e',
  medium:   '#ffd700',
  high:     '#ff6b35',
  critical: '#ff2d55',
};

/**
 * @param {number} score - 0 to 100
 * @param {string} level - safe|low|medium|high|critical
 */
function updateGauge(score, level) {
  const arc     = document.getElementById('gauge-arc');
  const numEl   = document.getElementById('gauge-score-number');
  const levelEl = document.getElementById('gauge-level-badge');
  const wrapper = document.getElementById('gauge-wrapper');

  if (!arc || !numEl) return;

  const color  = RISK_COLORS[level] || RISK_COLORS.medium;
  // We use half-circle convention: max offset = half circumference
  // Full arc = 251.2 (half of 502.65)
  const arcLen = GAUGE_CIRCUMFERENCE / 2;   // 251.2
  const offset = arcLen - (score / 100) * arcLen;

  // Apply stroke color
  arc.style.stroke = color;
  arc.style.strokeDasharray  = arcLen;
  arc.style.strokeDashoffset = arcLen;  // start at 0

  // Force reflow to restart transition
  void arc.getBoundingClientRect();

  arc.style.transition = 'stroke-dashoffset 1.2s cubic-bezier(0.16, 1, 0.3, 1), stroke 0.6s ease';
  arc.style.strokeDashoffset = offset;

  // Animate score number count-up
  animateCountUp(numEl, 0, score, 1200);
  numEl.style.color = color;
  numEl.style.textShadow = `0 0 20px ${color}60`;

  // Update badge
  if (levelEl) {
    levelEl.textContent = level.toUpperCase();
    levelEl.className = `risk-level-badge risk-${level}`;
    levelEl.style.borderColor = color;
    levelEl.style.color = color;
    levelEl.style.backgroundColor = `${color}14`;
  }

  // Critical alert glow
  if (level === 'critical' || level === 'high') {
    wrapper?.classList.add('glitch-active');
    setTimeout(() => wrapper?.classList.remove('glitch-active'), 2000);
  }
}

function animateCountUp(el, from, to, duration) {
  const start = performance.now();
  const step = (now) => {
    const elapsed = now - start;
    const progress = Math.min(elapsed / duration, 1);
    // Ease out expo
    const eased = progress === 1 ? 1 : 1 - Math.pow(2, -10 * progress);
    el.textContent = Math.round(from + (to - from) * eased);
    if (progress < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function resetGauge() {
  const arc     = document.getElementById('gauge-arc');
  const numEl   = document.getElementById('gauge-score-number');
  const levelEl = document.getElementById('gauge-level-badge');

  const arcLen = GAUGE_CIRCUMFERENCE / 2;
  if (arc) {
    arc.style.transition = 'none';
    arc.style.strokeDashoffset = arcLen;
    arc.style.stroke = 'rgba(0, 245, 255, 0.3)';
  }
  if (numEl) { numEl.textContent = '—'; numEl.style.color = 'var(--neon-cyan)'; }
  if (levelEl) { levelEl.textContent = 'SCANNING'; levelEl.className = 'risk-level-badge'; }
}
