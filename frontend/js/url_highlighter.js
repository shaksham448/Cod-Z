/**
 * ShieldZ — URL Highlighter
 * Detects URLs in pasted text and highlights them in the textarea preview.
 */

const URL_REGEX = /(?:https?:\/\/|www\.)\S+|(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|rb\.gy|cutt\.ly)\/\S+/gi;

const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
  'buff.ly', 'tiny.cc', 'is.gd', 'rb.gy', 'cutt.ly',
]);

/**
 * Extract URLs from a string.
 * @param {string} text
 * @returns {string[]}
 */
function extractUrlsFromText(text) {
  return [...new Set((text.match(URL_REGEX) || []))];
}

/**
 * Update the URL preview panel below the textarea.
 * @param {string} text - Current textarea content
 */
function updateUrlPreview(text) {
  const panel = document.getElementById('url-preview-panel');
  if (!panel) return;

  const urls = extractUrlsFromText(text);
  if (urls.length === 0) {
    panel.classList.add('hidden');
    return;
  }

  panel.classList.remove('hidden');
  panel.innerHTML = `
    <div class="section-title">🔗 Detected URLs (${urls.length})</div>
    ${urls.map(url => {
      const isShortener = isUrlShortener(url);
      return `
        <div class="url-threat-item ${isShortener ? 'suspicious' : ''}">
          <span class="url-status-icon">${isShortener ? '⚠️' : '🌐'}</span>
          <div style="flex:1;min-width:0">
            <div class="url-text">${escUrl(url)}</div>
            ${isShortener ? '<div class="url-threat-label">URL Shortener — destination unknown</div>' : ''}
          </div>
        </div>
      `;
    }).join('')}
  `;
}

/**
 * Render URL threat results from the API response.
 * @param {Array} urlThreats - URLThreat[] from analyze response
 */
function renderUrlThreats(urlThreats) {
  const panel = document.getElementById('url-threats-panel');
  if (!panel) return;

  if (!urlThreats || urlThreats.length === 0) {
    panel.classList.add('hidden');
    return;
  }

  panel.classList.remove('hidden');

  const maliciousCount = urlThreats.filter(t => t.is_malicious).length;
  const headerColor = maliciousCount > 0 ? 'var(--risk-critical)' : 'var(--neon-cyan)';

  panel.innerHTML = `
    <div class="section-title" style="color:${headerColor}">
      ${maliciousCount > 0 ? '🚨' : '🔗'} URL Analysis (${urlThreats.length} found${maliciousCount > 0 ? ` · ${maliciousCount} THREAT${maliciousCount > 1 ? 'S' : ''}` : ''})
    </div>
    ${urlThreats.map(threat => {
      const cls = threat.is_malicious ? 'malicious' :
                  (threat.threat_type?.includes('Shortener') ? 'suspicious' : '');
      const icon = threat.is_malicious ? '🚫' :
                   (threat.threat_type?.includes('Shortener') ? '⚠️' : '✅');
      return `
        <div class="url-threat-item ${cls} card-animate">
          <span class="url-status-icon">${icon}</span>
          <div style="flex:1;min-width:0">
            <div class="url-text">${escUrl(threat.url)}</div>
            ${threat.threat_type ? `<div class="url-threat-label">${escUrl(threat.threat_type)}</div>` : ''}
          </div>
          ${threat.blacklist_source ? `<span class="url-source-badge">${escUrl(threat.blacklist_source)}</span>` : ''}
        </div>
      `;
    }).join('')}
  `;
}

function isUrlShortener(url) {
  try {
    const hostname = new URL(url.startsWith('http') ? url : `https://${url}`).hostname.replace('www.', '');
    return SHORTENER_DOMAINS.has(hostname);
  } catch { return false; }
}

function escUrl(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
