'use strict';
(() => {
  const container = document.getElementById('telemetry');
  if (!container) return;
  const button = document.getElementById('refresh-telemetry');
  const status = document.getElementById('refresh-status');
  let busy = false;
  async function refresh() {
    if (busy || document.hidden) return;
    busy = true;
    button.disabled = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(container.dataset.refreshUrl, {
        credentials: 'same-origin', cache: 'no-store', signal: controller.signal
      });
      if (response.redirected || response.status === 401 || response.status === 403) {
        window.location.reload();
        return;
      }
      if (!response.ok) throw new Error('Refresh failed');
      const parsed = new DOMParser().parseFromString(await response.text(), 'text/html');
      const fragment = parsed.querySelector('[data-telemetry-content]');
      if (!fragment) throw new Error('Invalid response');
      container.replaceChildren(fragment);
      status.textContent = 'Updated. Refreshes every 15 seconds while visible.';
    } catch {
      status.textContent = 'Refresh unavailable. Previous observations are retained.';
    } finally {
      clearTimeout(timeout);
      busy = false;
      button.disabled = false;
    }
  }
  button.addEventListener('click', refresh);
  const timer = setInterval(refresh, 15000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
})();

(() => {
  if (!document.getElementById('diagnostic-pending')) return;
  const timer = setInterval(() => { if (!document.hidden) window.location.reload(); }, 5000);
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
})();
