/* Nova — uso offline: chiede al telefono di non cancellare i dati dell'app e mostra se la copia offline è completa */
(function () {
  if (!('serviceWorker' in navigator)) return;
  try { if (navigator.storage && navigator.storage.persist) navigator.storage.persist(); } catch (e) {}
  const pill = (txt, ok) => {
    let p = document.getElementById('offpill');
    if (!p) { p = document.createElement('div'); p.id = 'offpill'; p.style.cssText = 'position:fixed;left:50%;bottom:14px;transform:translateX(-50%);z-index:99999;padding:7px 14px;border-radius:20px;font:600 12px system-ui,sans-serif;color:#fff;box-shadow:0 2px 10px #0008;transition:opacity .5s;pointer-events:none'; document.body.appendChild(p); }
    p.textContent = txt; p.style.background = ok ? '#1f8a3b' : '#b45309'; p.style.opacity = 1;
    clearTimeout(p._t); if (ok) p._t = setTimeout(() => { p.style.opacity = 0; }, 3500);
  };
  let prove = 0;
  async function chiedi() {
    try {
      const reg = await navigator.serviceWorker.ready;
      const w = reg.active || navigator.serviceWorker.controller; if (!w) return;
      w.postMessage({ tipo: 'stato' });
    } catch (e) {}
  }
  navigator.serviceWorker.addEventListener('message', ev => {
    const d = ev.data || {}; if (d.tipo !== 'stato') return;
    if (d.ok) { let vista = false; try { vista = localStorage.getItem('off_ok') === d.v; localStorage.setItem('off_ok', d.v); } catch (e) {} if (!vista) pill('✓ Pronta per l\'uso offline', true); }
    else if (navigator.onLine && prove++ < 4) setTimeout(chiedi, 4000);
    else if (!navigator.onLine) pill('Copia offline incompleta: apri l\'app una volta con la rete', false);
  });
  window.addEventListener('load', () => setTimeout(chiedi, 1500));
  window.addEventListener('online', () => { prove = 0; setTimeout(chiedi, 1500); });
})();
