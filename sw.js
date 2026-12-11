const V = 'nova-titolare-v12';
const FILES = ['./', './index.html', './offline.js', './app.js', './manifest.webmanifest', './sfondo.jpg', './icon-192.png', './icon-512.png', './apple-touch-icon.png'];
self.addEventListener('install', e => {
  // ogni file è salvato da solo: se uno non si scarica, gli altri restano comunque
  e.waitUntil(caches.open(V).then(c => Promise.all(FILES.map(f => c.add(new Request(f, { cache: 'reload' })).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
// rete prima (così gli aggiornamenti arrivano), cache se sei offline; se la copia manca, pagina di ripiego dell'app
const OFFLINE_HTML = '<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a1a24;color:#e6f0f5;font-family:system-ui,sans-serif;text-align:center;padding:24px"><div><h2>Nova Automation</h2><p>L\'app non è ancora salvata su questo telefono.</p><p>Aprila una volta con la rete accesa e aspetta la scritta "Pronta per l\'uso offline": poi funzionerà anche senza rete.</p></div>';
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(
    fetch(e.request, { cache: 'no-cache' }).then(res => {
      if (res.ok) { const copy = res.clone(); caches.open(V).then(c => c.put(e.request, copy)); }
      return res;
    }).catch(async () => {
      const r = await caches.match(e.request, { ignoreSearch: true }) || (e.request.mode === 'navigate' ? (await caches.match('./index.html') || await caches.match('./')) : null);
      if (r) return r;
      if (e.request.mode === 'navigate') return new Response(OFFLINE_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      return new Response('', { status: 504 });
    })
  );
});
// la pagina chiede se la copia offline è completa; se manca qualcosa e c'è rete, la completa
self.addEventListener('message', e => {
  if (!e.data || e.data.tipo !== 'stato') return;
  e.waitUntil((async () => {
    const c = await caches.open(V); let ok = true;
    for (const f of FILES) { if (!(await c.match(f))) { try { await c.add(new Request(f, { cache: 'reload' })); } catch (x) { ok = false; } } }
    if (e.source) e.source.postMessage({ tipo: 'stato', ok, v: V });
  })());
});
