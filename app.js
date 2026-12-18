'use strict';
/* Nova Titolare — crea le trasferte (da giorno a giorno), le assegna ai tecnici e associa la cartella OneDrive; gestisce i tecnici (utente + PIN),
   sfoglia le cartelle e consulta i rapporti ore. Parla solo col server Nova. */
const DEFAULT_URL = 'https://nova-gateway.francesco-oddi-lavoro.workers.dev';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const g = k => { try { return localStorage.getItem('tit_' + k) || ''; } catch { return ''; } };
const s = (k, v) => { try { v ? localStorage.setItem('tit_' + k, v) : localStorage.removeItem('tit_' + k); } catch {} };
const jg = (k, d) => { try { return JSON.parse(g(k)) ?? d; } catch { return d; } };
const busy = on => { $('#busy').hidden = !on; };
const norm = u => { u = (u || '').trim().replace(/\/+$/, ''); if (u && !/^https?:\/\//i.test(u)) u = 'https://' + u; return u; };
const pad = n => String(n).padStart(2, '0');
const isoD = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const pD = x => { const [y, m, d] = x.split('-').map(Number); return new Date(y, m - 1, d); };
const MC = ['gen', 'feb', 'mar', 'apr', 'mag', 'giu', 'lug', 'ago', 'set', 'ott', 'nov', 'dic'];
const periodo = (a, b) => { const x = pD(a), y = pD(b); return a === b ? `${x.getDate()} ${MC[x.getMonth()]} ${x.getFullYear()}` : (x.getMonth() === y.getMonth() && x.getFullYear() === y.getFullYear() ? `${x.getDate()}–${y.getDate()} ${MC[y.getMonth()]} ${y.getFullYear()}` : `${x.getDate()} ${MC[x.getMonth()]} – ${y.getDate()} ${MC[y.getMonth()]} ${y.getFullYear()}`); };
const dimen = n => n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' KB';

const ui = { tab: 'trasf', msg: '', sel: null, dir: '', q: '', cred: null, manual: false, locked: false };
let hiddenAt = 0;
const user = () => jg('user', null);
const loggedIn = () => !!(g('key') && user());
const url = () => g('url') || DEFAULT_URL;

// ---------- server ----------
async function api(path, opt = {}) {
  const ctl = new AbortController(), to = setTimeout(() => ctl.abort(), opt.timeout || 20000);
  try {
    const r = await fetch(url() + path, { method: opt.method || (opt.json !== undefined ? 'POST' : 'GET'), signal: ctl.signal,
      body: opt.json !== undefined ? JSON.stringify(opt.json) : opt.body,
      headers: { Authorization: 'Bearer ' + g('key'), ...(opt.json !== undefined ? { 'Content-Type': 'application/json' } : {}) } });
    if (!r.ok) {
      let m = ''; try { m = (await r.json()).error; } catch {}
      if (r.status === 401) { s('key', ''); s('user', ''); if (bioOn()) ui.locked = true; throw new Error(bioOn() ? 'Sessione scaduta: sblocca con impronta/viso.' : 'Accesso scaduto: entra di nuovo con il PIN.'); }
      throw new Error(m || 'Errore ' + r.status);
    }
    return r;
  } catch (e) {
    if (e.name === 'AbortError' || /Failed to fetch|Load failed|NetworkError/i.test(e.message)) throw new Error('Server non raggiungibile: controlla la connessione');
    throw e;
  } finally { clearTimeout(to); }
}
const aj = async (p, o) => (await api(p, o)).json();

// ---------- accesso con impronta / viso (passkey verificata dal server: dopo il primo accesso con PIN non serve più il PIN) ----------
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = t => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - t.length % 4) % 4)), c => c.charCodeAt(0));
const bioOk = async () => { try { return !!(window.PublicKeyCredential && window.isSecureContext && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch { return false; } };
const bioOn = () => !!g('cred');
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
async function pub(path, body) {
  let r;
  try { r = await fetch(url() + path, { method: body ? 'POST' : 'GET', headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined }); }
  catch (e) { const x = new Error('Server non raggiungibile: controlla la connessione'); x.rete = true; throw x; }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const x = new Error(j.error || 'Errore ' + r.status); x.status = r.status; throw x; }
  return j;
}
async function bioEnroll() {
  const u = user(), { ch } = await pub('/api/bio/challenge');
  const c = await navigator.credentials.create({ publicKey: { challenge: new TextEncoder().encode(ch), rp: { id: location.hostname, name: 'Nova Titolare' },
    user: { id: new TextEncoder().encode(u.username), name: u.username, displayName: u.name },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' }, timeout: 60000, attestation: 'none' } });
  const r = c.response;
  if (!r.getPublicKey || !r.getPublicKey()) throw new Error('questo telefono o browser non supporta la funzione');
  await api('/api/bio/register', { json: { ch, id: b64(c.rawId), spki: b64(r.getPublicKey()), alg: r.getPublicKeyAlgorithm(), clientDataJSON: b64(r.clientDataJSON) } });
  s('cred', b64(c.rawId));
}
async function bioUnlock() {
  const id = g('cred'), un = g('last') || (user() || {}).username || '';
  const cred = [{ type: 'public-key', id: unb64(id), transports: ['internal'] }];
  if (loggedIn()) {          // già dentro (blocco dopo un po' in background): basta il sensore, anche senza rete
    await navigator.credentials.get({ publicKey: { challenge: rnd(32), rpId: location.hostname, allowCredentials: cred, userVerification: 'required', timeout: 60000 } });
    return;
  }
  const { ch } = await pub('/api/bio/challenge');       // sessione scaduta o nuova apertura: il server verifica la firma e rilascia l'accesso
  const a = await navigator.credentials.get({ publicKey: { challenge: new TextEncoder().encode(ch), rpId: location.hostname, allowCredentials: cred, userVerification: 'required', timeout: 60000 } });
  const r = a.response;
  try {
    const j = await pub('/api/bio/login', { user: un, ch, id, clientDataJSON: b64(r.clientDataJSON), authenticatorData: b64(r.authenticatorData), signature: b64(r.signature) });
    if (j.user.role !== 'titolare' && !j.user.admin) { const x = new Error('Questo accesso è per i tecnici: usa l\'app Tecnici.'); x.fatale = true; throw x; }
    s('key', j.token); s('user', JSON.stringify(j.user)); s('last', j.user.username);
  } catch (e) { if (e.status === 401) { s('cred', ''); e.revocata = true; } throw e; }
}
async function bioForget() {
  const id = g('cred');
  if (id && loggedIn() && navigator.onLine) { try { await api('/api/bio/remove', { json: { id }, timeout: 6000 }); } catch {} }
  s('cred', '');
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (bioOn() && hiddenAt && Date.now() - hiddenAt > 60000 && loggedIn() && !ui.locked) { ui.locked = true; render(); }
  else if (loggedIn() && hiddenAt && Date.now() - hiddenAt > 60000 && ui.tab === 'trasf' && !ui.sel) { carica().then(render); }
});


// ---------- ora locale del tecnico (dal fuso orario del suo telefono: nessuna posizione) ----------
function oraLocale(tz, ts) {
  if (!tz) return null;
  try {
    const f = new Intl.DateTimeFormat('it-IT', { timeZone: tz, hour: '2-digit', minute: '2-digit', hour12: false, weekday: 'short' }).formatToParts(new Date());
    const P = k => (f.find(x => x.type === k) || {}).value || '', h = +P('hour') % 24, m = P('minute');
    const cls = (h >= 8 && h < 20) ? 'ok' : (h >= 22 || h < 6) ? 'no' : 'mid';
    const vecchio = ts && (Date.now() - ts > 36 * 3600 * 1000);
    return { ora: String(h).padStart(2, '0') + ':' + m, giorno: P('weekday'), cls, tz, vecchio, ts };
  } catch { return null; }
}
const COL_ORA = { ok: '#22c55e', mid: '#f59e0b', no: '#ef4444' };
function iconaOra(o) {
  return `<svg width="12" height="18" viewBox="0 0 12 18" style="vertical-align:-3px;margin-right:3px" aria-hidden="true"><rect x="1" y="1" width="10" height="16" rx="2.2" fill="none" stroke="${COL_ORA[o.cls]}" stroke-width="1.6"/><rect x="3" y="3.5" width="6" height="9" fill="${COL_ORA[o.cls]}" opacity=".85"/><circle cx="6" cy="14.6" r=".9" fill="${COL_ORA[o.cls]}"/></svg>`;
}
function oraHtml(t) {
  const o = oraLocale(t.tz, t.tz_ts);
  if (!o) return '<small>ora locale: non ancora comunicata</small>';
  const nome = o.tz.split('/').pop().replace(/_/g, ' ');
  return `<small>${iconaOra(o)}<b>${o.ora}</b> ${esc(o.giorno)} · ${esc(nome)}${o.vecchio ? ' · ultima rilevazione ' + new Date(o.ts).toLocaleDateString('it-IT', { day: '2-digit', month: '2-digit' }) : ''}</small>`;
}
// comunica il fuso orario di questo telefono (serve a chi guarda la mia ora locale)
async function tzInvia() {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone, ult = +g('tz_ts') || 0;
    if (!tz || (g('tz') === tz && Date.now() - ult < 6 * 3600 * 1000)) return;
    await api('/api/tz', { json: { tz }, timeout: 6000 });
    s('tz', tz); s('tz_ts', String(Date.now()));
  } catch {}
}

// ---------- dati ----------
let caricando = false;
async function carica() {
  if (!loggedIn() || caricando || !navigator.onLine) return;
  caricando = true;
  try {
    const [tr, tec] = await Promise.all([aj('/api/trasferte?tutte=1'), aj('/api/tecnici')]);
    s('tr', JSON.stringify(tr.trasferte)); s('tec', JSON.stringify(tec.tecnici)); s('ts', String(Date.now())); s('err', '');
    tzInvia();
    try { s('dst', JSON.stringify((await aj('/api/docstato')).v || {})); } catch {}
    try { s('ric', JSON.stringify((await aj('/api/richieste')).richieste || [])); } catch {}
    try { s('ore', JSON.stringify((await aj('/api/ore/stato')).stato || {})); } catch {}
    try { s('chi', JSON.stringify((await aj('/api/trasferte/chiusura')).stato || {})); } catch {}
  } catch (e) { s('err', e.message); }
  caricando = false;
}
// trasferte create dal titolare, in ordine di data
function elenco() {
  return jg('tr', []).map(t => ({ uid: t.uid, nome: t.nome, senzaNome: !!t.senza_nome, inizio: t.inizio, fine: t.fine, luogo: t.luogo || '', tecnici: t.tecnici || [], cartella: t.cartella || '' }))
    .sort((a, b) => a.inizio < b.inizio ? -1 : a.inizio > b.inizio ? 1 : 0);
}
const nomeTec = un => { const t = jg('tec', []).find(x => x.username === un); return t ? t.name : un; };

// ---------- schermate ----------
const hero = '<div class="hero"><img src="sfondo.jpg" alt="Nova Automation"></div>';
const tabs = () => `<div class="tabs">${[['trasf', '📅', 'Trasf.'], ['tec', '👷', 'Tecnici'], ['ore', '⏱', 'Ore'], ['mie', '👤', 'Mie'], ['dir', '📁', 'Cartelle'], ['imp', '⚙️', 'Impost.']].map(([k, i, n]) =>
  `<button class="${ui.tab === k ? '' : 'sec'}" data-act="tab" data-t="${k}">${i}<br>${n}</button>`).join('')}</div>`;

function vLogin() {
  return `<h1>Accesso titolare</h1><div class="box">
    <label>Utente<input type="text" id="lu" value="${esc(g('last') || 'lpietrini')}" autocapitalize="off" autocomplete="username" autocorrect="off" spellcheck="false"></label>
    <label>PIN<input type="password" id="lp" inputmode="numeric" pattern="[0-9]*" maxlength="8" placeholder="••••••" autocomplete="current-password"></label>
    <button data-act="login">Entra</button></div>
    <details class="box"><summary><small>Impostazioni server</small></summary>
    <input type="text" id="lurl" value="${esc(url())}" autocapitalize="off" autocorrect="off" spellcheck="false">
    <button class="sec small" data-act="saveurl">Salva indirizzo</button></details>`;
}
const vLock = () => `<h1>🔒 Accesso</h1><small>${esc((user() || {}).name || g('last'))}</small><button data-act="unlock">🔓 Entra con impronta / viso</button><button class="sec" data-act="relogin">Entra con utente e PIN</button>`;
const vOffer = () => `<h1>🔐 Entrare senza PIN?</h1><div class="box"><small>Attiva l'impronta o il viso di questo telefono: dalla prossima volta basterà il sensore, senza ricordare il PIN. Il PIN resta valido e puoi sempre usarlo.</small></div><button data-act="bioyes">🔐 Attiva impronta / viso</button><button class="sec" data-act="biono">Non ora</button>`;

const warnCart = '<small class="warn">⚠️ cartella OneDrive non ancora associata</small>';
// avviso: nella cartella della trasferta manca «Documentazione» o è vuota (solo trasferte non finite)
function warnDoc(e) {
  if (!e.cartella || e.fine < isoD(new Date())) return '';
  const d = (jg('dst', {}) || {})[e.uid]; if (!d || d.n > 0) return '';
  return `<br><small class="warn">⚠️ ${d.esiste ? 'Cartella «Documentazione» vuota' : 'Manca la cartella «Documentazione» (o «Documentazione tecnica»)'}: i tecnici non hanno documenti tecnici</small>`;
}
// avviso: trasferta con più tecnici dove qualcuno non ha ancora salvato il report ore (serve per il report unico)
function warnOre(e) {
  const o = (jg('ore', {}) || {})[e.uid]; if (!o || !o.mancanti || !o.mancanti.length) return '';
  return `<br><small class="warn">⚠️ Report ore mancanti: ${o.mancanti.map(m => esc(m.cognome || m.nome)).join(', ')}</small>`;
}
// trasferta chiusa dai tecnici + file (scontrini e report ore) già su OneDrive
function statoChi(e) { return (jg('chi', {}) || {})[e.uid] || null; }
function warnChi(e) {
  const c = statoChi(e); if (!c) return '';
  const inv = c.inviato ? '<br><small style="color:#7bd88f">✉ File inviati al cliente</small>' : '';
  if (c.tutteChiuse) return inv + `<br><small><b style="color:#e0b422">🔒 Trasferta chiusa</b> · ${c.fileOk ? '📂 File su OneDrive' : '<span class="warn">⏳ File non ancora caricati</span>'}</small>`;
  return inv + (c.chiuse ? `<br><small>🔒 Chiusa da ${c.chiuse} di ${c.tot} tecnici</small>` : '');
}
function vTrasf() {
  const oggi = isoD(new Date()), tutti = elenco(), tecs = jg('tec', []);
  const card = e => {
    const ass = e.tecnici.length > 0;
    return `<a class="fld${statoChi(e) && statoChi(e).tutteChiuse ? ' chiusa' : ''}" data-act="apri" data-uid="${esc(e.uid)}">${ass ? '✅' : '🔶'} <b>${esc(e.nome)}</b><br><small>${periodo(e.inizio, e.fine)}${e.luogo ? ' · ' + esc(e.luogo) : ''}</small>
      ${ass ? `<div class="chips">${e.tecnici.map(u => `<span class="chip">${esc(nomeTec(u))}</span>`).join('')}</div>` : '<br><small class="warn">Da assegnare a un tecnico</small>'}
      ${e.cartella ? warnDoc(e) : '<br>' + warnCart}${warnOre(e)}${warnChi(e)}</a>`;
  };
  const prox = tutti.filter(e => e.fine >= oggi), pass = tutti.filter(e => e.fine < oggi).reverse();
  const da = prox.filter(e => !e.tecnici.length).length, dc = tutti.filter(e => !e.cartella).length;
  const ts = +g('ts'), err = g('err');
  return `<h1>Trasferte</h1>
    ${!tecs.length ? '<div class="msg">Non hai ancora tecnici: aggiungili dalla scheda 👷 Tecnici.</div>' : ''}
    ${dc ? `<div class="msg">⚠️ ${dc} ${dc === 1 ? 'trasferta senza cartella OneDrive' : 'trasferte senza cartella OneDrive'}: i tecnici tengono tutto nel telefono finché non la associ (aprila e scrivi il nome).</div>` : ''}
    <button data-act="newman">+ Nuova trasferta</button>
    <div class="box"><small>${prox.length ? `In programma: ${prox.length}${da ? ` · da assegnare: <span class="warn">${da}</span>` : ' · tutte assegnate'}` : 'Nessuna trasferta in programma.'}</small>
    ${prox.map(card).join('')}
    ${pass.length ? `<details><summary><small>Passate (${pass.length})</small></summary>${pass.map(card).join('')}</details>` : ''}
    <small>${ts ? 'Aggiornato ' + new Date(ts).toLocaleString('it-IT', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : 'Mai aggiornato'}${err ? ' · ⚠️ ' + esc(err) : ''}</small></div>
    <button class="sec" data-act="refresh">🔄 Aggiorna</button>`;
}
// tecnici assegnati: in verde con la spunta (tocca per toglierli) + menu a tendina per aggiungerne
const tecBox = (sel, mode) => {
  const tecs = jg('tec', []), liberi = tecs.filter(t => !sel.includes(t.username));
  return (sel.length ? sel.map(u => `<button class="seg on" data-act="${mode === 'new' ? 'ntoggle' : 'toggle'}" data-u="${esc(u)}">✓ ${esc(nomeTec(u))} ✕</button>`).join('') : '<small>Nessun tecnico assegnato.</small>') +
    (liberi.length ? `<label>Aggiungi un tecnico<select data-tecadd="${mode}"><option value="">— scegli dal menu —</option>${liberi.map(t => `<option value="${esc(t.username)}">${esc(t.name)}</option>`).join('')}</select></label>` : (tecs.length ? '' : '<br><small>Nessun tecnico: aggiungili dalla scheda Tecnici.</small>'));
};
const ultimo = p => (p || '').split('/').filter(Boolean).pop() || '';
const boxCart = (cart, forEdit) => `<div class="box"><b>Cartella OneDrive</b><br>
    ${cart ? `<small>✅ <code>${esc(cart)}</code></small>` : warnCart}
    <button class="sec" data-act="pickopen" data-for="${forEdit ? 'edit' : 'new'}">📁 ${cart ? 'Cambia cartella' : 'Scegli la cartella su OneDrive'}</button>
    ${cart ? `<button class="sec small" data-act="${forEdit ? 'tclear' : 'cartoff'}">✕ Togli l'associazione</button>` : '<small>Se la cartella non c\'è ancora o non la sai, lascia così: la associ dopo. Intanto i tecnici tengono tutto nel telefono.</small>'}</div>`;
function vManual() {
  ui.nt = ui.nt || [];
  const nd = ui.nd || { i: isoD(new Date()), f: isoD(new Date()), l: '', n: '' };
  return `<h1>Nuova trasferta</h1><div class="box">
    <label>Dal<input type="date" id="mi" value="${esc(nd.i)}"></label>
    <label>Al<input type="date" id="mf" value="${esc(nd.f)}"></label>
    <label>Luogo (facoltativo)<input type="text" id="ml" value="${esc(nd.l)}" autocomplete="off"></label>
    ${ui.cart ? `<label>Nome della trasferta (preso dalla cartella)<input type="text" id="mn" value="${esc(ultimo(ui.cart))}" readonly></label>` : `<label>Nome provvisorio (facoltativo)<input type="text" id="mn" value="${esc(nd.n)}" placeholder="quando associ la cartella il nome diventa quello della cartella" autocapitalize="sentences" autocomplete="off"></label>`}
    <small style="display:block;margin:10px 0 2px"><b>Tecnici assegnati</b></small>${tecBox(ui.nt, 'new')}</div>
    ${boxCart(ui.cart || '', false)}
    <button data-act="mcrea">Crea trasferta</button>
    <button class="sec" data-act="tab" data-t="trasf">← Indietro</button>`;
}
// scelta della cartella navigando OneDrive (solo dentro «Trasferte»)
async function vPick() {
  const dir = ui.pick.dir, parti = dir.split('/'); let items = [], err = '';
  try { items = (await aj('/api/list?path=' + encodeURIComponent(dir))).items.filter(x => x.dir).sort((a, b) => a.name.localeCompare(b.name, 'it', { numeric: true })); }
  catch (e) { err = e.message; }
  const crumbs = parti.map((p, k) => `<a data-act="pickgo" data-p="${esc(parti.slice(0, k + 1).join('/'))}">${esc(p)}</a>`).join(' › ');
  return `<h1>Scegli la cartella</h1><div class="box"><small>${crumbs}</small>
    ${err ? `<div class="msg">${esc(err)}</div>` : ''}
    ${items.map(i => `<a class="fld" data-act="pickgo" data-p="${esc(dir + '/' + i.name)}">📁 <b>${esc(i.name)}</b></a>`).join('') || (err ? '' : '<br><small>Nessuna sottocartella qui.</small>')}</div>
    ${parti.length >= 2 ? `<button data-act="pickok">✓ Scegli questa cartella<br><small style="color:#031004;text-transform:none;letter-spacing:0">${esc(ultimo(dir))}</small></button>` : '<small>Apri l\'anno, il mese e poi la cartella della trasferta.</small>'}
    ${parti.length >= 2 ? `<div class="box"><small>Non c'è? Scrivi il nome di una nuova cartella qui dentro</small>
      <input type="text" id="pnew" placeholder="Nome nuova cartella" autocomplete="off"><button class="sec" data-act="picknew">+ Crea e scegli</button></div>` : ''}
    ${parti.length > 1 ? `<button class="sec" data-act="pickgo" data-p="${esc(parti.slice(0, -1).join('/'))}">← Su</button>` : ''}
    <button class="sec" data-act="pickx">Annulla, la associo dopo</button>`;
}
function vAssegna() {
  const e = elenco().find(x => x.uid === ui.sel);
  if (!e) { ui.sel = null; return vTrasf(); }
  return `<h1>${esc(e.nome)}</h1>
    <div class="box">
    <label>Dal<input type="date" id="ei" value="${esc(e.inizio)}"></label>
    <label>Al<input type="date" id="ef" value="${esc(e.fine)}"></label>
    <label>Luogo<input type="text" id="el" value="${esc(e.luogo)}" autocomplete="off"></label>
    ${e.cartella ? `<label>Nome della trasferta (preso dalla cartella)<input type="text" id="en" value="${esc(ultimo(e.cartella))}" readonly></label>` : `<label>Nome provvisorio (facoltativo)<input type="text" id="en" value="${e.senzaNome ? '' : esc(e.nome)}" placeholder="diventa quello della cartella quando la associ" autocomplete="off"></label>`}
    <button data-act="tsave">Salva date, luogo e nome</button></div>
    ${boxCart(e.cartella, true)}
    ${statoChi(e) ? `<div class="box"${statoChi(e).tutteChiuse ? ' style="border:2px solid #e0b422"' : ''}><b>🔒 Chiusura trasferta</b>${warnChi(e)}<br><button class="sec small" data-act="cliinv" data-uid="${esc(e.uid)}">${statoChi(e).inviato ? '☑' : '☐'} File inviati al cliente</button><br>${statoChi(e).tecnici.map(x => `<small>${x.chiusa ? '✅' : '⏳'} ${esc(x.nome)} · ${x.chiusa ? 'chiusa' : 'ancora aperta'} · ${x.fileOk ? 'file su OneDrive' : 'file non ancora caricati'}</small>`).join('<br>')}</div>` : ''}
    ${warnOre(e) ? `<div class="box"><b>⏱ Report ore</b>${warnOre(e)}<br><small>Le loro ore servono per il report unico: ai tecnici in ritardo arriva un avviso ogni ora.</small></div>` : ''}
    ${e.cartella ? `<div class="box"><b>📎 Documentazione tecnica</b><br>${warnDoc(e) ? warnDoc(e).replace('<br>', '') : '<small>✅ Documenti presenti: i tecnici assegnati li possono consultare e scaricare.</small>'}<br><small>Crea nella cartella della trasferta una sottocartella <b>Documentazione</b> (o <b>Documentazione tecnica</b>) e mettici i file.</small></div>` : ''}
    <div class="box"><b>Tecnici assegnati</b><br><small>Scegli dal menu per aggiungerne, tocca un nome verde per toglierlo: si salva subito e cambia subito anche nell'app del tecnico.</small>
    ${tecBox(e.tecnici, 'edit')}</div>
    <button class="sec" data-act="elimina" style="margin-top:14px">🗑 Elimina la trasferta</button>
    <small>L'eliminazione toglie la trasferta dalle app dei tecnici. La cartella e i file su OneDrive non vengono toccati.</small>
    <button class="sec" data-act="chiudisel">← Fine</button>`;
}
function vTec() {
  const tecs = jg('tec', []);
  const cred = ui.cred ? `<div class="box"><b>Accesso di ${esc(ui.cred.name)}</b><pre class="acc">${esc(ui.cred.testo)}</pre>
    <button data-act="share">📤 Condividi</button><button class="sec" data-act="copia">📋 Copia il testo</button>
    <small>Il PIN è salvato anche in <code>${esc(ui.cred.cartella)}/accesso.txt</code> sul server.</small>
    <button class="sec small" data-act="credok">Chiudi</button></div>` : '';
  const dd = ui.docs ? `<div class="box"><b>🪪 Documenti di ${esc(nomeTec(ui.docs.u))}</b>
    ${ui.docs.items.length ? ui.docs.items.map(i => `<a class="fld" data-act="apriF" data-p="${esc(ui.docs.cart + '/Documenti/' + i.name)}" data-n="${esc(i.name)}">🪪 ${esc(i.name.replace(/\.[^.]+$/, '').replace(/_/g, ' '))}<br><small>caricato il ${new Date(i.mtime * 1000).toLocaleDateString('it-IT')} · ${dimen(i.size)}</small></a>`).join('') : '<small>Nessun documento caricato.</small>'}
    <small>L'apertura di un documento viene registrata.</small><button class="sec small" data-act="tdocok">Chiudi</button></div>` : '';
  const R = jg('ric', []), aperte = R.filter(r => r.stato === 'aperta'), evase = R.filter(r => r.stato === 'evasa');
  const q = ui.rq, fq = q ? `<div class="box"><b>🪪 Richiedi un documento</b><br><small>A chi:</small><br>
    ${tecs.map(t => `<button class="seg${q.sel.includes(t.username) ? ' on' : ''}" data-act="rqtog" data-u="${esc(t.username)}">${q.sel.includes(t.username) ? '✓ ' : ''}${esc(t.name)}</button>`).join('')}
    <label>Documento<select id="rqdoc"><option value="passaporto"${q.doc === 'passaporto' ? ' selected' : ''}>Passaporto</option><option value="carta_identita"${q.doc === 'carta_identita' ? ' selected' : ''}>Carta d'identità</option><option value="altro"${q.doc === 'altro' ? ' selected' : ''}>Altro…</option></select></label>
    ${q.doc === 'altro' ? `<input type="text" id="rqnome" placeholder="Quale documento? (es. patente, visto)" value="${esc(q.nome)}" maxlength="40" autocomplete="off">` : ''}
    <small>Pagine:</small><br><button class="seg${q.lati === 'fb' ? ' on' : ''}" data-act="rqlati" data-v="fb">Fronte e retro</button><button class="seg${q.lati === '1' ? ' on' : ''}" data-act="rqlati" data-v="1">Una pagina</button>
    <input type="text" id="rqnota" placeholder="Nota per il tecnico (facoltativa)" value="${esc(q.nota)}" maxlength="200" autocomplete="off">
    <button data-act="rqsend">📨 Invia la richiesta</button><button class="sec small" data-act="rqclose">Annulla</button>
    <small>Il tecnico riceve una notifica e, nella sua app, un avviso che resta finché non carica il documento.</small></div>` : '';
  const lr = aperte.length || evase.length ? `<div class="box"><b>Richieste di documenti</b>
    ${aperte.map(r => `<div class="fld">⏳ <b>${esc(r.nome_utente)}</b>: ${esc(r.label)}${r.lati === 'fb' ? ' (fronte e retro)' : ''}<br><small>chiesto il ${new Date(r.ts).toLocaleDateString('it-IT')} · ancora da caricare</small><button class="sec small" data-act="rqann" data-id="${esc(r.id)}">Annulla richiesta</button></div>`).join('')}
    ${evase.map(r => `<div class="fld">✅ <b>${esc(r.nome_utente)}</b>: ${esc(r.label)}<br><small>caricato il ${new Date(r.ts_ev).toLocaleDateString('it-IT')}</small></div>`).join('')}</div>` : '';
  return `<h1>Tecnici</h1>${cred}${dd}${fq || '<button data-act="rqopen">🪪 Richiedi un documento</button>'}${lr}
    <div class="box"><small>Aggiungi un tecnico</small>
      <input type="text" id="tn" placeholder="Nome (anche più parole)" autocapitalize="words" autocomplete="off">
      <input type="text" id="tc" placeholder="Cognome" autocapitalize="words" autocomplete="off">
      <button data-act="tadd">+ Aggiungi e condividi accesso</button></div>
    <div class="box">${tecs.map(t => `<div class="fld"><b>${esc(t.name)}</b> <small>· utente ${esc(t.username)}</small><br>${oraHtml(t)}
      <div class="row"><button class="sec small" data-act="rqopen" data-u="${esc(t.username)}">📨 Richiedi</button><button class="sec small" data-act="tdoc" data-u="${esc(t.username)}">🪪 Documenti</button><button class="sec small" data-act="tpin" data-u="${esc(t.username)}">🔑 Nuovo PIN</button><button class="sec small" data-act="trem" data-u="${esc(t.username)}">🗑 Rimuovi</button></div></div>`).join('') || '<small>Nessun tecnico.</small>'}</div>`;
}
const MESI_IT = ['gennaio', 'febbraio', 'marzo', 'aprile', 'maggio', 'giugno', 'luglio', 'agosto', 'settembre', 'ottobre', 'novembre', 'dicembre'];
const cap = t => t.charAt(0).toUpperCase() + t.slice(1);
// PDF mensili: Report Mensili/<AAAA-MM Mese>/Ore_<Nome>_<Mese>_<anno>.pdf (+ vecchia posizione Tecnici/<Nome>/Ore mensili)
async function pdfMensili(t, vecchi) {
  const pre = 'Ore_' + String(t.name).replace(/[\\/:*?"<>|]/g, '_').trim().replace(/ /g, '_') + '_', out = vecchi.slice();
  let mesi = []; try { mesi = ((await aj('/api/list?path=' + encodeURIComponent('Report Mensili'))).items || []).filter(i => i.dir); } catch {}
  const liste = await Promise.all(mesi.map(async m => { try { return ((await aj('/api/list?path=' + encodeURIComponent('Report Mensili/' + m.name))).items || []).map(i => ({ ...i, path: 'Report Mensili/' + m.name + '/' + i.name })); } catch { return []; } }));
  for (const l of liste) for (const i of l) if (!i.dir && i.name.startsWith(pre)) out.push(i);
  return out;
}
// riepiloghi mensili dei tecnici: cartella Tecnici/<nome>/Ore mensili (PDF «Ore_<Nome>_<Mese>_<anno>.pdf» + dati «Ore_AAAA-MM.json»)
async function vOre() {
  const tecs = jg('tec', []);
  if (!tecs.some(t => t.username === ui.ore)) ui.ore = '';
  const sel = `<label>Tecnico<select data-oresel="1"><option value="">— scegli un tecnico —</option>${tecs.map(t => `<option value="${esc(t.username)}"${t.username === ui.ore ? ' selected' : ''}>${esc(t.name)}</option>`).join('')}</select></label>`;
  let corpo = '';
  const t = tecs.find(x => x.username === ui.ore);
  if (!tecs.length) corpo = '<div class="msg">Non hai ancora tecnici: aggiungili dalla scheda 👷 Tecnici.</div>';
  else if (t) {
    const dir = t.cartella + '/Ore mensili';
    let items = null, err = '';
    try { items = (await aj('/api/list?path=' + encodeURIComponent(dir))).items; }
    catch (e) { if (/inesistente|404/i.test(e.message)) items = []; else err = e.message; }
    if (err) corpo = `<div class="msg">${esc(err)}</div>`;
    else {
      const pdf = {}, dati = new Set();
      const pdfTutti = await pdfMensili(t, items.filter(i => !i.dir && /\.pdf$/i.test(i.name)).map(i => ({ ...i, path: dir + '/' + i.name })));
      for (const i of [...items.filter(i => !i.dir && !/\.pdf$/i.test(i.name)), ...pdfTutti]) {
        if (i.dir) continue;
        const m = /^Ore_.*_([A-Za-zàèéìòù]+)_(\d{4})\.pdf$/i.exec(i.name);
        if (m) { const k = MESI_IT.indexOf(m[1].toLowerCase()); if (k >= 0) { const key = m[2] + '-' + String(k + 1).padStart(2, '0'); if (!pdf[key] || i.mtime > pdf[key].mtime) pdf[key] = i; } continue; }
        const d = /^Ore_(\d{4}-\d{2})\.json$/.exec(i.name); if (d) dati.add(d[1]);
      }
      const lab = k => { const [y, m] = k.split('-').map(Number); return cap(MESI_IT[m - 1]) + ' ' + y; };
      const chiavi = [...new Set([...Object.keys(pdf), ...dati])].sort().reverse();       // dal mese più recente
      const dettagli = await Promise.all(chiavi.map(async k => {
        if (!dati.has(k)) return null;
        try { return await (await api('/api/file?path=' + encodeURIComponent(dir + '/Ore_' + k + '.json'))).json(); } catch { return null; }
      }));
      const LUOGHI = ['Ufficio', 'Trasferta Italia', 'Trasferta EU', 'Trasferta Extra EU'], VOCI = ['Viaggio', 'Lavoro', 'Ferie', 'Malattia', 'Hr di permesso', 'Riposo Compensativo'];
      const fh = h => String(Math.round(h * 100) / 100).replace('.', ',');
      const gg = h => fh(h / 8) + ' gg';
      const ggn = n => n + (n === 1 ? ' giornata' : ' giornate');
      // giornate forfettarie: ogni giorno con Lavoro o Viaggio conta 1, qualunque sia il numero di ore (giorno misto = Lavoro; più destinazioni = quella con più ore)
      const forf = righe => { const G = {}; for (const r of righe) { const h = Number(r.ore); if (!(h > 0) || !r.data) continue; let v = r.voce, l = r.luogo || ''; if (v === 'Ufficio') { v = 'Lavoro'; l = 'Ufficio'; } if ((v !== 'Lavoro' && v !== 'Viaggio') || !l) continue; const g = G[r.data] = G[r.data] || { Lavoro: {}, Viaggio: {} }; g[v][l] = (g[v][l] || 0) + h; } const o = { Lavoro: 0, Viaggio: 0, luoghi: {} }; for (const g of Object.values(G)) { const v = Object.keys(g.Lavoro).length ? 'Lavoro' : 'Viaggio', l = Object.entries(g[v]).sort((a, b) => b[1] - a[1])[0][0]; o[v]++; o.luoghi[l] = (o.luoghi[l] || 0) + 1; } return o; };
      const riga = (n, v, ind, ggv) => `<div class="row"><span>${ind ? '&nbsp;&nbsp;· ' : ''}${n}</span><b style="flex:0 0 auto">${fh(v)} h · ${ggv === undefined ? gg(v) : ggn(ggv)}</b></div>`;
      const box = (k, d) => {
        const pf = pdf[k], bt = pf ? `<button class="sec small" data-act="apriF" data-p="${esc(pf.path)}" data-n="${esc(pf.name)}">📄 Apri il PDF · emesso il ${new Date(pf.mtime * 1000).toLocaleDateString('it-IT')}</button>` : '<small>PDF non ancora creato (mese in compilazione)</small>';
        if (!d) return `<div class="box"><small>Riepilogo ${lab(k)}</small><br><small>Dati non leggibili.</small>${bt}</div>`;
        const tv = {}, tl = {}; let tot = 0, lav = 0;
        for (const r of d.righe || []) {
          const h = Number(r.ore); if (!(h > 0)) continue;
          let v = r.voce, l = r.luogo || ''; if (v === 'Ufficio') { v = 'Lavoro'; l = 'Ufficio'; }
          tv[v] = (tv[v] || 0) + h; tot += h;
          if ((v === 'Lavoro' || v === 'Viaggio') && l) { tl[l] = (tl[l] || 0) + h; lav += h; }
        }
        const F = forf(d.righe || []), assH = Object.entries(tv).filter(([v]) => v !== 'Lavoro' && v !== 'Viaggio').reduce((a, [, h]) => a + h, 0);
        const extra = Object.keys(tv).filter(v => !VOCI.includes(v));
        return `<div class="box"><small>Riepilogo ${lab(k)}</small>
          ${[...VOCI, ...extra].filter(v => tv[v]).map(v => riga(esc(v), tv[v], 0, v === 'Lavoro' || v === 'Viaggio' ? F[v] : undefined)).join('')}
          ${lav ? `<div class="row"><span><b>Ore di lavoro</b> (Lavoro + Viaggio)</span><b style="flex:0 0 auto">${fh(lav)} h · ${ggn(F.Lavoro + F.Viaggio)}</b></div>` + LUOGHI.filter(v => tl[v]).map(v => riga(v, tl[v], 1, F.luoghi[v] || 0)).join('') : ''}
          <div class="row"><span><b>Totale</b></span><b style="flex:0 0 auto">${fh(tot)} h · ${fh(F.Lavoro + F.Viaggio + assH / 8)} gg</b></div><small>Lavoro e viaggio a giornate intere (1 giorno impegnato = 1 giornata); assenze: 8 ore = 1 giornata</small>${bt}</div>`;
      };
      corpo = chiavi.length ? `<small>Riepiloghi di ${esc(t.name)} · dal più recente</small>` + chiavi.map((k, i) => box(k, dettagli[i])).join('') : '<div class="box"><small>Nessun riepilogo presente per questo tecnico.</small></div>';
    }
  }
  return `<h1>Ore mensili</h1><div class="box">${sel}</div>${corpo}`;
}
// «Mie»: le trasferte assegnate a me come tecnico. L'app tecnici sta sullo stesso sito, quindi entra con lo stesso accesso (nessun secondo login).
const URL_TEC = 'https://francescooddi.github.io/nova-tecnico/';
function ssoTecnici() {
  const u = user(); if (!u) return;
  try {
    localStorage.setItem('tec_url', url()); localStorage.setItem('tec_key', g('key')); localStorage.setItem('tec_user', JSON.stringify(u));
  } catch {}
}
function vMie() {
  ssoTecnici();
  const u = user(), mie = jg('tr', []).filter(t => (t.tecnici || []).includes(u && u.username)).sort((a, b) => a.inizio < b.inizio ? -1 : 1);
  const elencoMie = `<div class="box"><b>Trasferte assegnate a te</b><br>${mie.length ? mie.map(t => `<small>📅 ${esc(t.nome || '')} · ${t.inizio.slice(8)}/${t.inizio.slice(5, 7)}–${t.fine.slice(8)}/${t.fine.slice(5, 7)}${t.luogo ? ' · ' + esc(t.luogo) : ''}${t.cartella ? '' : ' · ⚠️ cartella non associata'}</small>`).join('<br>') : '<small>Nessuna trasferta assegnata a te.</small>'}</div>`;
  return elencoMie + `<iframe class="mie" src="${URL_TEC}?home=1" title="Le mie trasferte" allow="camera; clipboard-write; web-share"></iframe>
    <small><a href="${URL_TEC}" target="_blank" rel="noopener" style="color:var(--ciano)">Apri a schermo intero</a></small>`;
}
async function vDir() {
  let items = [], err = '', ris = null;
  try {
    if (ui.q) ris = (await aj('/api/search?path=&q=' + encodeURIComponent(ui.q))).items;
    else items = (await aj('/api/list?path=' + encodeURIComponent(ui.dir))).items;
  } catch (e) { err = e.message; }
  const parti = ui.dir ? ui.dir.split('/') : [];
  const crumbs = ['<a data-act="vai" data-p="">Nova</a>'].concat(parti.map((p, i) => `<a data-act="vai" data-p="${esc(parti.slice(0, i + 1).join('/'))}">${esc(p)}</a>`)).join(' › ');
  const ord = items.slice().sort((a, b) => (b.dir - a.dir) || a.name.localeCompare(b.name, 'it'));
  const rigaF = (p, n, sz, mt) => `<a class="fld" data-act="apriF" data-p="${esc(p)}" data-n="${esc(n)}">📄 ${esc(n)}<br><small>${dimen(sz)} · ${new Date(mt * 1000).toLocaleDateString('it-IT')}${ui.q ? ' · ' + esc(p.slice(0, p.length - n.length - 1)) : ''}</small></a>`;
  return `<h1>Cartelle</h1>
    <div class="row"><input type="text" id="qs" placeholder="Cerca file…" value="${esc(ui.q)}" autocapitalize="off" autocomplete="off"><button class="sec small" style="flex:0 0 90px" data-act="cerca">${ui.q ? 'Azzera' : 'Cerca'}</button></div>
    ${err ? `<div class="msg">${esc(err)}</div>` : ''}
    <div class="box">${ui.q ? `<small>${ris.length} risultati</small>` : `<small>${crumbs}</small>`}
    ${ris ? ris.map(f => rigaF(f.path, f.name, f.size, f.mtime)).join('') :
      ord.map(i => i.dir ? `<a class="fld" data-act="vai" data-p="${esc((ui.dir ? ui.dir + '/' : '') + i.name)}">📁 <b>${esc(i.name)}</b></a>` : rigaF((ui.dir ? ui.dir + '/' : '') + i.name, i.name, i.size, i.mtime)).join('') || '<br><small>Cartella vuota.</small>'}</div>
    ${ui.dir && !ui.q ? `<button class="sec" data-act="vai" data-p="${esc(parti.slice(0, -1).join('/'))}">← Su</button>` : ''}`;
}
async function vImp() {
  let c = {}; try { c = await aj('/api/config'); } catch {}
  const bio = await bioOk();
  return `<h1>Impostazioni</h1>
    <div class="box"><b>Link dell'app tecnici</b><br><small>Se lo scrivi, finisce nel testo dell'accesso che mandi ai tecnici.</small>
      <input type="text" id="lat" value="${esc(c.url_app_tecnici || '')}" placeholder="https://francescooddi.github.io/nova-tecnico/" autocapitalize="off" autocomplete="off" autocorrect="off" spellcheck="false">
      <button class="sec" data-act="latsave">Salva</button></div>
    <div class="box"><b>Il tuo PIN</b>
      <input type="password" id="np" inputmode="numeric" pattern="[0-9]*" maxlength="8" placeholder="Nuovo PIN (4-8 cifre)" autocomplete="new-password">
      <button class="sec" data-act="pinsave">Cambia PIN</button></div>
    ${bio ? `<button class="sec" data-act="bio">🔐 Sblocco impronta/viso: ${bioOn() ? 'attivo' : 'non attivo'}</button>` : ''}
    <div class="box"><small>Server: ${esc(url())}</small></div>
    <button class="sec" data-act="logout">🚪 Esci (${esc(user().username)})</button>`;
}

async function render() {
  const msg = ui.msg ? `<div class="msg">${esc(ui.msg)}</div>` : ''; ui.msg = '';
  let h;
  if (!loggedIn() && !bioOn()) h = vLogin();
  else if (bioOn() && (ui.locked || !loggedIn())) h = vLock();
  else if (ui.offerBio) h = vOffer();
  else {
    let body = '';
    if (ui.pick) body = await vPick();
    else if (ui.sel) body = vAssegna();
    else if (ui.manual) body = vManual();
    else if (ui.tab === 'trasf') body = vTrasf();
    else if (ui.tab === 'tec') body = vTec();
    else if (ui.tab === 'ore') body = await vOre();
    else if (ui.tab === 'mie') body = vMie();
    else if (ui.tab === 'dir') body = await vDir();
    else body = await vImp();
    h = (ui.sel || ui.manual || ui.pick ? '' : tabs()) + msg + body;
    $('#app').innerHTML = (ui.tab === 'mie' && !ui.sel && !ui.manual && !ui.pick ? '' : hero) + h; return;
  }
  $('#app').innerHTML = hero + msg + h;
}

// ---------- azioni ----------
async function salvaAss(e, tecnici) {
  const t = await aj('/api/assegna', { json: { uid: e.uid, nome: e.senzaNome ? '' : e.nome, inizio: e.inizio, fine: e.fine, luogo: e.luogo, tecnici } });
  const tr = jg('tr', []).filter(x => x.uid !== t.uid); tr.push(t); s('tr', JSON.stringify(tr));
  return t;
}
async function mostraAccesso(r) {
  ui.cred = r; s('tec', JSON.stringify([...jg('tec', []).filter(x => x.username !== r.username), { username: r.username, name: r.name, cartella: r.cartella }].sort((a, b) => a.name.localeCompare(b.name))));
  try { if (navigator.share) await navigator.share({ text: r.testo }); } catch {}
}
const bozza = () => { if ($('#mi')) ui.nd = { i: $('#mi').value, f: $('#mf').value, l: $('#ml').value, n: $('#mn').value }; };
// associa la cartella scelta: per una trasferta nuova la tiene in bozza, per una esistente la salva subito
async function sceglie(path) {
  if (ui.pick.for === 'new') { ui.cart = path; ui.pick = null; if (ui.nd) ui.nd.n = ultimo(path); return; }
  const e = elenco().find(x => x.uid === ui.sel); if (!e) { ui.pick = null; return; }
  busy(true);
  try { const t = await aj('/api/assegna', { json: { uid: e.uid, nome: e.senzaNome ? ultimo(path) : e.nome, inizio: e.inizio, fine: e.fine, luogo: e.luogo, tecnici: e.tecnici, cartella: path } });
    const tr = jg('tr', []).filter(x => x.uid !== t.uid); tr.push(t); s('tr', JSON.stringify(tr)); ui.pick = null; ui.msg = 'Cartella associata: ' + t.cartella + (t.nome && t.nome !== e.nome ? '\nNome della trasferta: «' + t.nome + '»' : ''); }
  catch (er) { ui.msg = er.message; }
  busy(false);
}
const actions = {
  tab(el) { ui.tab = el.dataset.t; ui.sel = null; ui.manual = false; ui.pick = null; ui.cart = ''; ui.q = ''; if (ui.tab === 'trasf' || ui.tab === 'mie') return carica(); },
  async login() {
    const u = ($('#lu').value || '').trim().toLowerCase(), pin = ($('#lp').value || '').trim();
    if (!u || !/^\d{4,8}$/.test(pin)) { ui.msg = 'Scrivi utente e PIN (da 4 a 8 cifre).'; return; }
    busy(true);
    try {
      const r = await fetch(url() + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: u, pin }) }).catch(() => { throw new Error('Server non raggiungibile: controlla la connessione'); });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || 'Errore ' + r.status);
      if (j.user.role !== 'titolare' && !j.user.admin) { try { await fetch(url() + '/api/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + j.token } }); } catch {} throw new Error('Questo accesso è per i tecnici: usa l\'app Tecnici.'); }
      s('key', j.token); s('user', JSON.stringify(j.user)); s('last', j.user.username); ui.locked = false; ui.tab = 'trasf';
      await carica();
      ui.offerBio = !bioOn() && await bioOk();
    } catch (e) { ui.msg = e.message; }
    busy(false);
  },
  saveurl() { s('url', norm($('#lurl').value) || ''); ui.msg = 'Indirizzo salvato.'; },
  async unlock() {
    busy(true);
    try { await bioUnlock(); ui.locked = false; await carica(); }
    catch (e) { ui.msg = e.revocata ? 'Questo telefono non è più abilitato (PIN cambiato o accesso tolto): entra con utente e PIN.' : e.fatale ? e.message : e.name === 'NotAllowedError' ? 'Operazione annullata: riprova o usa il PIN.' : e.rete ? e.message : 'Sblocco non riuscito. Riprova o usa il PIN.'; if (e.fatale) { s('cred', ''); s('key', ''); s('user', ''); } }
    busy(false);
  },
  async bioyes() {
    busy(true);
    try { await bioEnroll(); ui.offerBio = false; ui.msg = 'Fatto: dalla prossima volta entri con impronta/viso.'; }
    catch (e) { ui.offerBio = false; ui.msg = 'Non riesco ad attivarlo: ' + (e.name === 'NotAllowedError' ? 'operazione annullata (puoi riprovare da Impostazioni).' : e.message); }
    busy(false);
  },
  biono() { ui.offerBio = false; },
  relogin() { s('key', ''); s('user', ''); s('cred', ''); ['tec_key', 'tec_user', 'tec_trips'].forEach(k => { try { localStorage.removeItem(k); } catch {} }); ui.locked = false; },
  async logout() {
    if (!confirm('Uscire?')) return false;
    await bioForget();
    try { await api('/api/logout', { method: 'POST', timeout: 5000 }); } catch {}
    s('key', ''); s('user', ''); s('cred', ''); ui.offerBio = false; ['cal', 'tr', 'tec'].forEach(k => s(k, '')); ['tec_key', 'tec_user', 'tec_trips'].forEach(k => { try { localStorage.removeItem(k); } catch {} });
  },
  async bio() {
    if (bioOn()) { await bioForget(); ui.msg = 'Accesso con impronta/viso disattivato: userai il PIN.'; return; }
    ui.offerBio = true;
  },
  // trasferte
  async refresh() { busy(true); await carica(); busy(false); ui.msg = g('err') ? '' : 'Elenco aggiornato.'; },
  apri(el) { ui.sel = el.dataset.uid; },
  async cliinv(el) {
    const uid = el.dataset.uid, nuovo = !((jg('chi', {}) || {})[uid] || {}).inviato;
    busy(true); try { await aj('/api/trasferte/inviato', { json: { uid, inviato: nuovo } }); s('chi', JSON.stringify((await aj('/api/trasferte/chiusura')).stato || {})); } finally { busy(false); }
  },
  chiudisel() { ui.sel = null; },
  async toggle(el) {
    const e = elenco().find(x => x.uid === ui.sel); if (!e) return;
    const u = el.dataset.u, cur = e.tecnici, nuovi = cur.includes(u) ? cur.filter(x => x !== u) : [...cur, u];
    busy(true);
    try { await salvaAss(e, nuovi); } catch (er) { ui.msg = er.message; }
    busy(false);
  },
  pickopen(el) { if (el.dataset.for === 'new') bozza(); const c = el.dataset.for === 'new' ? ui.cart : (elenco().find(x => x.uid === ui.sel) || {}).cartella;
    ui.pick = { for: el.dataset.for, dir: c && c.startsWith('Trasferte') ? c.split('/').slice(0, -1).join('/') || 'Trasferte' : 'Trasferte' }; },
  pickgo(el) { ui.pick.dir = el.dataset.p; },
  pickx() { ui.pick = null; },
  async pickok() { return sceglie(ui.pick.dir); },
  async picknew() {
    const n = ($('#pnew').value || '').replace(/[\\/:*?"<>|]/g, '_').trim(); if (!n) { ui.msg = 'Scrivi il nome della nuova cartella.'; return; }
    return sceglie(ui.pick.dir + '/' + n);
  },
  cartoff() { bozza(); ui.cart = ''; },
  async elimina() {
    const e = elenco().find(x => x.uid === ui.sel); if (!e) return;
    if (!confirm(`Eliminare la trasferta «${e.nome}»?\nSparisce dalle app dei tecnici. I file già su OneDrive restano.`)) return;
    busy(true);
    try { await aj('/api/trasferte/remove', { json: { uid: e.uid } }); s('tr', JSON.stringify(jg('tr', []).filter(x => x.uid !== e.uid))); ui.sel = null; ui.msg = 'Trasferta eliminata.'; }
    catch (er) { ui.msg = er.message; }
    busy(false);
  },
  async tclear() {
    const e = elenco().find(x => x.uid === ui.sel); if (!e) return;
    busy(true);
    try { const t = await aj('/api/assegna', { json: { uid: e.uid, nome: e.senzaNome ? '' : e.nome, inizio: e.inizio, fine: e.fine, luogo: e.luogo, tecnici: e.tecnici, cartella: '' } });
      const tr = jg('tr', []).filter(x => x.uid !== t.uid); tr.push(t); s('tr', JSON.stringify(tr)); ui.msg = 'Associazione tolta.'; } catch (er) { ui.msg = er.message; }
    busy(false);
  },
  newman() { ui.manual = true; ui.nt = []; ui.nd = null; ui.cart = ''; },
  ntoggle(el) { const u = el.dataset.u; bozza(); ui.nt = ui.nt.includes(u) ? ui.nt.filter(x => x !== u) : [...ui.nt, u]; },
  async mcrea() {
    const cart = ui.cart || '', nome = ($('#mn').value || '').trim() || ultimo(cart), i = $('#mi').value, f = $('#mf').value, l = ($('#ml').value || '').trim();
    if (!i || !f) { ui.msg = 'Scegli le date: dal giorno al giorno.'; return; }
    if (f < i) { ui.msg = 'La data di fine è prima dell\'inizio.'; return; }
    busy(true);
    try { const t = await aj('/api/assegna', { json: { uid: '', nome, inizio: i, fine: f, luogo: l, tecnici: ui.nt || [], cartella: cart } });
      const tr = jg('tr', []); tr.push(t); s('tr', JSON.stringify(tr)); ui.manual = false; ui.nd = null; ui.nt = []; ui.cart = ''; ui.tab = 'trasf'; ui.sel = null;
      ui.msg = t.cartella ? 'Trasferta creata. Cartella: ' + t.cartella : 'Trasferta creata: cartella OneDrive ancora da associare.'; await carica(); }
    catch (e) { ui.msg = e.message; }
    busy(false);
  },
  async tsave() {
    const e = elenco().find(x => x.uid === ui.sel); if (!e) return;
    const i = $('#ei').value, f = $('#ef').value, l = ($('#el').value || '').trim(), n = ($('#en').value || '').trim();
    if (!i || !f) { ui.msg = 'Scegli le date.'; return; }
    if (f < i) { ui.msg = 'La data di fine è prima dell\'inizio.'; return; }
    busy(true);
    try { const t = await aj('/api/assegna', { json: { uid: e.uid, nome: n, inizio: i, fine: f, luogo: l, tecnici: e.tecnici } });
      const tr = jg('tr', []).filter(x => x.uid !== t.uid); tr.push(t); s('tr', JSON.stringify(tr));
      ui.msg = 'Salvato.'; }
    catch (er) { ui.msg = er.message; }
    busy(false);
  },
  // tecnici
  async tadd() {
    const n = ($('#tn').value || '').trim(), c = ($('#tc').value || '').trim(); if (!n || !c) { ui.msg = 'Scrivi sia il nome sia il cognome.'; return; }
    busy(true);
    try { await mostraAccesso(await aj('/api/tecnici/add', { json: { nome: n, cognome: c } })); } catch (e) { ui.msg = e.message; }
    busy(false);
  },
  async tpin(el) {
    if (!confirm('Generare un nuovo PIN? Il vecchio smette di funzionare.')) return false;
    busy(true);
    try { await mostraAccesso(await aj('/api/tecnici/pin', { json: { username: el.dataset.u } })); } catch (e) { ui.msg = e.message; }
    busy(false);
  },
  async tdoc(el) {
    busy(true);
    try { const u = el.dataset.u, t = jg('tec', []).find(x => x.username === u); const j = await aj('/api/documenti?u=' + encodeURIComponent(u)); ui.docs = { u, cart: t ? t.cartella : '', items: j.items || [] }; }
    catch (e) { ui.msg = e.message; }
    busy(false);
  },
  tdocok() { ui.docs = null; },
  rqopen(el) { ui.rq = { sel: el.dataset.u ? [el.dataset.u] : [], doc: 'passaporto', nome: '', lati: 'fb', nota: '' }; },
  rqclose() { ui.rq = null; },
  rqtog(el) { const q = ui.rq, u = el.dataset.u; q.sel = q.sel.includes(u) ? q.sel.filter(x => x !== u) : [...q.sel, u]; },
  rqlati(el) { ui.rq.lati = el.dataset.v; },
  async rqsend() {
    const q = ui.rq; if (!q.sel.length) { ui.msg = 'Scegli almeno un tecnico.'; return; }
    if (q.doc === 'altro' && !q.nome.trim()) { ui.msg = 'Scrivi quale documento serve.'; return; }
    busy(true);
    try { const j = await aj('/api/richieste', { json: { utenti: q.sel, documento: q.doc, nome: q.nome, lati: q.lati, nota: q.nota } }); ui.msg = 'Richiesta inviata a ' + j.inviate + (j.inviate === 1 ? ' tecnico.' : ' tecnici.'); ui.rq = null; s('ric', JSON.stringify((await aj('/api/richieste')).richieste || [])); }
    catch (e) { ui.msg = e.message; }
    busy(false);
  },
  async rqann(el) {
    busy(true);
    try { await aj('/api/richieste/annulla', { json: { id: el.dataset.id } }); s('ric', JSON.stringify((await aj('/api/richieste')).richieste || [])); ui.msg = 'Richiesta annullata.'; }
    catch (e) { ui.msg = e.message; }
    busy(false);
  },
  async trem(el) {
    const n = nomeTec(el.dataset.u);
    if (!confirm(`Rimuovere ${n} dalla lista? Non potrà più entrare; le sue cartelle sul server restano.`)) return false;
    busy(true);
    try { await aj('/api/tecnici/remove', { json: { username: el.dataset.u } }); s('tec', JSON.stringify(jg('tec', []).filter(x => x.username !== el.dataset.u))); ui.msg = n + ' rimosso.'; carica(); }
    catch (e) { ui.msg = e.message; }
    busy(false);
  },
  async share() { try { await navigator.share({ text: ui.cred.testo }); } catch (e) { if (e.name !== 'AbortError') { await actions.copia(); } } return false; },
  async copia() { try { await navigator.clipboard.writeText(ui.cred.testo); ui.msg = 'Testo copiato.'; } catch { ui.msg = 'Non riesco a copiare: seleziona il testo e copialo a mano.'; } },
  credok() { ui.cred = null; },
  // cartelle
  vai(el) { ui.dir = el.dataset.p; ui.q = ''; },
  cerca() { if (ui.q) { ui.q = ''; return; } ui.q = ($('#qs').value || '').trim(); },
  async apriF(el) {
    busy(true);
    try {
      const b = await (await api('/api/file?path=' + encodeURIComponent(el.dataset.p), { timeout: 120000 })).blob();
      const n = el.dataset.n, ext = (n.split('.').pop() || '').toLowerCase();
      const tipo = { pdf: 'application/pdf', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', json: 'application/json', txt: 'text/plain' }[ext] || b.type || 'application/octet-stream';
      const f = new Blob([b], { type: tipo }), u = URL.createObjectURL(f), v = $('#viewer');
      const vis = ['pdf', 'jpg', 'jpeg', 'png', 'txt', 'json'].includes(ext);
      v.innerHTML = (vis ? (tipo.startsWith('image') ? `<img src="${u}" alt="">` : `<iframe src="${u}"></iframe>`) : `<div class="box"><b>${esc(n)}</b><br><small>${dimen(b.size)} · usa Condividi per aprirlo in un'altra app.</small></div><div style="flex:1"></div>`) +
        `<div class="row"><button class="sec" id="vsh">📤 Condividi / salva</button><button id="vcl">Chiudi</button></div>`;
      v.hidden = false;
      $('#vcl').onclick = () => { v.hidden = true; v.innerHTML = ''; URL.revokeObjectURL(u); };
      $('#vsh').onclick = async () => {
        try { const file = new File([f], n, { type: tipo }); if (navigator.canShare && navigator.canShare({ files: [file] })) await navigator.share({ files: [file], title: n }); else { const a = document.createElement('a'); a.href = u; a.download = n; a.click(); } } catch {}
      };
    } catch (e) { ui.msg = e.message; }
    busy(false); return false;
  },
  // impostazioni
  async latsave() { try { await aj('/api/config', { json: { url_app_tecnici: ($('#lat').value || '').trim() } }); ui.msg = 'Link salvato.'; } catch (e) { ui.msg = e.message; } },
  async pinsave() {
    const n = ($('#np').value || '').trim(); if (!/^\d{4,8}$/.test(n)) { ui.msg = 'Il PIN deve avere da 4 a 8 cifre.'; return; }
    try { await aj('/api/pin', { json: { nuovo: n } }); ui.msg = 'PIN cambiato.'; } catch (e) { ui.msg = e.message; }
  }
};

document.addEventListener('click', async ev => {
  const el = ev.target.closest('[data-act]'); if (!el) return;
  ev.preventDefault();
  const f = actions[el.dataset.act]; if (!f) return;
  try { if ((await f(el)) === false) return; } catch (e) { ui.msg = 'Errore: ' + (e.message || e); busy(false); }
  render();
});
document.addEventListener('change', async ev => {
  const el = ev.target; if (!el.dataset) return;
  if (el.dataset.tecadd !== undefined) {
    const v = el.value; if (!v) return;
    if (el.dataset.tecadd === 'new') { bozza(); ui.nt = [...(ui.nt || []), v]; }
    else { const e = elenco().find(x => x.uid === ui.sel); if (!e) return; busy(true); try { await salvaAss(e, [...e.tecnici, v]); } catch (er) { ui.msg = er.message; } busy(false); }
    render(); return;
  }
  if (el.dataset.oresel === undefined) return;
  ui.ore = el.value; render();
});
document.addEventListener('keydown', ev => { if (ev.key === 'Enter' && ev.target.id === 'qs') { ev.preventDefault(); ui.q = (ev.target.value || '').trim(); render(); } });

(async () => {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  ui.locked = bioOn();
  await render();
  if (loggedIn() && !ui.locked) { await carica(); render(); }
  else if (ui.locked) { try { await bioUnlock(); ui.locked = false; await carica(); } catch (e) { if (e.revocata) ui.msg = 'Questo telefono non è più abilitato (PIN cambiato o accesso tolto): entra con utente e PIN.'; } render(); }     // all'apertura chiede subito impronta/viso
})();

document.addEventListener('input', e => { if (!ui.rq) return; if (e.target.id === 'rqnome') ui.rq.nome = e.target.value; else if (e.target.id === 'rqnota') ui.rq.nota = e.target.value; });
document.addEventListener('change', e => { if (ui.rq && e.target.id === 'rqdoc') { ui.rq.doc = e.target.value; render(); } });
