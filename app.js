'use strict';
/* paper2audio on the phone. Everything about the books arrives encrypted; the key is made here from the
   password (PBKDF2-SHA256, then HMAC, then AES-GCM) and never leaves the phone. Downloads are kept in
   IndexedDB so books play offline. */

const $ = id => document.getElementById(id);
const NARR = new Set(['equation', 'figure', 'table']);
const RATES = [1, 1.25, 1.5, 1.75, 2, 2.5];
const enc = new TextEncoder(), dec = new TextDecoder();
const audio = $('audio');
const S = {
  site: null, key: null, index: null,
  book: null, meta: null, url: '', starts: [], rows: [], cur: -1, chapter: -1,
  pending: null, scrub: null, following: true, loading: 0, savedAt: 0, posAt: 0,
};

/* ---------------------------------------------------------------- storage */

let dbp;
function db() {
  return dbp ||= new Promise((res, rej) => {
    const r = indexedDB.open('paper2audio', 1);
    r.onupgradeneeded = () => { r.result.createObjectStore('kv'); r.result.createObjectStore('books'); };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function tx(store, mode, fn) {
  const d = await db();
  return new Promise((res, rej) => {
    const t = d.transaction(store, mode), req = fn(t.objectStore(store));
    t.oncomplete = () => res(req && req.result);
    t.onerror = t.onabort = () => rej(t.error);
  });
}
const idbGet = (s, k) => tx(s, 'readonly', o => o.get(k));
const idbPut = (s, k, v) => tx(s, 'readwrite', o => o.put(v, k));
const idbDel = (s, k) => tx(s, 'readwrite', o => o.delete(k));
const idbKeys = s => tx(s, 'readonly', o => o.getAllKeys());

const loadPos = id => { try { return JSON.parse(localStorage.getItem('p2a:pos:' + id)) || null; } catch { return null; } };
const savePosNow = (id, t, done = false) => localStorage.setItem('p2a:pos:' + id, JSON.stringify({ t, done, at: Date.now() }));

/* ---------------------------------------------------------------- crypto */

class WrongKey extends Error {}
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function deriveKey(password) {
  const { salt, iterations } = S.site;
  const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const master = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(salt), iterations }, base, 256);
  const mac = await crypto.subtle.importKey('raw', master, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const raw = await crypto.subtle.sign('HMAC', mac, enc.encode('paper2audio aes'));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
const canSeal = () => !!S.key?.usages?.includes('encrypt');  // keys saved before adding papers existed can't

async function seal(path, bytes, key = S.key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(path) }, key, bytes));
  const out = new Uint8Array(16 + ct.length);
  out.set(enc.encode('P2A1')); out.set(iv, 4); out.set(ct, 16);
  return out;
}

async function unseal(path, buf, key = S.key) {
  const b = new Uint8Array(buf);
  if (b.length < 32 || dec.decode(b.subarray(0, 4)) !== 'P2A1') throw new Error(`${path} is not a paper2audio file`);
  try {
    return await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(4, 16), additionalData: enc.encode(path) }, key, b.subarray(16));
  } catch { throw new WrongKey(path); }
}

async function fetchBuf(path, onBytes, cache = 'no-cache') {
  const r = await fetch(path, { cache });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  if (!onBytes || !r.body) return r.arrayBuffer();
  const reader = r.body.getReader(), parts = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value); n += value.length; onBytes(value.length);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out.buffer;
}

const fetchSealedJSON = async (path, key) => JSON.parse(dec.decode(await unseal(path, await fetchBuf(path), key)));

/* ---------------------------------------------------------------- formatting */

function fmt(t) {
  t = Math.max(0, Math.round(t));
  const h = Math.floor(t / 3600), m = Math.floor(t / 60) % 60, s = String(t % 60).padStart(2, '0');
  return h ? `${h}:${String(m).padStart(2, '0')}:${s}` : `${m}:${s}`;
}
function dur(t) {
  const m = Math.max(1, Math.round(t / 60));
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60 ? (m % 60) + ' min' : ''}`.trim() : `${m} min`;
}
const authors = a => !a?.length ? '' : a.length <= 3 ? a.join(a.length === 2 ? ' and ' : ', ').replace(/, ([^,]*)$/, ' and $1') : `${a[0]} et al.`;
const rateLabel = r => `${r}×`;
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
function icon(name, cls) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  if (cls) s.setAttribute('class', cls);
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#' + name);
  s.append(u);
  return s;
}
function splitHeading(title) {
  const m = /^(?:Section|Appendix) ([^.\s]+)\. (.*)$/.exec(title || '');
  return m ? [m[1], m[2]] : ['', title || ''];
}

/* ---------------------------------------------------------------- views */

function show(view) {
  for (const v of ['lock', 'library', 'player']) $(v).hidden = v !== view;
  document.querySelector('meta[name=theme-color]').content =
    view === 'lock' ? '#0a3157' : getComputedStyle(document.documentElement).getPropertyValue('--bg').trim();
}

function showLock(message = '') {
  show('lock');
  $('lock-msg').textContent = message;
  setTimeout(() => $('pw').focus(), 50);
}

function route() {
  if (!S.key || !S.index) return showLock();
  const m = /^#b=([0-9a-f]+)$/.exec(location.hash);
  const add = /^#add=(.*)$/.exec(location.hash);  // e.g. from a Shortcut on the share sheet
  if (add) {
    history.replaceState(null, '', location.pathname);
    renderLibrary().then(() => openAdd(decodeURIComponent(add[1])));
  } else if (m) openBook(m[1]); else renderLibrary();
}
const go = hash => { if (location.hash === hash || (!hash && location.hash.length <= 1)) route(); else location.hash = hash; };

/* ---------------------------------------------------------------- unlocking */

async function boot() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  try {
    S.site = await (await fetch('site.json', { cache: 'no-cache' })).json();
  } catch {
    return showLock('Can’t reach the page. Check your connection and reload.');
  }
  const saved = await idbGet('kv', 'key').catch(() => null);
  if (saved && saved.salt === S.site.salt) {
    try {
      S.key = saved.key;
      await loadIndex();
      return route();
    } catch (e) {
      S.key = null;
      if (!(e instanceof WrongKey)) return showLock('Can’t load your papers right now. Check your connection.');
    }
  }
  if (saved) await idbDel('kv', 'key').catch(() => {});
  showLock(saved ? 'The password has changed. Enter the new one.' : '');
}

$('lock-form').addEventListener('submit', async e => {
  e.preventDefault();
  const pw = $('pw').value, btn = $('unlock');
  if (!pw || !S.site) return;
  btn.disabled = true;
  $('lock-msg').textContent = 'Unlocking…';
  try {
    const key = await deriveKey(pw);
    const index = await fetchSealedJSON('index.bin', key);
    S.key = key; S.index = index;
    if ($('remember').checked) await idbPut('kv', 'key', { key, salt: S.site.salt }).catch(() => {});
    $('pw').value = '';
    $('lock-msg').textContent = '';
    await prune();
    await loadRequests();
    route();
  } catch (err) {
    $('lock-msg').textContent = err instanceof WrongKey ? 'That password didn’t open it. Try again.' : 'Couldn’t load your papers. Check your connection.';
  } finally {
    btn.disabled = false;
  }
});

$('lock-btn').addEventListener('click', async () => {
  audio.pause();
  await idbDel('kv', 'key').catch(() => {});
  S.key = S.index = null;
  Object.assign(R, { token: null, status: null, files: [], checked: 0 });
  closeBook();
  history.replaceState(null, '', location.pathname);
  showLock();
});

/* ---------------------------------------------------------------- library */

async function loadIndex() {
  S.index = await fetchSealedJSON('index.bin');
  await prune();
  if (!R.checked) await loadRequests();
}

/* drop downloads of books that were removed or made again */
async function prune() {
  const live = new Map(S.index.books.map(b => [b.id, b.version]));
  for (const k of await idbKeys('books').catch(() => [])) {
    const rec = await idbGet('books', k);
    if (live.get(k) !== rec?.version) await idbDel('books', k);
  }
}

async function renderLibrary() {
  show('library');
  const books = S.index.books, ul = $('books');
  const have = new Set(await idbKeys('books').catch(() => []));
  ul.textContent = '';
  $('lib-note').textContent = books.length ? `${books.length} paper${books.length === 1 ? '' : 's'} read aloud` : '';
  $('add-btn').hidden = !canAsk();
  renderRequests();
  if (!books.length) {
    const p = el('li', 'lib-empty');
    if (canAsk()) p.append('Nothing here yet. Tap ', el('b', '', 'Add'), ' to ask your Mac for a paper.');
    else p.append('Nothing here yet. On your Mac, run ', el('code', '', 'paper2audio phone add <arXiv id>'), ' and reload this page.');
    ul.append(p);
  }
  let stored = 0;
  for (const b of books) {
    const pos = loadPos(b.id), down = have.has(b.id) || S.loading === b.id;
    if (have.has(b.id)) stored += b.bytes;
    const li = el('li'), btn = el('button', 'book');
    btn.dataset.id = b.id;
    btn.append(el('span', 'book-title', b.title), el('span', 'book-authors', authors(b.authors)));
    const meta = el('span', 'book-meta');
    meta.append(el('span', '', dur(b.duration)));
    if (pos?.done) meta.append(el('span', '', 'Finished'));
    else if (pos?.t > 5) meta.append(el('span', '', `${dur(b.duration - pos.t)} left`));
    else if (Date.now() / 1000 - b.added < 3 * 86400) meta.append(el('span', 'new', 'New'));
    if (have.has(b.id)) { const ok = el('span', 'ok'); ok.append(icon('i-check'), 'On this phone'); meta.append(ok); }
    else if (!down) meta.append(el('span', '', `${Math.max(1, Math.round(b.bytes / 1e6))} MB`));
    btn.append(meta);
    if (pos && !pos.done && pos.t > 5) {
      const bar = el('span', 'book-progress'), fill = el('i');
      fill.style.width = `${Math.min(100, (pos.t / b.duration) * 100)}%`;
      bar.append(fill); btn.append(bar);
    }
    li.append(btn); ul.append(li);
  }
  $('lib-foot').textContent = stored ? `Downloads use ${Math.round(stored / 1e6)} MB on this phone.` : '';
  renderNow();
}

$('books').addEventListener('click', e => {
  const b = e.target.closest('.book');
  if (b) go('#b=' + b.dataset.id);
});

function renderNow() {
  const on = !!(S.book && audio.src);
  $('now').hidden = !on;
  if (!on) return;
  $('now-title').textContent = S.book.title;
  $('now').classList.toggle('paused', audio.paused);
  $('now').querySelector('use').setAttribute('href', audio.paused ? '#i-play' : '#i-pause');
}
$('now').addEventListener('click', () => S.book && go('#b=' + S.book.id));

document.addEventListener('visibilitychange', async () => {
  if (document.hidden) { if (S.book) savePos(true); return; }
  if (!S.key) return;
  try { await loadIndex(); await loadRequests(); if (!$('library').hidden) renderLibrary(); } catch {}  // new books since last time
});

/* ---------------------------------------------------------------- asking the Mac for papers
   A request is a small encrypted file the phone writes to the `requests` branch of the page's
   repository through the GitHub API (with a token of the reader's own). The Mac's helper makes the
   paper and writes its progress to status.bin on the same branch. */

const R = { token: null, status: null, files: [], checked: 0, timer: 0 };
const canAsk = () => !!(S.index?.repo && S.index?.api);
const mine = () => { try { return JSON.parse(localStorage.getItem('p2a:reqs')) || {}; } catch { return {}; } };
const setMine = m => localStorage.setItem('p2a:reqs', JSON.stringify(m));
const dismissed = () => new Set(JSON.parse(localStorage.getItem('p2a:dismissed') || '[]'));

async function loadToken() {
  const rec = await idbGet('kv', 'gh').catch(() => null);
  if (!rec || rec.salt !== S.site.salt) return null;
  try { return dec.decode(await unseal('gh-token', rec.blob)); } catch { return null; }
}

function gh(path, opts = {}) {
  const headers = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(opts.headers || {}) };
  if (R.token) headers.Authorization = `Bearer ${R.token}`;
  return fetch(`${S.index.api}/repos/${S.index.repo}/${path}`, { ...opts, headers, cache: 'no-store' });
}

async function loadRequests() {
  if (!canAsk()) return;
  if (R.token == null) R.token = (await loadToken()) || '';
  R.checked = Date.now();
  if (!R.token && !Object.keys(mine()).length) return;  // nothing asked for from here: spare GitHub
  try {
    const [st, ls] = await Promise.all([
      gh('contents/status.bin?ref=requests', { headers: { Accept: 'application/vnd.github.raw+json' } }),
      gh('contents/r?ref=requests'),
    ]);
    R.branch = st.status !== 404 || ls.status !== 404;
    if (st.ok) {
      try { R.status = JSON.parse(dec.decode(await unseal('status.bin', await st.arrayBuffer()))); } catch { R.status = null; }
    } else if (st.status === 404) R.status = null;
    if (ls.ok) R.files = (await ls.json()).map(f => f.name.replace(/\.bin$/, ''));
    else if (ls.status === 404) R.files = [];
    R.listed = ls.ok || ls.status === 404;
  } catch (e) { console.warn('requests', e); }
}

function requestRows() {
  const reqs = R.status?.requests || {}, local = mine(), gone = dismissed();
  const have = new Set(S.index.books.map(b => b.arxiv));
  const ids = new Set([...Object.keys(local), ...R.files, ...Object.keys(reqs)]);
  const rows = [];
  let changed = false;
  for (const rid of ids) {
    const r = reqs[rid], arxiv = r?.arxiv || local[rid]?.arxiv || '';
    const state = r?.state || 'waiting', at = (r?.at ? r.at * 1000 : local[rid]?.at) || 0;
    if (state === 'ready' && have.has(arxiv)) { if (local[rid]) { delete local[rid]; changed = true; } continue; }
    if (gone.has(rid)) continue;
    if (!r && !R.files.includes(rid)) {
      // asked for here, but GitHub no longer has it: cleared by the Mac after a week, or never sent
      if (local[rid] && R.listed && Date.now() - at > 10 * 60000) { delete local[rid]; changed = true; }
      if (!local[rid]) continue;
    }
    if ((state === 'failed' || state === 'held') && Date.now() - (r.updated || 0) * 1000 > 3 * 86400000) continue;
    rows.push({ rid, arxiv, state, at, r });
  }
  if (changed) setMine(local);
  return rows.sort((a, b) => b.at - a.at);
}

function stateText({ state, r }) {
  const seen = R.status?.seen ? R.status.seen * 1000 : 0;
  if (state === 'making') return `Making it · ${r.step || 'starting'}`;
  if (state === 'ready') return 'Ready · it arrives here in a minute or two';
  if (state === 'held') return r.message || 'Waiting for next month’s budget';
  if (state === 'failed') return r.message ? `Couldn’t make it: ${r.message}` : 'Couldn’t make it.';
  if (!R.branch) return 'Waiting for your Mac. Is the helper on? On the Mac: paper2audio phone helper on';
  if (seen && Date.now() - seen > 45 * 60000) {
    const when = new Date(seen).toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' });
    return `Waiting for your Mac. It last checked in ${when}; it may be asleep or offline.`;
  }
  return 'Waiting for your Mac';
}

function renderRequests() {
  clearTimeout(R.timer);
  if (!canAsk()) { $('reqs').hidden = true; return; }
  const rows = requestRows(), list = $('req-list');
  list.textContent = '';
  for (const row of rows) {
    const li = el('li', 'req ' + row.state), txt = el('span', 'req-txt');
    li.append(el('span', 'req-dot'));
    txt.append(el('span', 'req-title', row.r?.title || `arXiv:${row.arxiv}`), el('span', 'req-state', stateText(row)));
    li.append(txt);
    if (row.state === 'failed' || row.state === 'held') {
      const b = el('button', 'text-btn', 'Dismiss');
      b.addEventListener('click', () => {
        localStorage.setItem('p2a:dismissed', JSON.stringify([...dismissed(), row.rid].slice(-200)));
        const local = mine(); delete local[row.rid]; setMine(local);
        renderRequests();
      });
      li.append(b);
    }
    list.append(li);
  }
  $('reqs').hidden = !rows.length;
  // keep an eye on it while something is on its way
  if (rows.some(r => r.state === 'waiting' || r.state === 'making' || r.state === 'ready')) {
    R.timer = setTimeout(async () => {
      if (document.hidden || $('library').hidden || !S.key) return;
      const before = S.index.books.length;
      await loadRequests();
      if (requestRows().some(r => r.state === 'ready')) await loadIndex().catch(() => {});
      if (S.index.books.length !== before) renderLibrary(); else renderRequests();
    }, 20000);
  }
}

function parseArxiv(text) {
  const t = text.trim().replace(/^arxiv:\s*/i, '');
  const m = /(\d{4}\.\d{4,5}(?:v\d+)?)/.exec(t) || /([a-z][a-z-]*(?:\.[A-Z]{2})?\/\d{7}(?:v\d+)?)/i.exec(t);
  return m ? m[1] : '';
}

const usd = x => (x >= 1 && Math.abs(x - Math.round(x)) < 0.005) ? `$${Math.round(x)}` : `$${x.toFixed(2)}`;

function addMsg(text, ok = false) { $('add-msg').textContent = text; $('add-msg').classList.toggle('ok', ok); }

async function openAdd(prefill = '') {
  if (!canAsk()) return;
  if (R.token == null) R.token = (await loadToken()) || '';
  $('add-id').value = prefill;
  $('add-token').value = '';
  $('add-pw').value = '';
  $('add-pw-box').hidden = canSeal();
  $('token-box').hidden = !!R.token;
  $('token-forget-row').hidden = !R.token;
  for (const e of document.querySelectorAll('.repo-name')) e.textContent = S.index.repo;
  for (const e of document.querySelectorAll('.repo-short')) e.textContent = S.index.repo.split('/')[1];
  const b = R.status?.budget;
  $('add-cost').textContent = b
    ? `A new paper uses about 50 cents of Claude credits. This month: ${usd(b.spent)} of your ${usd(b.cap)} limit.`
    : 'A new paper uses about 50 cents of Claude credits. Your Mac makes it when it’s awake; about 15 minutes for a long paper.';
  addMsg('');
  $('add').showModal();
  if (!prefill) setTimeout(() => $('add-id').focus(), 80);
}
$('add-btn').addEventListener('click', () => openAdd());
$('add').addEventListener('click', e => { if (e.target === $('add')) $('add').close(); });
$('token-forget').addEventListener('click', async () => {
  await idbDel('kv', 'gh').catch(() => {});
  R.token = '';
  $('token-box').hidden = false;
  $('token-forget-row').hidden = true;
});

$('add-form').addEventListener('submit', async e => {
  e.preventDefault();
  const go = $('add-go');
  const arxiv = parseArxiv($('add-id').value);
  if (!arxiv) return addMsg('That doesn’t look like an arXiv link or ID. Example: 2401.12345');
  const base = arxiv.replace(/v\d+$/, '');
  if (S.index.books.some(b => b.arxiv.replace(/v\d+$/, '') === base)) return addMsg('That paper is already in your library.');
  if (requestRows().some(r => r.arxiv.replace(/v\d+$/, '') === base && r.state !== 'failed')) return addMsg('That one is already on its way.');
  go.disabled = true;
  try {
    if (!canSeal()) {
      const pw = $('add-pw').value;
      if (!pw) return addMsg('Enter your password once more.');
      addMsg('Checking the password…', true);
      const key = await deriveKey(pw);
      try { await unseal('index.bin', await fetchBuf('index.bin'), key); } catch (err) {
        if (err instanceof WrongKey) return addMsg('That password didn’t match.');
        throw err;
      }
      S.key = key;
      if (await idbGet('kv', 'key').catch(() => null)) await idbPut('kv', 'key', { key, salt: S.site.salt }).catch(() => {});
      $('add-pw-box').hidden = true;
    }
    const fresh = !R.token;
    if (fresh) {
      const t = $('add-token').value.trim();
      if (!t) return addMsg('Paste the GitHub token first (see the steps above).');
      R.token = t;
    }
    addMsg('Sending…', true);
    const rid = Array.from(crypto.getRandomValues(new Uint8Array(8)), x => x.toString(16).padStart(2, '0')).join('');
    const path = `r/${rid}.bin`, at = Date.now();
    const blob = await seal(path, enc.encode(JSON.stringify({ arxiv, at })));
    let bin = '';
    for (const x of blob) bin += String.fromCharCode(x);
    const who = { name: 'paper2audio', email: 'paper2audio@localhost' };  // not the reader's own name
    const res = await gh(`contents/${path}`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'Request', content: btoa(bin), branch: 'requests', author: who, committer: who }),
    });
    if (!res.ok) {
      const repo = S.index.repo;
      const why = {
        401: 'GitHub didn’t accept that token. Check that you copied all of it, and that it hasn’t expired.',
        403: `That token can’t change ${repo}. Give it Contents: Read and write, for that repository.`,
        404: `GitHub couldn’t find where requests go. Check the token can see ${repo}, and that the helper is on (on the Mac: paper2audio phone helper on).`,
      }[res.status] || `GitHub refused it (error ${res.status}). Try again in a moment.`;
      if (fresh || res.status === 401) { R.token = ''; await idbDel('kv', 'gh').catch(() => {}); $('token-box').hidden = false; }
      return addMsg(why);
    }
    if (fresh) await idbPut('kv', 'gh', { salt: S.site.salt, blob: await seal('gh-token', enc.encode(R.token)) }).catch(() => {});
    setMine({ ...mine(), [rid]: { arxiv, at } });
    if (!R.files.includes(rid)) R.files.push(rid);
    $('add').close();
    renderLibrary();
    loadRequests().then(() => { if (!$('library').hidden) renderRequests(); });
  } catch (err) {
    console.error(err);
    addMsg(navigator.onLine === false ? 'You’re offline. Try again when you have a connection.' : 'Couldn’t send it. Try again.');
  } finally {
    go.disabled = false;
  }
});

/* ---------------------------------------------------------------- opening a book */

function closeBook() {
  audio.pause();
  audio.removeAttribute('src');
  audio.load();
  if (S.url) URL.revokeObjectURL(S.url);
  Object.assign(S, { book: null, meta: null, url: '', starts: [], rows: [], cur: -1, chapter: -1, pending: null });
}

async function openBook(id) {
  const b = S.index.books.find(x => x.id === id);
  if (!b) return go('');
  show('player');
  if (S.book?.id === id && S.meta) { tick(); return; }
  if (S.book) { savePos(true); closeBook(); }
  S.book = b;
  $('p-title').textContent = b.title;
  $('p-authors').textContent = authors(b.authors);
  $('p-chapter').textContent = '';
  $('transcript').textContent = '';
  $('strip-segs').textContent = '';
  $('p-arxiv').textContent = `arXiv:${b.arxiv}`;
  $('p-arxiv').href = `https://arxiv.org/abs/${b.arxiv}`;
  $('scroll').scrollTop = 0;
  setPlayIcon();
  let rec = await idbGet('books', id).catch(() => null);
  if (!rec || rec.version !== b.version) {
    try {
      rec = await download(b);
    } catch (e) {
      if (S.book?.id !== id) return;
      $('p-load-msg').textContent = navigator.onLine === false
        ? 'You’re offline. Connect once to download this paper; after that it plays offline.'
        : 'The download stopped. Go back and open the paper again to retry.';
      console.error(e);
      return;
    }
  }
  if (S.book?.id !== id) return;
  $('p-load').hidden = true;
  if (!S.meta) useMeta(rec.meta);
  setSource(rec.blob);
}

async function download(b) {
  const base = `b/${b.id}/${b.version}`;
  S.loading = b.id;
  $('p-load').hidden = false;
  $('p-load-msg').textContent = `Downloading · ${Math.max(1, Math.round(b.bytes / 1e6))} MB`;
  $('p-load-bar').style.width = '0%';
  try {
    const meta = JSON.parse(dec.decode(await unseal(`${base}/meta.bin`, await fetchBuf(`${base}/meta.bin`))));
    if (S.book?.id === b.id) useMeta(meta);
    const parts = new Array(b.chunks);
    let got = 0, next = 0;
    const total = b.bytes + 32 * b.chunks;
    const onBytes = n => {
      got += n;
      if (S.book?.id === b.id) {
        $('p-load-bar').style.width = `${Math.min(100, (got / total) * 100).toFixed(1)}%`;
        $('p-load-msg').textContent = `Downloading · ${Math.round(got / 1e6)} of ${Math.max(1, Math.round(b.bytes / 1e6))} MB`;
      }
    };
    const worker = async () => {
      while (next < b.chunks) {
        const i = next++, path = `${base}/${i}.bin`;
        parts[i] = await unseal(path, await fetchBuf(path, onBytes, 'default'));
      }
    };
    await Promise.all(Array.from({ length: Math.min(3, b.chunks) }, worker));
    const rec = { version: b.version, meta, blob: new Blob(parts, { type: 'audio/mpeg' }) };
    await idbPut('books', b.id, rec).catch(() => {});  // still plays if the phone is out of space
    navigator.storage?.persist?.().catch(() => {});
    return rec;
  } finally {
    if (S.loading === b.id) S.loading = 0;
  }
}

function useMeta(meta) {
  S.meta = meta;
  S.starts = meta.segments.map(s => s.s);
  renderTranscript();
  buildStrip();
  const pos = loadPos(S.book.id);
  S.pending = pos && !pos.done && pos.t > 1 ? pos.t : 0;
  S.cur = S.chapter = -1;
  tick(true);
}

function setSource(blob) {
  if (S.url) URL.revokeObjectURL(S.url);
  S.url = URL.createObjectURL(blob);
  audio.src = S.url;
  const r = Number(localStorage.getItem('p2a:rate')) || 1;
  audio.defaultPlaybackRate = audio.playbackRate = r;
  $('rate').textContent = rateLabel(r);
  mediaMeta();
  renderNow();
}

audio.addEventListener('loadedmetadata', () => {
  if (S.pending != null) { audio.currentTime = S.pending; S.pending = null; }
  const r = Number(localStorage.getItem('p2a:rate')) || 1;
  audio.playbackRate = r;
});

/* ---------------------------------------------------------------- transcript */

function renderTranscript() {
  const box = $('transcript'), m = S.meta, frag = document.createDocumentFragment();
  box.textContent = '';
  S.rows = m.segments.map((s, i) => {
    let row;
    if (s.k === 'heading') {
      const sec = m.sections[s.sec];
      row = el('div', 'seg heading' + (s.sec < 0 ? ' title-row' : ''));
      const h = el(sec && sec.level > 1 ? 'h3' : 'h2');
      if (sec?.number) h.append(el('span', 'num', sec.number));
      h.append(sec ? sec.title : s.t);
      row.append(h);
    } else {
      const narr = NARR.has(s.k);
      row = el('div', 'seg ' + (narr ? 'narr' : s.k));
      const p = el('p');
      if (narr) p.append(el('span', 'who', 'Narrator'));
      p.append(s.t);
      row.append(p);
    }
    row.dataset.i = i;
    frag.append(row);
    return row;
  });
  box.append(frag);
}

$('transcript').addEventListener('click', e => {
  const row = e.target.closest('.seg');
  if (!row || !S.meta) return;
  seek(S.starts[+row.dataset.i]);
  if (audio.paused) play();
});

/* follow along unless the reader scrolls away */
const scroller = $('scroll');
for (const ev of ['touchmove', 'wheel']) scroller.addEventListener(ev, () => {
  if (!S.following || !S.meta) return;
  S.following = false;
  $('follow').hidden = false;
}, { passive: true });
$('follow').addEventListener('click', () => { S.following = true; $('follow').hidden = true; scrollToRow(S.cur, true); });

function scrollToRow(i, smooth = true) {
  const row = S.rows[i];
  if (!row) return;
  const top = row.offsetTop - scroller.clientHeight * 0.3;
  scroller.scrollTo({ top: Math.max(0, top), behavior: smooth ? 'smooth' : 'auto' });
}

/* ---------------------------------------------------------------- the voice strip */

function buildStrip() {
  const box = $('strip-segs'), d = S.meta.duration, frag = document.createDocumentFragment();
  box.textContent = '';
  for (const s of S.meta.segments) {
    if (s.k === 'heading') continue;
    const i = el('i', NARR.has(s.k) || s.k === 'reminder' ? 'n' : 'a');
    i.style.left = `${(s.s / d) * 100}%`;
    i.style.width = `${Math.max(0.15, ((s.e - s.s) / d) * 100)}%`;
    frag.append(i);
  }
  for (const c of S.meta.chapters.slice(1)) {
    const i = el('i', 'h');
    i.style.left = `${(c.start / d) * 100}%`;
    frag.append(i);
  }
  box.append(frag);
  $('strip').setAttribute('aria-valuemax', Math.round(d));
}

const strip = $('strip');
let dragging = false;
const fracAt = e => { const r = strip.getBoundingClientRect(); return Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)); };
strip.addEventListener('pointerdown', e => {
  if (!S.meta) return;
  dragging = true;
  strip.setPointerCapture(e.pointerId);
  strip.classList.add('drag');
  S.scrub = fracAt(e) * S.meta.duration; tick();
});
strip.addEventListener('pointermove', e => { if (dragging) { S.scrub = fracAt(e) * S.meta.duration; tick(); } });
const endDrag = e => {
  if (!dragging) return;
  dragging = false;
  strip.classList.remove('drag');
  const t = e.type === 'pointerup' ? fracAt(e) * S.meta.duration : null;
  S.scrub = null;
  if (t != null) seek(t); else tick();
};
strip.addEventListener('pointerup', endDrag);
strip.addEventListener('pointercancel', endDrag);
strip.addEventListener('keydown', e => {
  if (e.key === 'ArrowLeft') { seek(now() - 15); e.preventDefault(); }
  if (e.key === 'ArrowRight') { seek(now() + 30); e.preventDefault(); }
});

/* ---------------------------------------------------------------- playback */

const now = () => (S.pending != null || !audio.src || audio.readyState < 1) ? (S.pending || 0) : audio.currentTime;

function seek(t) {
  if (!S.meta) return;
  t = Math.min(Math.max(0, t), Math.max(0, S.meta.duration - 0.5));
  if (audio.src && audio.readyState >= 1 && S.pending == null) audio.currentTime = t; else S.pending = t;
  S.following = true;
  $('follow').hidden = true;
  tick(true);
  savePos(true);
  positionState();
}

async function play() {
  if (!audio.src) return;
  try { await audio.play(); } catch (e) { console.warn(e); }
}
$('play').addEventListener('click', () => (audio.paused ? play() : audio.pause()));
$('rew').addEventListener('click', () => seek(now() - 15));
$('ffw').addEventListener('click', () => seek(now() + 30));
$('rate').addEventListener('click', () => {
  const r = RATES[(RATES.indexOf(audio.playbackRate) + 1) % RATES.length] || 1;
  audio.defaultPlaybackRate = audio.playbackRate = r;
  localStorage.setItem('p2a:rate', r);
  $('rate').textContent = rateLabel(r);
  positionState();
});
$('back').addEventListener('click', () => go(''));

function setPlayIcon() {
  const playing = !audio.paused;
  $('play').querySelector('use').setAttribute('href', playing ? '#i-pause' : '#i-play');
  $('play').setAttribute('aria-label', playing ? 'Pause' : 'Play');
  if ('mediaSession' in navigator) navigator.mediaSession.playbackState = audio.src ? (playing ? 'playing' : 'paused') : 'none';
  renderNow();
}
audio.addEventListener('play', setPlayIcon);
audio.addEventListener('pause', () => { setPlayIcon(); savePos(true); });
audio.addEventListener('timeupdate', () => tick());
audio.addEventListener('seeked', () => tick(true));
audio.addEventListener('ended', () => {
  if (S.book) savePosNow(S.book.id, S.meta?.duration || 0, true);
  setPlayIcon();
});

function chapterIndex(t) {
  const ch = S.meta?.chapters || [];
  let k = -1;
  for (let i = 0; i < ch.length; i++) if (ch[i].start <= t + 0.05) k = i;
  return k;
}

function segAt(t) {
  let lo = 0, hi = S.starts.length - 1, ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (S.starts[mid] <= t + 0.05) { ans = mid; lo = mid + 1; } else hi = mid - 1;
  }
  return ans;
}

function tick(jump = false) {
  if (!S.meta) return;
  const d = S.meta.duration, t = S.scrub ?? now(), f = d ? Math.min(1, t / d) : 0;
  $('strip-played').style.width = `${f * 100}%`;
  $('strip-head').style.left = `${f * 100}%`;
  $('t-now').textContent = fmt(t);
  $('t-left').textContent = '-' + fmt(d - t);
  strip.setAttribute('aria-valuenow', Math.round(t));
  strip.setAttribute('aria-valuetext', `${fmt(t)} of ${fmt(d)}`);
  if (S.scrub != null) return;
  const i = segAt(t);
  if (i !== S.cur) {
    S.rows[S.cur]?.classList.remove('on');
    S.rows[i]?.classList.add('on');
    S.cur = i;
    if (S.following && !$('player').hidden) scrollToRow(i, !jump);
  }
  const c = chapterIndex(t);
  if (c !== S.chapter) {
    S.chapter = c;
    $('p-chapter').textContent = c >= 0 ? splitHeading(S.meta.chapters[c].title)[1] : '';
    mediaMeta();
  }
  if (!audio.paused) savePos();
  if (Date.now() - S.posAt > 5000) positionState();
}

function savePos(force = false) {
  if (!S.book || !S.meta || (!force && Date.now() - S.savedAt < 5000)) return;
  S.savedAt = Date.now();
  const t = now(), d = S.meta.duration;
  savePosNow(S.book.id, t, d - t < 2);
}

/* ---------------------------------------------------------------- chapters */

$('chap-btn').addEventListener('click', () => {
  if (!S.meta) return;
  const list = $('chap-list'), c = chapterIndex(now());
  list.textContent = '';
  S.meta.chapters.forEach((ch, i) => {
    const li = el('li', i === c ? 'on' : i < c ? 'done' : ''), b = el('button');
    const [num, title] = splitHeading(ch.title);
    const t = el('span', 't');
    if (num) t.append(el('span', 'n', num));
    t.append(title);
    b.append(t, el('span', 'd', fmt(ch.start)));
    b.addEventListener('click', () => { seek(ch.start); $('chapters').close(); });
    li.append(b); list.append(li);
  });
  $('chapters').showModal();
  list.querySelector('.on')?.scrollIntoView({ block: 'center' });
});
$('chapters').addEventListener('click', e => { if (e.target === $('chapters')) $('chapters').close(); });

$('forget').addEventListener('click', async () => {
  if (!S.book || !confirm('Remove this paper’s download from the phone? You can download it again any time.')) return;
  const id = S.book.id;
  savePos(true);
  closeBook();
  await idbDel('books', id).catch(() => {});
  go('');
});

/* ---------------------------------------------------------------- lock screen and control centre */

function mediaMeta() {
  if (!('mediaSession' in navigator) || !S.book) return;
  const ch = S.meta?.chapters?.[S.chapter];
  navigator.mediaSession.metadata = new MediaMetadata({
    title: ch ? splitHeading(ch.title)[1] : S.book.title,
    artist: authors(S.book.authors),
    album: S.book.title,
    artwork: [{ src: new URL('icon-512.png', location.href).href, sizes: '512x512', type: 'image/png' }],
  });
}

function positionState() {
  S.posAt = Date.now();
  if (!('mediaSession' in navigator) || !navigator.mediaSession.setPositionState || !S.meta) return;
  const duration = S.meta.duration;
  try {
    navigator.mediaSession.setPositionState({ duration, playbackRate: audio.playbackRate || 1, position: Math.min(duration, now()) });
  } catch {}
}

function jumpChapter(dir) {
  const ch = S.meta?.chapters || [], t = now();
  let c = chapterIndex(t);
  if (dir < 0 && c >= 0 && t - ch[c].start > 3) return seek(ch[c].start);
  c = Math.min(ch.length - 1, Math.max(0, c + dir));
  if (ch[c]) seek(ch[c].start);
}

if ('mediaSession' in navigator) {
  const on = (action, fn) => { try { navigator.mediaSession.setActionHandler(action, fn); } catch {} };
  on('play', play);
  on('pause', () => audio.pause());
  on('seekbackward', d => seek(now() - (d?.seekOffset || 15)));
  on('seekforward', d => seek(now() + (d?.seekOffset || 30)));
  on('seekto', d => seek(d.seekTime));
  on('previoustrack', () => jumpChapter(-1));
  on('nexttrack', () => jumpChapter(1));
}

window.addEventListener('hashchange', route);
window.addEventListener('pagehide', () => savePos(true));
boot();
