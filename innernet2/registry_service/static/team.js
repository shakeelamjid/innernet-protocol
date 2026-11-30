'use strict';
/* The company space of INNERNET Send: the company's people as tiles. Drop a file on a person and it is sealed on this
   device, stored with the keeper, and its link and PIN are sealed to that person's own receiving key and left in their
   Received list. No link or PIN to pass on: only they, signed in, can open it. The company admin sets the rules. */
(function () {
  const C = window.InnernetSend, St = window.InnernetSendStore, A = window.InnernetAcct;
  function $(id) { return document.getElementById(id); }
  function el(tag, text, cls) { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
  function say(id, text, bad) { const e = $(id); if (!e) return; e.textContent = text || ''; e.classList.toggle('error', !!bad); }
  const KEEP = [[1, '1 day'], [3, '3 days'], [7, '7 days'], [30, '30 days'], [90, '90 days'], [365, '1 year']];
  let team = null, chosen = [], files = [], lim = null, busy = false, poll = null;

  function me() { const m = A.me(); return m && !m.must_change && (m.kind === 'member' || m.kind === 'company') ? m : null; }

  /* ---- the tiles ------------------------------------------------------------------------------ */

  async function load() {
    if (!me()) return;
    try { await A.ensureRecv(); } catch (e) { say('tm-msg', 'Your receiving key could not be made: ' + e.message, true); }
    try { team = await A.api('GET', '/people'); } catch (e) { say('tm-msg', e.message, true); return; }
    $('tm-title').textContent = team.company_display;
    $('tm-sub').textContent = team.company + ' · ' + (team.people.length + 1) + ' people';
    tiles();
    await inbox();
    admin();
  }

  function tiles() {
    const box = $('tm-tiles'), q = $('tm-find').value.trim().toLowerCase().replace(/^@/, '');
    box.textContent = '';
    const list = team.people.filter(function (p) { return !q || p.display.toLowerCase().indexOf(q) >= 0 || p.name.indexOf(q) >= 0; });
    if (!team.people.length) box.append(el('p', me().kind === 'company' ? 'No members yet. Add them under Account.' : 'No one else here yet.', 'dim'));
    else if (!list.length) box.append(el('p', 'No one matches.', 'dim'));
    list.forEach(function (p) {
      const t = el('button', null, 'tm-tile'); t.type = 'button'; t.dataset.name = p.name;
      t.append(el('strong', p.display), el('span', p.kind === 'company' ? 'The company account' : p.name.split('@')[0], 'dim'));
      if (!p.ready) { t.disabled = true; t.append(el('em', 'Not signed in yet')); t.title = 'They can receive once they have signed in.'; }
      t.setAttribute('aria-pressed', chosen.indexOf(p.name) >= 0 ? 'true' : 'false');
      t.addEventListener('click', function () { toggle(p.name); });
      ['dragenter', 'dragover'].forEach(function (n) { t.addEventListener(n, function (e) { if (!p.ready) return; e.preventDefault(); t.classList.add('over'); }); });
      t.addEventListener('dragleave', function () { t.classList.remove('over'); });
      t.addEventListener('drop', function (e) {
        e.preventDefault(); t.classList.remove('over');
        if (!p.ready || !e.dataTransfer.files.length) return;
        if (chosen.indexOf(p.name) < 0) chosen = chosen.length && !busy ? chosen.concat([p.name]) : [p.name];
        card(Array.prototype.slice.call(e.dataTransfer.files));
      });
      box.append(t);
    });
    $('tm-pick').disabled = !chosen.length;
    $('tm-chosen').textContent = chosen.length ? 'Chosen: ' + chosen.map(nameOf).join(', ') : 'Drag a file onto a person, or click people and choose files.';
  }
  function person(n) { return team.people.find(function (p) { return p.name === n; }); }
  function nameOf(n) { const p = person(n); return p ? p.display : n; }
  function toggle(n) { if (busy) return; chosen = chosen.indexOf(n) >= 0 ? chosen.filter(function (x) { return x !== n; }) : chosen.concat([n]); tiles(); }

  /* ---- the card: who, what, how long, the price, Send ----------------------------------------------- */

  function card(list) {
    if (busy) return;
    files = list.filter(function (f) { return f.size > 0; });
    if (!files.length) return say('tm-msg', 'Those files are empty.', true);
    const r = team.rules, sel = $('tm-keep'); sel.textContent = '';
    KEEP.forEach(function (k) {
      if (r.keep_days_max && k[0] > r.keep_days_max) return;
      const o = el('option', k[1]); o.value = k[0]; sel.append(o);
    });
    sel.value = String(Math.min(7, r.keep_days_max || 7));
    $('tm-view').checked = !!r.view_only; $('tm-view').disabled = !!r.view_only;
    $('tm-view-l').title = r.view_only ? 'Your company asks for this.' : '';
    $('tm-to').textContent = 'To ' + chosen.map(nameOf).join(', ');
    $('tm-what').textContent = files.length === 1 ? files[0].name + ' · ' + St.size(files[0].size) : files.length + ' files, sent one by one · ' + St.size(files.reduce(function (a, f) { return a + f.size; }, 0));
    $('tm-card').hidden = false; say('tm-card-msg', ''); $('tm-go').disabled = false; $('tm-go').focus();
    price();
  }
  function opts(f) {
    const many = chosen.length > 1, again = $('tm-again').checked, x = {};
    if ($('tm-view').checked) x.view_only = 1;
    return { kind: 'file', plain: f.size, keep: Number($('tm-keep').value) * 86400, max_opens: many ? chosen.length : again ? 0 : 1,
      forward: !many && again, recipients: many ? chosen.length : 0, extras: x, team: true };
  }
  async function price() {
    let total = 0;
    try {
      for (const f of files) total += (await (await St.api('POST', '/quote', opts(f), { 'X-Acct': '1' })).json()).micro;
      $('tm-price').textContent = total ? St.usdc((total / 1e6).toFixed(6)) + ' USDC from ' + (me().kind === 'member' ? me().company_display + '’s' : 'the company') + ' balance' : 'Free';
    } catch (e) { $('tm-price').textContent = e.message; }
  }
  function shortCode() { const S = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'; let o = ''; C.random(8).forEach(function (b) { o += S[b % S.length]; }); return o; }

  /* One file to the chosen people. One person: a link and PIN. Several: one sealed copy, a PIN for each. */
  async function dropOne(f, step) {
    const people = chosen.map(person), o = opts(f), m = me();
    const id = C.newId(), secret = C.random(16), share = C.random(32), shortId = shortCode(), device = await St.deviceKey();
    const keys = await C.linkKeys(secret, id), pin = C.newPin(false), key = await C.fileKey(secret, share, pin, id);
    let contentKey = key; const pins = [];
    if (people.length > 1) {
      const raw = C.random(32), list = [], used = {}; used[pin] = 1;
      contentKey = await C.aesKey(raw);
      for (const p of people) {
        let q = C.newPin(false); while (used[q]) q = C.newPin(false); used[q] = 1;
        list.push({ pin_tag: await C.pinTag(keys, q), wrap: await C.wrapKey(await C.fileKey(secret, share, q, id), id, raw) });
        pins.push(q);
      }
      o.recipients = list;
    } else pins.push(pin);
    const parts = C.partCount(f.size), from = m.display;
    step('Sealing ' + f.name + ' on this device…');
    const made = await (await St.api('POST', '/files', Object.assign({ short: shortId, id: id, size: f.size + parts * C.TAG, parts: parts,
      auth_hash: keys.authHash, pin_tag: await C.pinTag(keys, pin), owner_pub: await C.publicRaw(device), keeper_share: C.b64u(share),
      preview: await C.sealSmall(keys.preview, id, 'preview', { from: from, note: '' }),
      meta: await C.sealSmall(contentKey, id, 'meta', { name: f.name, type: f.type || 'application/octet-stream', size: f.size, kind: 'file', mark: from,
        rich: 0, view_only: o.extras.view_only || 0, view_secs: 0, presence: 0, card: '' }),
      from_balance: true, show_account: true }, o), { 'X-Acct': '1' })).json();
    if (made.pay) throw new Error('This needs ' + St.usdc(made.pay.amount) + ' USDC and the balance could not pay it. Top up the balance under Account.');
    for (let n = 0; n < parts; n++) {
      step('Sealing and storing ' + f.name + (parts > 1 ? ', part ' + (n + 1) + ' of ' + parts : '') + '…');
      const sealed = await C.sealPart(contentKey, id, n, parts, new Uint8Array(await f.slice(n * C.PART, (n + 1) * C.PART).arrayBuffer()));
      for (let tries = 0; ; tries++) {                    // a part sent again is fine: the keeper keeps the first copy
        try { await St.put('/files/' + id + '/parts/' + n, sealed, { 'X-Send-Upload': made.upload, 'Content-Type': 'application/octet-stream' }); break; }
        catch (e) {
          if ((e.status && e.status < 500) || tries >= 5) throw new Error((e.status ? e.message : 'The connection dropped') + '. Nothing was delivered; send it again when you are online.');
          step('The connection dropped. Trying part ' + (n + 1) + ' again…'); await new Promise(function (ok) { setTimeout(ok, 2000 * (tries + 1)); });
        }
      }
    }
    const link = (lim.short_base || location.origin + St.BASE + '/send/s/') + shortId + '#' + C.b64u(secret);
    const to = [];
    for (let i = 0; i < people.length; i++) {
      to.push({ name: people[i].name, envelope: await A.sealTo(people[i].pub, people[i].name,
        { link: link, pin: pins[i], name: f.name, type: f.type || '', size: f.size, from: m.shown, from_display: m.display, view_only: !!o.extras.view_only }) });
    }
    await A.api('POST', '/drops', { file: id, to: to });
  }

  async function go() {
    if (busy) return;
    busy = true; $('tm-go').disabled = true; $('tm-cancel').disabled = true;
    try {
      if (!lim) lim = await (await St.api('GET', '/limits')).json();
      for (const f of files) await dropOne(f, function (t) { say('tm-card-msg', t); });
      say('tm-msg', 'Sent to ' + chosen.map(nameOf).join(', ') + '. Only ' + (chosen.length > 1 ? 'they' : nameOf(chosen[0])) + ' can open ' + (files.length > 1 ? 'them' : 'it') + '.');
      $('tm-card').hidden = true; chosen = []; files = [];
      tiles(); await inbox();
    } catch (e) { say('tm-card-msg', e.message, true); }
    busy = false; $('tm-go').disabled = false; $('tm-cancel').disabled = false;
  }

  /* ---- received and sent ------------------------------------------------------------------------- */

  function state(d) {
    return d.state === 'dead' ? 'Ended' : d.state === 'spent' ? 'Opened, used up' : d.state === 'unpaid' ? 'Not paid' : d.state === 'uploading' ? 'Still uploading' : 'Until ' + St.when(d.expires_at);
  }
  async function inbox() {
    let r;
    try { r = await A.api('GET', '/drops'); } catch (e) { say('tm-msg', e.message, true); return; }
    badge(r.new);
    const box = $('tm-recv'); box.textContent = '';
    if (!r.received.length) box.append(el('li', 'Nothing yet. What people in your company send you appears here.', 'dim'));
    for (const d of r.received) {
      const li = el('li', null, 'tm-row' + (d.opened ? '' : ' new'));
      let e = null;
      try { e = await A.openDrop(d.envelope); } catch (x) { /* sealed to an older key */ }
      li.append(el('strong', e ? e.name : 'Sealed to an earlier key'), el('span', (d.who_display || d.who) + ' · ' + St.size(e ? e.size : d.size) + ' · ' + St.when(d.created) + ' · ' + state(d), 'dim'));
      const row = el('div', null, 'row-actions');
      if (e && d.state === 'live') {
        const b = el('button', d.opened ? 'Open again' : 'Open', 'btn btn-sm btn-light'); b.type = 'button';
        b.addEventListener('click', async function () {
          A.api('POST', '/drops/' + d.id + '/opened').catch(function () {});
          window.open(e.link + '.' + e.pin, '_blank', 'noopener');
          li.classList.remove('new'); b.textContent = 'Open again';
          badge(Math.max(0, Number($('nav-team-n').textContent || 0) - (d.opened ? 0 : 1))); d.opened = 1;
        });
        row.append(b);
      } else if (!e) row.append(el('span', 'Your password was reset since, so this cannot be opened. Ask for it again.', 'dim'));
      const h = el('button', 'Remove from list', 'btn btn-sm'); h.type = 'button';
      h.addEventListener('click', async function () { await A.api('POST', '/drops/' + d.id + '/hide').catch(function () {}); li.remove(); });
      row.append(h); li.append(row); box.append(li);
    }
    const sb = $('tm-sent'); sb.textContent = '';
    if (!r.sent.length) sb.append(el('li', 'Nothing sent here yet.', 'dim'));
    r.sent.forEach(function (d) {
      const li = el('li', null, 'tm-row');
      li.append(el('strong', 'To ' + (d.who_display || d.who)), el('span', St.size(d.size) + ' · ' + St.when(d.created) + ' · ' + (d.opened ? 'opened ' + St.when(d.opened) : 'not opened yet') + ' · ' + state(d), 'dim'));
      sb.append(li);
    });
  }
  function badge(n) { const b = $('nav-team-n'); if (!b) return; b.textContent = n ? String(n) : ''; b.hidden = !n; }

  /* ---- the company admin: rules and the log ----------------------------------------------------------- */

  async function admin() {
    const co = me().kind === 'company';
    $('tm-admin').hidden = !co;
    if (!co) { $('tm-rules-line').textContent = rulesText(team.rules); return; }
    $('tm-rules-line').textContent = '';
    $('tm-r-keep').value = team.rules.keep_days_max ? String(team.rules.keep_days_max) : '';
    $('tm-r-view').checked = team.rules.view_only; $('tm-r-out').checked = !team.rules.outside;
    const tb = $('tm-log'); tb.textContent = '';
    try {
      const L = (await A.api('GET', '/company/log')).log;
      if (!L.length) { const tr = el('tr'), td = el('td', 'Nothing sent inside the company yet.', 'dim'); td.colSpan = 4; tr.append(td); tb.append(tr); }
      L.forEach(function (x) {
        const tr = el('tr');
        tr.append(el('td', St.when(x.created), 'dim'), el('td', x.sender), el('td', x.receiver), el('td', St.size(x.size) + (x.opened ? ' · opened ' + St.when(x.opened) : ' · not opened')));
        tb.append(tr);
      });
    } catch (e) { say('tm-r-msg', e.message, true); }
  }
  function rulesText(r) {
    const out = [];
    if (r.keep_days_max) out.push('kept at most ' + r.keep_days_max + (r.keep_days_max === 1 ? ' day' : ' days'));
    if (r.view_only) out.push('shown on screen only');
    if (!r.outside) out.push('sent only inside the company');
    return out.length ? 'Your company’s rules: ' + out.join(', ') + '.' : '';
  }

  function bind() {
    $('tm-find').addEventListener('input', tiles);
    $('tm-pick').addEventListener('click', function () { $('tm-files').click(); });
    $('tm-files').addEventListener('change', function () { if ($('tm-files').files.length) card(Array.prototype.slice.call($('tm-files').files)); $('tm-files').value = ''; });
    ['tm-keep', 'tm-again', 'tm-view'].forEach(function (i) { $(i).addEventListener('change', price); });
    $('tm-go').addEventListener('click', go);
    $('tm-cancel').addEventListener('click', function () { if (busy) return; $('tm-card').hidden = true; files = []; });
    $('tm-card').addEventListener('keydown', function (e) { if (e.key === 'Escape') $('tm-cancel').click(); });
    $('tm-rules').addEventListener('submit', async function (e) {
      e.preventDefault();
      try {
        const r = await A.api('POST', '/company/rules', { keep_days_max: $('tm-r-keep').value, view_only: $('tm-r-view').checked, outside: !$('tm-r-out').checked });
        team.rules = r.rules; say('tm-r-msg', 'Saved. They apply to every send your members make from now on.');
      } catch (x) { say('tm-r-msg', x.message, true); }
    });
    // dropping anywhere on the page outside a tile does nothing, instead of opening the file in the browser
    document.addEventListener('dragover', function (e) { if (!$('tm-view-box').hidden) e.preventDefault(); });
    document.addEventListener('drop', function (e) { if (!$('tm-view-box').hidden && !e.target.closest('.tm-tile')) e.preventDefault(); });
  }

  window.InnernetTeam = {
    start: bind,
    show: function () { return load(); },
    nav: function () {                                   // the Company link, and its count, for members and companies
      const on = !!me(); $('nav-team').hidden = !on;
      clearInterval(poll);
      if (!on) return badge(0);
      A.ensureRecv().catch(function () {});              // so others can send to this account from the start
      const tick = function () { if (document.hidden) return; A.api('GET', '/drops').then(function (r) { badge(r.new); }).catch(function () {}); };
      tick(); poll = setInterval(tick, 60000);
    }
  };
})();
