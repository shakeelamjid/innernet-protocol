'use strict';
(function () {
  const I = window.Innernet;
  const $ = function (id) { return document.getElementById(id); };
  function say(id, t, err) { $(id).textContent = t; $(id).classList.toggle('error', !!err); }
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function btn(label, fn, danger) {
    const b = el('button', 'btn btn-sm' + (danger ? ' btn-danger' : ''), label); b.type = 'button';
    b.addEventListener('click', async function (ev) {
      ev.stopPropagation();
      b.disabled = true;
      try { await fn(); await refresh(); } catch (err) { say('act-msg', I.friendly(err), true); }
      b.disabled = false;
    });
    return b;
  }
  const short = function (id) { return id ? id.slice(0, 10) + '…' : ''; };
  const pct = function (v) { return v == null ? '–' : (v * 100).toFixed(1) + '%'; };
  const when = function (t) { return t ? I.when(t) : '–'; };
  function versionAtLeast(v, min) {
    const a = String(v).split('.').map(Number), b = min.split('.').map(Number);
    for (let i = 0; i < 3; i++) { if ((a[i] || 0) !== b[i]) return (a[i] || 0) > b[i]; }
    return true;
  }
  function td(tr, text, cls) { const c = el('td', cls, text); tr.append(c); return c; }
  function stateTag(r) { return el('span', 'state ' + r.state, r.state + (r.held ? ' · held' : '')); }
  function qs(o) { return Object.keys(o).filter(function (k) { return o[k] !== '' && o[k] != null; }).map(function (k) { return k + '=' + encodeURIComponent(o[k]); }).join('&'); }

  // ---- sign-in ----
  async function signIn() {
    const token = (location.hash.match(/token=([A-Za-z0-9_-]+)/) || [])[1];
    try {
      if (token) {
        const o = await I.api('/api/admin/enroll/options', { token: token });
        const cred = await I.create(o.options);
        await I.api('/api/admin/enroll/verify', { flow: o.flow, credential: cred, name: 'Admin passkey' });
        history.replaceState(null, '', location.pathname);
      } else {
        const o = await I.api('/api/admin/login/options', {});
        await I.api('/api/admin/login/verify', { flow: o.flow, credential: await I.get(o.options) });
      }
      await start();
    } catch (err) { say('signin-msg', I.friendly(err), true); }
  }
  async function showSignIn() {
    $('panel').hidden = true; $('signin').hidden = false; $('logout').hidden = $('add-admin').hidden = true;
    const cfg = await I.api('/api/admin/config');
    const link = /token=/.test(location.hash);
    $('pw-form').hidden = !cfg.password || link;
    $('signin-btn').hidden = !(cfg.passkey || link);
    if (link) { $('signin-text').textContent = 'Add your admin passkey. The link works once, for 10 minutes.'; $('signin-btn').textContent = 'Add admin passkey'; }
    else if (!cfg.password && !cfg.passkey) $('signin-text').textContent = 'Admin sign-in is not set up. Set INNERNET_ADMIN_USER and INNERNET_ADMIN_PASSWORD (16+ characters) on the registry and redeploy.';
    else $('signin-text').textContent = cfg.password && cfg.passkey ? 'Or sign in with an admin passkey:' : '';
  }

  // ---- state actions ----
  function setState(ids, state) {
    let reason = '';
    if (state === 'suspended' || state === 'removed') {
      reason = prompt('Reason (the owner sees it). Suspend and remove are held by you until you return the machine to automatic:');
      if (!reason) return Promise.resolve();
    }
    if (ids.length === 1) return I.api('/api/admin/machines/' + ids[0] + '/state', { state: state, reason: reason });
    return I.api('/api/admin/bulk', { ids: ids, state: state, reason: reason }).then(function (r) {
      say('act-msg', r.done + ' changed' + (r.failed.length ? ', ' + r.failed.length + ' failed: ' + r.failed.map(function (f) { return f.error; }).join('; ') : '.'), !!r.failed.length);
    });
  }

  // ---- summary and waiting queue ----
  async function loadSummary() {
    const s = await I.api('/api/admin/summary');
    const tiles = $('tiles'); tiles.textContent = '';
    [[s.machines, 'machines'], [s.online, 'online now'], [s.states.listed || 0, 'listed'], [s.waiting_total, 'waiting for approval'],
      [(s.states.suspended || 0) + (s.states.gone || 0), 'suspended or gone'], [s.held, 'held by admin'], [s.owners, 'owners']]
      .forEach(function (t) { const li = el('li'); li.append(el('strong', '', String(t[0])), el('span', '', t[1])); tiles.append(li); });
    $('n-waiting').textContent = s.waiting_total ? '(' + s.waiting_total + ')' : '';
    $('n-machines').textContent = '(' + s.machines + ')';
    $('n-owners').textContent = '(' + s.owners + ')';
    $('n-setups').textContent = s.setups ? '(' + s.setups + ')' : '';
    $('waiting-note').textContent = 'Machines are listed automatically after ' + s.auto_list_hours + ' h, once they have answered a check and have a valid payout contract. No machine is suspended for being offline. Approve to list one now.';
    const tb = $('waiting'); tb.textContent = '';
    if (!s.waiting.length) { const tr = el('tr'); td(tr, 'Nobody is waiting.', 'dim').colSpan = 8; tb.append(tr); }
    s.waiting.forEach(function (r) {
      const tr = el('tr', 'clickable');
      td(tr, ''); td(tr, r.name).append(el('div', 'mono dim', short(r.id)));
      td(tr, short(r.owner), 'mono'); td(tr, when(r.applied_at)); td(tr, r.online ? 'yes' : 'no'); td(tr, pct(r.uptime_7d));
      td(tr, r.services.join(', '));
      const c = td(tr, ''); c.append(btn('Approve', function () { return setState([r.id], 'listed'); }));
      tr.addEventListener('click', function () { openMachine(r.id); });
      tb.append(tr);
    });
  }

  // ---- machines table ----
  const M = { q: '', state: '', online: '', owner: '', sort: 'applied_at', dir: 'desc', page: 1, size: 50 };
  const selected = new Set();
  async function loadMachines() {
    const d = await I.api('/api/admin/machines?' + qs(M));
    $('m-count').textContent = d.total + ' machines' + (M.owner ? ' of owner ' + short(M.owner) : '');
    const pages = Math.max(1, Math.ceil(d.total / d.size));
    $('m-page').textContent = 'Page ' + d.page + ' of ' + pages;
    $('m-prev').disabled = d.page <= 1; $('m-next').disabled = d.page >= pages;
    const tb = $('machines'); tb.textContent = '';
    if (!d.rows.length) { const tr = el('tr'); td(tr, 'No machines match.', 'dim').colSpan = 9; tb.append(tr); }
    d.rows.forEach(function (r) {
      const tr = el('tr', 'clickable');
      const c0 = td(tr, ''); const cb = el('input'); cb.type = 'checkbox'; cb.checked = selected.has(r.id);
      cb.addEventListener('click', function (ev) { ev.stopPropagation(); cb.checked ? selected.add(r.id) : selected.delete(r.id); bulkbar(); });
      c0.append(cb);
      td(tr, r.name).append(el('div', 'mono dim', short(r.id)));
      const co = td(tr, short(r.owner), 'mono link');
      co.addEventListener('click', function (ev) { ev.stopPropagation(); M.owner = r.owner; M.page = 1; loadMachines(); });
      td(tr, '').append(stateTag(r));
      td(tr, r.online ? (r.path || 'yes') : 'no');
      td(tr, r.services.join(', ')); td(tr, r.region); td(tr, pct(r.uptime_7d)); td(tr, when(r.last_seen));
      tr.addEventListener('click', function () { openMachine(r.id); });
      tb.append(tr);
    });
    bulkbar();
  }
  function bulkbar() {
    $('bulkbar').hidden = !selected.size;
    $('bulk-n').textContent = selected.size + ' selected';
  }

  // ---- machine details drawer ----
  async function openMachine(id) {
    const d = await I.api('/api/admin/machines/' + id);
    $('d-title').textContent = d.name + ' · ' + d.state + (d.held ? ' (held by admin)' : '');
    const b = $('d-body'); b.textContent = '';
    const kv = el('dl', 'kv');
    function add(k, v) { kv.append(el('dt', '', k), el('dd', '', v == null || v === '' ? '–' : String(v))); }
    add('Machine id', d.id); add('Owner', d.owner + ' (' + d.owner_machines.length + ' machines)');
    add('Reason', d.reason); add('Services', d.services.join(', '));
    add('Prices', Object.keys(d.prices).map(function (k) { return k + ' ' + d.prices[k]; }).join(' · '));
    add('Payout', Object.keys(d.payto).map(function (k) { return d.payto[k] + ' (' + k + ')'; }).join('; '));
    const payDd = kv.lastChild;
    add('Listed address', (d.endpoints || []).map(function (e) { return e.host + ':' + e.port; }).join(', '));
    const pr = d.presence && d.presence.record && d.presence.record.payload;
    add('Now', pr ? (d.presence.online ? 'online' : 'offline') + ' · ' + pr.path + ' · ' + pr.endpoint.host + ':' + pr.endpoint.port + ' · ' + pr.software : 'no check-in yet');
    add('Hours', d.availability ? JSON.stringify(d.availability) : 'always on');
    add('Region / type', (d.region || '?') + ' / ' + (d.class || '?'));
    add('Applied / listed', when(d.applied_at) + ' / ' + when(d.listed_at));
    add('Owner signed in', d.sessions + ' sessions');
    b.append(kv);
    (d.payout || []).forEach(function (po) { if (!po.ok) b.append(payoutBox(d, po, payDd)); });
    const acts = el('div', 'admin-row admin-acts');
    if (d.state !== 'listed') acts.append(btn('Approve (list)', function () { return setState([d.id], 'listed'); }));
    if (d.state !== 'suspended') acts.append(btn('Suspend', function () { return setState([d.id], 'suspended'); }));
    if (d.state !== 'removed') acts.append(btn('Remove', function () { return setState([d.id], 'removed'); }, true));
    if (d.held || d.state === 'suspended' || d.state === 'removed') acts.append(btn('Return to automatic', function () { return setState([d.id], 'auto'); }));
    const sw = ((d.presence && d.presence.record && d.presence.record.payload.software) || '').split('/')[1] || '';
    const canAsk = versionAtLeast(sw, '0.6.9');
    const ask = btn('Ask machine to check now', function () {
      return I.api('/api/admin/machines/' + d.id + '/check', { what: 'update,payout' }).then(function () {
        say('act-msg', d.name + ' will check for a new release and its payout contract within about a minute.');
      });
    });
    if (!canAsk) {
      ask.disabled = true;
      ask.title = 'This machine runs ' + (sw || 'an unknown version') + '. Only 0.6.9 or newer can be asked; it updates itself every 6 hours.';
      b.append(el('p', 'dim', 'This machine runs provider ' + (sw || '?') + ', which cannot be asked to check now. It updates itself within 6 hours of its last start; after that, "Ask machine to check now" works.'));
    }
    acts.append(ask);
    acts.append(btn('Log out owner', function () { return I.api('/api/admin/machines/' + d.id + '/logout', {}); }));
    acts.append(btn('Delete machine', function () {
      const typed = prompt('This deletes the machine, its setups, machine code and presence. Its payout contract becomes free. Payment history is kept.\n\nType the first 8 characters of the machine id (' + d.id.slice(0, 8) + ') to confirm:');
      if (!typed) return Promise.resolve();
      return I.api('/api/admin/machines/' + d.id + '/delete', { confirm: typed.trim().toLowerCase() }).then(function () { $('drawer').hidden = true; });
    }, true));
    b.append(acts);
    b.append(el('h3', '', 'Owner passkeys'));
    const pk = el('div', 'admin-keys');
    if (!d.passkeys.length) pk.append(el('p', 'dim', 'None.'));
    d.passkeys.forEach(function (k) {
      const r = el('div', 'admin-row');
      r.append(el('span', '', k.name + ' · added ' + when(k.created_at) + ' · last used ' + when(k.last_used)),
        btn('Delete passkey', function () { return I.api('/api/admin/passkeys/' + encodeURIComponent(k.id) + '/delete', {}); }, true));
      pk.append(r);
    });
    b.append(pk);
    b.append(el('h3', '', 'Recent events'));
    const t = el('table', 'adm'); const tb = el('tbody');
    d.audit.forEach(function (a) { const tr = el('tr'); td(tr, when(a.ts), 'dim'); td(tr, a.event); td(tr, a.detail); tb.append(tr); });
    t.append(tb); b.append(t);
    $('drawer').hidden = false;
  }

  // ---- payout contracts: the admin may create one for a machine and pay its network fee ----
  let netCfg = null;
  async function network(caip2) {
    if (!netCfg) netCfg = await (await fetch(I.BASE + '/v1/config')).json();
    return { cfg: netCfg, net: (netCfg.networks || []).find(function (n) { return n.caip2 === caip2; }) };
  }

  function payoutBox(d, po, payDd) {
    const box = el('div', 'notice pay-box');
    const msg = el('p', 'msg');
    function say2(t, bad) { msg.textContent = t; msg.classList.toggle('error', !!bad); }
    if (po.wallet && po.contract) {
      box.append(el('p', '', 'Payout contract created: ' + po.contract + '. The machine switches to it by itself within about 10 minutes ' +
        '(provider 0.6.8 or newer), then it can be listed again.'));
      return box;
    }
    if (!po.wallet) {
      box.append(el('p', '', 'Payout problem: ' + (po.note || 'unknown') + (po.note && po.note.indexOf('could not') >= 0 ? ' This is checked again every few minutes.' : '')));
      return box;
    }
    box.append(el('p', '', 'No payout contract yet. This machine is paid to the plain wallet ' + po.address + ', so it is not listed ' +
      '(a listed one is suspended). You can create its payout contract and pay the network fee yourself, about $0.01 in ETH on Base. ' +
      'The contract pays that wallet 97.5% and the network 2.5%; nobody can change that. The machine then switches to it by itself.'));
    const qr = el('div', 'qr'); qr.hidden = true;
    const link = el('a', '', 'Open your wallet app'); link.hidden = true;
    async function pay(phone) {
      const W = window.InnernetWallet;
      const n = await network(po.network);
      if (!n.net || !n.net.factory) throw new Error('No payout factory on ' + po.network + ' yet.');
      let account;
      if (phone) {
        say2('Preparing a QR code… scan it with your wallet app.');
        account = await W.connectPhone(I.BASE, n.cfg, n.net, function (uri, svg) {
          qr.innerHTML = svg; qr.hidden = false; link.href = uri; link.hidden = false;
          say2('Scan with your wallet app and approve the connection, then approve the transaction.');
        });
      } else {
        account = await W.connect(n.net.chain_id);
      }
      qr.hidden = true; link.hidden = true;
      const split = await W.findOrCreate(n.net.factory, account, po.address, function (t) {
        say2(t === 'Confirm in your wallet…' ? 'Approve the transaction in your wallet (network fee about $0.01)…' : t);
      });
      say2('Payout contract ready: ' + split + '. Paid by ' + account + '. The machine is asked to switch to it now.');
      await I.api('/api/admin/machines/' + d.id + '/check', { what: 'payout' }).catch(function () {});
    }
    function run(phone) { return pay(phone).catch(function (err) { qr.hidden = true; link.hidden = true; say2(window.InnernetWallet.friendly(err), true); }); }
    const row = el('div', 'admin-row');
    const b1 = el('button', 'btn btn-sm', 'Pay the fee with my phone wallet (QR)'); b1.type = 'button';
    const b2 = el('button', 'btn btn-sm', 'Pay with a browser wallet'); b2.type = 'button';
    b1.addEventListener('click', function () { run(true); });
    b2.addEventListener('click', function () { run(false); });
    row.append(b1, b2);
    box.append(row, qr, link, msg);
    // The payout address itself starts the phone payment.
    if (payDd) {
      payDd.textContent = '';
      const a = el('button', 'linkish mono', po.address + ' · no payout contract: pay the fee'); a.type = 'button';
      a.addEventListener('click', function () { box.scrollIntoView({ behavior: 'smooth', block: 'center' }); run(true); });
      payDd.append(a);
    }
    return box;
  }

  // ---- owners, setups, admins, audit ----
  const O = { q: '', page: 1 };
  async function loadOwners() {
    const d = await I.api('/api/admin/owners?' + qs(O));
    $('o-count').textContent = d.total + ' owners';
    const tb = $('owners'); tb.textContent = '';
    d.rows.forEach(function (o) {
      const tr = el('tr', 'clickable');
      td(tr, short(o.owner), 'mono').append(el('div', 'dim', o.names.slice(0, 3).join(', ') + (o.names.length > 3 ? '…' : '')));
      td(tr, String(o.machines)); td(tr, String(o.online));
      td(tr, Object.keys(o.states).map(function (k) { return o.states[k] + ' ' + k; }).join(', '));
      td(tr, o.payouts.map(short).join(', ') || '–', 'mono'); td(tr, String(o.passkeys)); td(tr, String(o.sessions));
      tr.addEventListener('click', function () { M.owner = o.owner; M.page = 1; tab('machines'); });
      tb.append(tr);
    });
  }
  async function loadSetups() {
    const d = await I.api('/api/admin/setups');
    const tb = $('setups'); tb.textContent = '';
    if (!d.rows.length) { const tr = el('tr'); td(tr, 'None.', 'dim').colSpan = 5; tb.append(tr); }
    d.rows.forEach(function (r) {
      const tr = el('tr');
      td(tr, (r.name || '?')).append(el('div', 'mono dim', short(r.provider)));
      td(tr, r.os || '?'); td(tr, r.status); td(tr, when(r.created_at));
      td(tr, '').append(btn('Delete', function () { return I.api('/api/admin/machines/' + r.provider + '/delete', { confirm: r.provider.slice(0, 8) }); }, true));
      tb.append(tr);
    });
  }
  async function loadAdmins() {
    const d = await I.api('/api/admin/overview');
    const tb = $('admins'); tb.textContent = '';
    d.admins.forEach(function (a) {
      const tr = el('tr');
      td(tr, a.name); td(tr, when(a.created_at)); td(tr, when(a.last_used));
      td(tr, '').append(btn('Delete', function () { return I.api('/api/admin/admins/' + encodeURIComponent(a.id) + '/delete', {}); }, true));
      tb.append(tr);
    });
  }
  const A = { q: '', page: 1 };
  async function loadAudit() {
    const d = await I.api('/api/admin/audit?' + qs(A));
    const pages = Math.max(1, Math.ceil(d.total / d.size));
    $('a-count').textContent = d.total + ' events'; $('a-page').textContent = 'Page ' + d.page + ' of ' + pages;
    $('a-prev').disabled = d.page <= 1; $('a-next').disabled = d.page >= pages;
    const tb = $('audit'); tb.textContent = '';
    d.rows.forEach(function (a) {
      const tr = el('tr');
      td(tr, when(a.ts), 'dim'); td(tr, a.provider === '-' ? 'admin' : short(a.provider), 'mono'); td(tr, a.event); td(tr, a.detail);
      tb.append(tr);
    });
  }

  // ---- ads with free sends, and the space sends may take ----
  function gb(n) { return (n / 1073741824).toFixed(n < 10737418240 ? 2 : 0) + ' GB'; }
  async function loadAds() {
    const d = await I.api('/api/admin/ads'), a = d.ads, sp = d.space;
    $('ad-origin').textContent = a.origin
      ? 'One slot on the receiver\'s page of free sends, below the Open button. Served from ' + a.origin + ', a separate address: it cannot see the app\'s pages, links, PINs or files. Never on paid sends, never inside opened content.'
      : 'Ads are off until a separate address is set: add a subdomain such as ads.innernetcorp.com to the registry in Coolify, then set INNERNET_SEND_AD_ORIGIN to it (https://…) and redeploy.';
    $('ad-code').value = a.code; $('ad-on').checked = a.on; $('ad-on').disabled = !a.origin;
    const ob = $('own-ads'); ob.textContent = '';
    if (!d.booked.length) { const tr = el('tr'); const t = el('td', 'None yet.', 'dim'); t.colSpan = 5; tr.append(t); ob.append(tr); }
    d.booked.forEach(function (x) {
      const tr = el('tr'), pic = el('td'), im = el('img'); im.src = x.image; im.alt = ''; im.width = 96; im.height = 80; im.style.objectFit = 'cover'; pic.append(im);
      const info = el('td'); info.append(el('div', x.title), el('div', x.url, 'dim mono'));
      const acts = el('td');
      const sw = el('button', x.on ? 'Turn off' : 'Turn on', 'btn btn-sm'), del = el('button', 'Delete', 'btn btn-sm');
      sw.addEventListener('click', async function () { await I.api('/api/admin/ads/own/' + x.id, { action: x.on ? 'off' : 'on' }); loadAds(); });
      del.addEventListener('click', async function () { if (del.dataset.sure) { await I.api('/api/admin/ads/own/' + x.id, { action: 'delete' }); loadAds(); } else { del.dataset.sure = '1'; del.textContent = 'Delete for good?'; } });
      acts.append(sw, ' ', del);
      tr.append(pic, info, el('td', x.shown.toLocaleString()), el('td', x.clicks.toLocaleString() + (x.shown ? ' (' + (100 * x.clicks / x.shown).toFixed(1) + '%)' : '')), acts);
      if (!x.on) tr.style.opacity = '.55';
      ob.append(tr);
    });
    const sel = $('ad-size'); sel.textContent = '';
    a.sizes.forEach(function (z) { const o = el('option', null, z.replace('x', ' × ') + ' px'); o.value = z; sel.append(o); });
    sel.value = a.w + 'x' + a.h;
    $('ad-count').textContent = '300 × 250 fits every phone; wider boxes are cut on small screens. Shown ' + a.shown.toLocaleString() + ' times so far. Clicks and earnings are counted by your ad network.';
    $('space-line').textContent = sp.total
      ? 'Sends hold ' + gb(sp.used) + '. Room for ' + gb(sp.room) + ' more: the smaller of the configured total (' + gb(sp.configured) +
        ') and the disk\'s free space (' + gb(sp.free) + ') less a reserve of ' + gb(sp.reserve) + ' that is never used.'
      : 'Sends hold ' + gb(sp.used) + ' of the configured ' + gb(sp.configured) + '.';
  }
  $('own-form').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    const f = $('own-img').files[0];
    if (!f) { $('own-msg').textContent = 'Choose the image first.'; return; }
    if (f.size > 200 * 1024) { $('own-msg').textContent = 'The image is ' + Math.round(f.size / 1024) + ' KB; at most 200 KB.'; return; }
    const image = await new Promise(function (ok, bad) { const r = new FileReader(); r.onload = function () { ok(r.result); }; r.onerror = bad; r.readAsDataURL(f); });
    try {
      await I.api('/api/admin/ads/own', { image: image, title: $('own-title').value, url: $('own-url').value });
      $('own-form').reset(); $('own-msg').textContent = 'Added. It shows on receivers\' pages from now.'; loadAds();
    } catch (e) { $('own-msg').textContent = e.message; }
  });
  $('ad-save').addEventListener('click', async function () {
    try {
      const d = await I.api('/api/admin/ads', { code: $('ad-code').value, on: $('ad-on').checked, size: $('ad-size').value });
      $('ad-msg').textContent = d.ads.on ? 'Saved. The network fills the slot when none of your own ads is on.' : 'Saved. The network is off.'; await loadAds();
    } catch (e) { $('ad-msg').textContent = e.message; }
  });

  // ---- accounts: people and companies, balances, refund requests ----
  function money(x) { const t = String(x); return t.indexOf('.') < 0 ? t + '.00' : t.replace(/0+$/, '').replace(/\.(\d)?$/, function (m, d) { return '.' + (d || '0') + '0'; }); }
  async function loadAccounts(d) {
    d = d || await I.api('/api/admin/accounts');
    const k = d.kinds || {};
    const n = function (x, one, many) { return (x || 0) + ' ' + (x === 1 ? one : many); };
    $('ac-sum').textContent = n(k.person, 'person', 'people') + ', ' + n(k.company, 'company', 'companies') + ', ' + n(k.member, 'company member', 'company members') + '. Balances held: ' +
      money(d.held) + ' USDC (topped up ' + money(d.topped_up) + ', spent ' + money(d.spent) + '). This is money people paid in and have not used; refunds are paid by you, by hand.';
    const tb = $('ac-rows'); tb.textContent = '';
    d.accounts.forEach(function (a) {
      const tr = el('tr');
      td(tr, a.shown); td(tr, a.kind === 'company' ? (a.verified ? 'company, verified' : 'company, not verified') : a.kind);
      td(tr, money(a.balance) + ' USDC'); td(tr, a.kind === 'company' ? String(a.members) : ''); td(tr, when(a.created), 'dim'); td(tr, a.status);
      tb.append(tr);
    });
    if (!d.accounts.length) { const tr = el('tr'); const c = el('td', 'dim', 'No accounts yet.'); c.colSpan = 6; tr.append(c); tb.append(tr); }
    const rb = $('rf-rows'); rb.textContent = '';
    d.refunds.forEach(function (r) {
      const tr = el('tr');
      td(tr, when(r.ts), 'dim'); td(tr, (r.kind === 'company' ? '' : '@') + r.name); td(tr, money(r.usdc) + ' USDC'); td(tr, r.note || ''); td(tr, money(r.balance) + ' USDC');
      const act = el('td');
      if (r.state === 'asked') {
        const tx = el('input', 'field mono'); tx.placeholder = 'Transaction hash (0x…), optional'; tx.size = 22;
        const paid = el('button', 'btn btn-light', 'Mark paid'), no = el('button', 'btn', 'Refuse');
        paid.type = no.type = 'button';
        paid.addEventListener('click', function () { done(r.id, 'paid', tx.value.trim()); });
        no.addEventListener('click', function () { done(r.id, 'refuse', ''); });
        act.append(tx, paid, no);
      } else act.textContent = r.state + (r.tx ? ' ' + short(r.tx) : '');
      tr.append(act); rb.append(tr);
    });
    if (!d.refunds.length) { const tr = el('tr'); const c = el('td', 'dim', 'No refund requests.'); c.colSpan = 6; tr.append(c); rb.append(tr); }
  }
  async function done(id, action, tx) {
    try { await loadAccounts(await I.api('/api/admin/refunds', { id: id, action: action, tx: tx })); say('rf-msg', action === 'paid' ? 'Marked paid. The amount is taken off their balance.' : 'Refused. Their balance is unchanged.'); }
    catch (e) { say('rf-msg', e.message, true); }
  }

  // ---- reports about sends ----
  async function loadReports() {
    const d = await I.api('/api/admin/reports'), tb = $('reports'); tb.textContent = '';
    const open = d.reports.filter(function (r) { return !r.done; }).length; $('n-reports').textContent = open ? '(' + open + ')' : '';
    if (!d.reports.length) { const tr = el('tr'); const c = td(tr, 'No reports.', 'dim'); c.colSpan = 5; tb.append(tr); return; }
    d.reports.forEach(function (r) {
      const tr = el('tr'); td(tr, when(r.ts), 'dim');
      td(tr, short(r.file) + ' · ' + (r.state || 'gone') + (r.size ? ' · ' + Math.ceil(r.size / 1024) + ' KB' : ''), 'mono'); td(tr, r.reason); td(tr, r.contact || '–', 'dim');
      const c = td(tr, '');
      if (r.done) c.textContent = r.done === 'takedown' ? 'Taken down' : 'Dismissed';
      else {
        const down = el('button', 'btn btn-sm btn-danger', 'Take down'), no = el('button', 'btn btn-sm', 'Dismiss');
        const go = async function (action) {
          down.disabled = no.disabled = true;
          try { await I.api('/api/admin/reports', { id: r.id, action: action, why: r.reason.slice(0, 200) }); await loadReports(); }
          catch (e) { $('r-msg').textContent = e.message; down.disabled = no.disabled = false; }
        };
        let armed = false;
        down.onclick = function () { if (!armed) { armed = true; down.textContent = 'Click again to end it for good'; return; } go('takedown'); };
        no.onclick = function () { go('dismiss'); };
        c.append(down, ' ', no);
      }
      tb.append(tr);
    });
  }

  // ---- INNERNET Send prices ----
  let sheet = null;
  // ---- the share of each sale, set in terms on the chain by the owner's wallet ----
  const ADDR = /^0x[0-9a-fA-F]{40}$/;
  function day(ts) { return new Date(ts * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); }
  function tsay(t, bad) { const m = $('pt-msg'); m.textContent = t; m.classList.toggle('bad', !!bad); }
  let saleNow = null;
  function drawTerms(sale) {
    saleNow = sale;
    const terms = !!sale && sale.term !== undefined && sale.term !== null;
    $('p-terms').hidden = !terms; $('p-deploy').hidden = !sale; $('p-deploy').open = !!sale && !terms;
    if (!terms) return;
    $('pt-now').textContent = 'Share now: ' + (sale.fee_bps / 100) + '% to INNERNET, ' + (100 - sale.fee_bps / 100) + '% to the seller, since ' + day(sale.start) +
      ' (setting number ' + (sale.term + 1) + '). Owner wallet: ' + sale.owner + '.';
    if (!$('pt-to').value) $('pt-to').value = sale.fee_to;
  }
  function bps(id) { const v = Number($(id).value); if (!(v >= 0 && v <= 10) || $(id).value === '') throw new Error('The share is a number from 0 to 10.'); return Math.round(v * 100); }
  /* The operator's wallet: a phone wallet by QR code, or a wallet in this browser. Nothing is signed here; only the wallet signs. */
  async function wallet(phone) {
    const W = window.InnernetWallet, qr = $('pt-qr'), link = $('pt-link');
    if (!phone) return W.connect(saleNow.chain_id);
    if (!netCfg) netCfg = await (await fetch(I.BASE + '/v1/config')).json();
    const net = (netCfg.networks || []).find(function (n) { return n.chain_id === saleNow.chain_id; }) || { chain_id: saleNow.chain_id, caip2: 'eip155:' + saleNow.chain_id };
    tsay('Preparing a QR code…');
    try {
      return await W.connectPhone(I.BASE, netCfg, net, function (uri, svg) {
        qr.innerHTML = svg; qr.hidden = false; link.href = uri; link.hidden = false;
        tsay('Scan with your wallet app and approve the connection, then approve the transaction there.');
      });
    } finally { qr.hidden = true; link.hidden = true; }
  }
  async function asOwner(phone) {
    const acct = await wallet(phone);
    if (acct.toLowerCase() !== saleNow.owner.toLowerCase()) throw new Error('Connect the owner wallet ' + saleNow.owner + '. This one is ' + acct + '.');
    return acct;
  }
  async function publish(phone) {
    const W = window.InnernetWallet;
    try {
      const share = bps('pt-pct'), to = $('pt-to').value.trim();
      if (!ADDR.test(to)) throw new Error('The fee wallet is an address: 0x and 40 characters.');
      const acct = await asOwner(phone);
      tsay('Approve the transaction in your wallet…');
      await W.waitReceipt(await W.send({ from: acct, to: saleNow.factory, data: '0x' + W.SEL.publish + W.num(share) + W.pad(to) }));
      tsay('Set: ' + (share / 100) + '% for new sales from now. It shows here and to sellers within a minute.');
    } catch (err) { tsay(W.friendly(err), true); }
  }
  $('pt-publish').addEventListener('click', function () { publish(false); });
  $('pt-publish-phone').addEventListener('click', function () { publish(true); });
  async function deploy(phone) {
    const W = window.InnernetWallet;
    try {
      const share = bps('pd-pct'), to = $('pd-to').value.trim();
      if (!ADDR.test(to)) throw new Error('The fee wallet is an address: 0x and 40 characters.');
      const acct = await wallet(phone);
      const art = await (await fetch(I.BASE + '/static/term-factory.json')).json();
      tsay('Approve the transaction in your wallet…');
      const made = await W.deploy(acct, art.bytecode + W.pad(acct) + W.pad(to) + W.num(share));
      const owner = '0x' + (await W.call(made, '0x8da5cb5b')).slice(-40);
      if (owner.toLowerCase() !== acct.toLowerCase()) throw new Error('A contract was made at ' + made + ' but its owner is not your wallet. Do not use it; try again.');
      tsay('Sales factory deployed at ' + made + ', owned by ' + acct + '. In Coolify set INNERNET_SALE_FACTORY_' + (saleNow.chain_id === 8453 ? 'BASE' : 'BASE_SEPOLIA') + '=' + made + ' on the registry and redeploy.');
    } catch (err) { tsay(W.friendly(err), true); }
  }
  $('pd-deploy').addEventListener('click', function () { deploy(false); });
  $('pd-deploy-phone').addEventListener('click', function () { deploy(true); });

  function drawPrices(o) {
    sheet = o;
    const sale = o.sale;
    $('p-sale').textContent = sale
      ? 'Each reader pays the seller\'s own split contract, made by the sales factory ' + sale.factory + '. It sends ' + (100 - sale.fee_bps / 100) + '% to the seller and ' + (sale.fee_bps / 100) + '% to INNERNET (' + sale.fee_to + '), split on the chain. Nothing is charged upfront for selling.' +
        (sale.term === undefined || sale.term === null ? ' This factory\'s share is fixed. To be able to change it, set up a factory with adjustable terms below.' : '')
      : 'Selling is off: no payout contract factory is set for this network, or the chain could not be read just now.';
    drawTerms(sale);
    const box = $('p-groups'); box.textContent = '';
    o.groups.forEach(function (g) {
      box.append(el('h3', 'price-h', g.title));
      const wrap = el('div', 'tbl-wrap'), t = el('table', 'adm prices'), head = el('thead'), hr = el('tr');
      ['What', 'Default', 'Price', ''].forEach(function (h) { hr.append(el('th', null, h)); });
      head.append(hr); t.append(head);
      const tb = el('tbody');
      g.items.forEach(function (it) {
        const tr = el('tr'); td(tr, it.label); td(tr, Number(it.default).toString(), 'dim mono');
        const c = el('td'), inp = el('input', 'field price-in'); inp.value = Number(it.price).toString(); inp.inputMode = 'decimal';
        inp.dataset.key = it.key; inp.dataset.was = inp.value; inp.setAttribute('aria-label', it.label + ', price in USDC');
        inp.addEventListener('input', function () { inp.classList.toggle('edited', inp.value !== inp.dataset.was); });
        c.append(inp); tr.append(c);
        const a = el('td');
        if (it.changed) {
          a.append(el('span', 'state listed', 'changed'), ' ');
          const b = el('button', 'btn btn-sm', 'Back to default'); b.type = 'button';
          b.addEventListener('click', function () { savePrices({}, [it.key]); });
          a.append(b);
        }
        tr.append(a); tb.append(tr);
      });
      t.append(tb); wrap.append(t); box.append(wrap);
    });
  }
  async function loadPrices() { drawPrices(await I.api('/api/admin/prices')); }
  async function savePrices(changes, reset) {
    say('p-msg', 'Saving…');
    try {
      const body = { prices: changes, reset: reset || [] };
      const o = await I.api('/api/admin/prices', body);
      drawPrices(o);
      say('p-msg', o.changed.length ? 'Saved: ' + o.changed.length + ' change' + (o.changed.length === 1 ? '' : 's') + '. New quotes use them now.' : 'Nothing changed.');
    } catch (err) { say('p-msg', I.friendly(err), true); }
  }
  $('p-save').addEventListener('click', function () {
    const changes = {};
    document.querySelectorAll('.price-in').forEach(function (i) { if (i.value.trim() !== i.dataset.was) changes[i.dataset.key] = i.value.trim(); });
    if (!Object.keys(changes).length) return say('p-msg', 'Nothing changed.');
    savePrices(changes, []);
  });

  // ---- tabs ----
  let current = 'waiting';
  const LOAD = { waiting: loadSummary, machines: loadMachines, owners: loadOwners, setups: loadSetups, prices: loadPrices, reports: loadReports, accounts: function () { return loadAccounts(); }, ads: loadAds, admins: loadAdmins, audit: loadAudit };
  function tab(name) {
    current = name;
    document.querySelectorAll('[role=tab]').forEach(function (t) { t.setAttribute('aria-selected', String(t.getAttribute('data-tab') === name)); });
    document.querySelectorAll('.tabpanel').forEach(function (p) { p.hidden = p.getAttribute('data-panel') !== name; });
    LOAD[name]().catch(function (err) { say('act-msg', I.friendly(err), true); });
  }
  async function refresh() {
    await loadSummary();
    if (current !== 'waiting') await LOAD[current]();
  }
  async function start() {
    try { await loadSummary(); }
    catch (err) { if (err.status === 401) { await showSignIn(); return; } throw err; }
    $('signin').hidden = true; $('panel').hidden = false; $('logout').hidden = $('add-admin').hidden = false;
    tab(current);
  }

  document.querySelectorAll('[role=tab]').forEach(function (t) { t.addEventListener('click', function () { tab(t.getAttribute('data-tab')); }); });
  let timer = null;
  function debounce(fn) { clearTimeout(timer); timer = setTimeout(fn, 250); }
  $('m-q').addEventListener('input', function () { M.q = this.value; M.page = 1; debounce(loadMachines); });
  $('m-state').addEventListener('change', function () { M.state = this.value; M.page = 1; loadMachines(); });
  $('m-online').addEventListener('change', function () { M.online = this.value; M.page = 1; loadMachines(); });
  $('m-prev').addEventListener('click', function () { M.page--; loadMachines(); });
  $('m-next').addEventListener('click', function () { M.page++; loadMachines(); });
  document.querySelectorAll('[data-sort]').forEach(function (h) {
    h.classList.add('sortable');
    h.addEventListener('click', function () {
      const k = h.getAttribute('data-sort');
      M.dir = M.sort === k && M.dir === 'desc' ? 'asc' : 'desc'; M.sort = k; loadMachines();
    });
  });
  $('m-all').addEventListener('change', function () {
    const on = this.checked;
    document.querySelectorAll('#machines input[type=checkbox]').forEach(function (cb) { cb.checked = on; cb.dispatchEvent(new Event('sync')); });
    I.api('/api/admin/machines?' + qs(M)).then(function (d) { d.rows.forEach(function (r) { on ? selected.add(r.id) : selected.delete(r.id); }); bulkbar(); });
  });
  document.querySelectorAll('[data-bulk]').forEach(function (b) {
    b.addEventListener('click', async function () {
      try { await setState(Array.from(selected), b.getAttribute('data-bulk')); selected.clear(); await refresh(); }
      catch (err) { say('act-msg', I.friendly(err), true); }
    });
  });
  $('o-q').addEventListener('input', function () { O.q = this.value; debounce(loadOwners); });
  $('a-q').addEventListener('input', function () { A.q = this.value; A.page = 1; debounce(loadAudit); });
  $('a-prev').addEventListener('click', function () { A.page--; loadAudit(); });
  $('a-next').addEventListener('click', function () { A.page++; loadAudit(); });
  $('d-close').addEventListener('click', function () { $('drawer').hidden = true; });
  $('check-all').addEventListener('click', async function () {
    try {
      const r = await I.api('/api/admin/check-all', { what: 'update,payout' });
      say('act-msg', r.able + ' of ' + r.machines + ' machines will check within about a minute.' +
        (r.machines > r.able ? ' ' + (r.machines - r.able) + ' run an older provider that cannot be asked; they update themselves within 6 hours.' : ''));
    } catch (err) { say('act-msg', I.friendly(err), true); }
  });
  $('signin-btn').addEventListener('click', signIn);
  $('pw-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    try {
      await I.api('/api/admin/login/password', { user: $('pw-user').value.trim(), password: $('pw-pass').value });
      $('pw-pass').value = '';
      await start();
    } catch (err) { say('signin-msg', I.friendly(err), true); }
  });
  $('logout').addEventListener('click', async function () { await I.api('/api/admin/logout', {}); location.reload(); });
  $('add-admin').addEventListener('click', async function () {
    try {
      const o = await I.api('/api/admin/enroll/options', {});
      await I.api('/api/admin/enroll/verify', { flow: o.flow, credential: await I.create(o.options), name: prompt('Name for this passkey:', 'Admin passkey') || 'Admin passkey' });
      tab('admins');
    } catch (err) { say('act-msg', I.friendly(err), true); }
  });
  start().catch(function (err) { say('act-msg', I.friendly(err), true); });
})();
