'use strict';
/* The INNERNET machine window: sign in to your account, set the machine up, see how it is doing.
   Every button runs the same thing as the terminal command. */
(function () {
  const $ = function (id) { return document.getElementById(id); };
  let formNet = null, st = null, timer = null, jobSeen = null, lk = null, lkTimer = null, editing = false, formFilled = false;

  async function call(path, body) {
    const r = await fetch(path, body === undefined ? { cache: 'no-store' } : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-App': '1' }, body: JSON.stringify(body) });
    const t = await r.text();
    if (!r.ok) { let m = t.trim() || r.statusText; try { m = JSON.parse(t).error || m; } catch (e) { /* plain text */ } throw new Error(m); }
    return t ? JSON.parse(t) : {};
  }
  function show(v) {
    ['v-start', 'v-job', 'v-home'].forEach(function (id) { $(id).hidden = id !== v; });
    $('acct').hidden = v === 'v-job' || !!(st && st.container);
  }
  function say(id, text, bad) { $(id).textContent = text || ''; $(id).classList.toggle('error', !!bad); }
  function ago(ts) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
    return s < 90 ? s + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago';
  }
  function tile(id, cls, main, sub) { const t = $(id); t.className = 'tile ' + (cls || ''); t.querySelector('strong').textContent = main; t.querySelector('em').textContent = sub || ''; }
  const LABEL = { testing: 'Being checked', listed: 'Listed', paused: 'Paused', leaving: 'Leaving', suspended: 'Suspended', gone: 'Not heard from', removed: 'Removed' };
  const JOBS = { pause: 'Pausing new files', resume: 'Taking new files again', service: 'Running in the background', unservice: 'Stopping the background service', update: 'Checking for updates' };

  // ---- the account: the same sign-in as the rest of the window -----------------------------------
  let me = null;
  async function site(method, path, body) {
    const r = await fetch('/registry/acct/api' + path, { method: method, cache: 'no-store', headers: body === undefined ? { 'x-innernet': '1' } : { 'Content-Type': 'application/json', 'x-innernet': '1' }, body: body === undefined ? undefined : JSON.stringify(body) });
    const t = await r.text(); let d = {}; try { d = t ? JSON.parse(t) : {}; } catch (e) { /* not json */ }
    if (!r.ok) throw new Error((d && (typeof d.detail === 'string' ? d.detail : '')) || r.statusText || 'INNERNET is not reachable');
    return d;
  }
  async function who() {
    try { me = (await site('GET', '/me')).me; } catch (e) { me = undefined; }
    const name = me ? (me.kind === 'person' ? '@' + me.name : me.name) : '';
    $('who').textContent = me ? name : 'Sign in';
    $('nav-team').hidden = !(me && (me.kind === 'company' || me.kind === 'member'));
  }
  function paintLink(v) {
    lk = v;
    const name = me ? (me.kind === 'person' ? '@' + me.name : me.name) : '';
    const when = v.linked_at ? new Date(v.linked_at * 1000).toLocaleDateString() : '';
    const mine = v.linked && me && v.account === name;
    $('ac-h').textContent = v.linked ? 'In ' + v.account : me ? 'Not in your account yet' : 'Not signed in';
    $('ac-sub').textContent = v.linked ? (mine ? 'You see it under My machines' + (when ? ', since ' + when : '') + '.' : 'Signed in here as ' + (name || 'nobody') + '. Sign in as ' + v.account + ' to manage it, or add it to your account.')
      : me ? 'Add it to ' + name + ' to set it up and see it with your other machines.'
      : 'Sign in, or create an account, to set up this machine. It is free.';
    $('ac-signin').hidden = !!me;
    $('ac-link').hidden = !me || !!mine;
    $('ac-link').textContent = me ? 'Add this machine to ' + name : 'Add this machine';
    $('ac-unlink').hidden = !mine;
    say('ac-msg', v.error || '', !!v.error);
    $('setup-fields').disabled = !mine;
    clearTimeout(lkTimer);
    lkTimer = setTimeout(function () { link(); }, 60000);
  }
  async function link(fresh) {
    await who();
    try { paintLink(await call('/api/link' + (fresh ? '?fresh=1' : ''))); }
    catch (e) { say('ac-msg', e.message, true); clearTimeout(lkTimer); lkTimer = setTimeout(link, 15000); }
  }
  $('ac-link').addEventListener('click', async function () {                     // one click: signed in already
    const b = $('ac-link'); b.disabled = true; say('ac-msg', '');
    try {
      const ask = await call('/api/link', { do: 'code' });
      await site('POST', '/machines/link', { code: ask.code });
      paintLink(await call('/api/link', { do: 'cancel' }));       // the request is answered: read the state afresh
    } catch (e) { say('ac-msg', e.message, true); }
    b.disabled = false;
  });
  $('ac-unlink').addEventListener('click', async function () {
    const b = $('ac-unlink');
    if (b.dataset.sure !== '1') { b.dataset.sure = '1'; b.textContent = 'Remove: press again'; setTimeout(function () { b.dataset.sure = ''; b.textContent = 'Remove from account'; }, 4000); return; }
    b.dataset.sure = ''; b.textContent = 'Remove from account'; b.disabled = true;
    try { paintLink(await call('/api/link', { do: 'unlink' })); } catch (e) { say('ac-msg', e.message, true); }
    b.disabled = false;
  });
  $('move-go').addEventListener('click', async function () {
    const b = $('move-go'); b.disabled = true;
    try { await call('/api/mac', { do: 'move' }); $('move').querySelector('span').textContent = 'Moved. INNERNET opens again from Applications…'; b.hidden = true; }
    catch (e) { $('move').querySelector('span').textContent = e.message; b.disabled = false; }
  });

  // ---- setup ------------------------------------------------------------------------------------
  async function fillForm() {
    if (formFilled) return;
    formFilled = true;
    try {
      const d = await call('/api/setup');
      $('f-name').value = d.name || ''; $('f-storage').value = d.storage_gib; $('f-relay').value = d.relay_gib; $('f-wallet').value = d.wallet || ''; $('f-test').checked = d.network === 'base-sepolia';
      const nets = d.networks || [];
      $('f-test').closest('label').hidden = !(nets.indexOf('base') >= 0 && nets.indexOf('base-sepolia') >= 0);
      $('f-test').disabled = false; formNet = nets.length === 1 ? nets[0] : null;
      $('f-free').textContent = d.storage_free_gib ? d.storage_free_gib + ' GB free on this disk.' : 'Encrypted pieces only: you cannot read them, nor can anyone else.';
    } catch (e) { formFilled = false; }
  }
  function showStart() {
    show('v-start');
    $('st-h').textContent = editing ? 'Change what you share' : st && st.unfinished ? 'Finish setting up this machine' : 'Set up this machine';
    $('st-lede').textContent = st && st.unfinished && !editing ? 'Its settings are saved on this computer, but it never reached the network. Check them and press the button.' : 'Share spare storage and bandwidth with INNERNET and get paid in USDC on Base. The machine key stays on this computer.';
    $('f-go').textContent = editing ? 'Save and sign again' : st && st.unfinished ? 'Finish setting up' : 'Set up this machine';
    $('f-back').hidden = !editing;
    fillForm();
  }
  $('setup').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    say('f-msg', '');
    const body = { name: $('f-name').value.trim(), storage_gib: Number($('f-storage').value || 0), relay_gib: Number($('f-relay').value || 0),
      wallet: $('f-wallet').value.trim(), terms: $('f-terms').checked, network: formNet || ($('f-test').checked ? 'base-sepolia' : 'base') };
    if (!/^0x[0-9a-fA-F]{40}$/.test(body.wallet)) return say('f-msg', 'Wallet: 0x followed by 40 letters and digits. Copy it from your wallet app.', true);
    if (!body.terms) return say('f-msg', 'Agree to the provider terms first.', true);
    $('f-go').disabled = true;
    try { jobSeen = null; editing = false; await call('/api/setup', body); refresh(true); }
    catch (e) { say('f-msg', e.message, true); }
    $('f-go').disabled = false;
  });
  $('f-back').addEventListener('click', function () { editing = false; refresh(true); });
  $('do-change').addEventListener('click', function () { editing = true; formFilled = false; showStart(); });

  // ---- a running job ----------------------------------------------------------------------------
  function paintJob(j) {
    show('v-job');
    const setup = j.kind === 'setup';
    $('pay').hidden = !(setup && j.pay_url) || j.done;
    $('log').textContent = (j.lines || []).join('\n');
    $('job-cancel').hidden = j.done; $('job-close').hidden = !j.done;
    const last = ((j.lines || []).slice(-1)[0] || '').trim();
    if (!setup) {
      $('job-h').textContent = JOBS[j.kind] || 'Working';
      $('job-lede').textContent = j.done ? (j.error ? '' : 'Done.') : 'One moment…';
    } else if (j.done) {
      $('job-h').textContent = j.error ? 'Setup stopped' : 'This machine is set up';
      $('job-lede').textContent = j.error ? 'Nothing was lost: press Close and try again.' : 'The network checks it for a while, then lists it. You can close this window: it keeps running in the background.';
    } else if (j.pay_url) {
      $('job-h').textContent = 'One approval in your wallet';
      $('job-lede').textContent = 'Waiting for your payout contract…';
    } else {
      $('job-h').textContent = 'Setting up this machine…';
      $('job-lede').textContent = last.replace(/^\[\d+\/\d+\]\s*/, '') || 'This takes a minute.';
    }
    say('job-msg', j.error || '', !!j.error);
  }

  // ---- how it is doing --------------------------------------------------------------------------
  function paintHome(s) {
    show('v-home');
    const m = s.machine || {}, v = s.status || {};
    $('m-name').textContent = m.name || 'This machine';
    const bits = [];
    if (m.storage_gib) bits.push(m.storage_gib + ' GB of storage');
    if (m.relay_gib) bits.push(m.relay_gib + ' GB of bandwidth a month');
    bits.push(m.network === 'base-sepolia' ? 'test network' : 'paid in USDC on Base');
    $('m-line').textContent = bits.join(' · ');
    const reg = v.registry, state = reg ? reg.state : '';
    tile('t-listing', state === 'listed' ? 'ok' : state ? 'warn' : 'bad', LABEL[state] || (v.registry_error ? 'Unknown' : '…'), reg ? reg.reason : v.registry_error);
    const p = v.presence;
    if (p && p.at && !p.error) tile('t-online', p.reachable ? 'ok' : 'warn', p.reachable ? 'Online' : 'Online, not reachable', 'Last check-in ' + ago(p.at) + (p.path ? ' · ' + p.path : ''));
    else tile('t-online', p && p.error ? 'bad' : 'warn', p && p.error ? 'Problem' : 'No check-in yet', p && p.error ? p.error : 'The background service checks in every minute.');
    tile('t-service', v.service_answering ? 'ok' : 'bad', v.service_answering ? 'Running' : 'Not running', v.service_answering ? 'Starts with the computer' : 'Press "Run in the background"');
    const e = reg && reg.earnings;
    tile('t-earned', '', e ? e.net_30d + ' ' + e.asset : '0', e ? 'after the network fee of ' + e.fee_30d : 'Paid per day of storage checks passed, and per GB relayed');
    $('do-service').hidden = !!v.service_answering;
    $('do-pause').textContent = state === 'paused' || state === 'leaving' ? 'Take new files again' : 'Pause new files';
    $('do-pause').dataset.act = state === 'paused' || state === 'leaving' ? 'resume' : 'pause';
    $('m-id').textContent = (v.provider || '').slice(0, 16) + '…';
  }

  async function refresh(fresh) {
    clearTimeout(timer);
    try {
      st = await call('/api/state' + (fresh ? '?fresh=1' : ''));
      $('ver').textContent = 'v' + st.version;
      const u = st.update;
      $('upd').hidden = !u;
      if (u) {
        $('upd-text').textContent = 'Version ' + u.version + ' is ready.' + (u.how === 'image' ? ' Pull the new image to update.' : '');
        $('upd-go').textContent = 'Update now'; $('upd-go').hidden = u.how === 'image'; $('upd-go').dataset.how = u.how;
      }
      $('move').hidden = !st.move;
      if (st.container) { $('nav').hidden = true; $('who').hidden = true; $('acct').hidden = true; }
      const j = st.job, key = j ? j.started + ':' + j.kind : '';
      if (j && j.done && !j.error && j.kind !== 'setup' && jobSeen !== key + ':done') {
        jobSeen = key + ':done';                               // a quick command: back to the overview, with its last line
        say('home-msg', ((j.lines || []).slice(-1)[0] || 'Done.').trim());
      }
      if (j && (!j.done || (jobSeen !== key + ':done' && jobSeen !== key + ':closed'))) {
        paintJob(j);
        if (j.done) jobSeen = key + ':shown';
      } else if (st.set_up && !editing) paintHome(st);
      else showStart();
      if (!lk) link(true);
      timer = setTimeout(refresh, j && !j.done ? 1500 : 10000);
    } catch (e) {
      timer = setTimeout(refresh, 4000);
    }
  }

  async function run(action) {
    document.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
    try { jobSeen = null; const r = await call('/api/run', { action: action }); if (r.text) say('home-msg', r.text); }
    catch (e) { say(st && st.set_up ? 'home-msg' : 'job-msg', e.message, true); }
    document.querySelectorAll('button').forEach(function (b) { b.disabled = false; });
    refresh(true);
  }

  $('do-service').addEventListener('click', function () { run('service'); });
  $('do-unservice').addEventListener('click', function () { run('unservice'); });
  $('do-update').addEventListener('click', function () { if (st && st.os === 'darwin' && st.flavor === 'app') { call('/api/mac', { do: 'update' }).then(function (r) { say('home-msg', r.text); }).catch(function (e) { say('home-msg', e.message, true); }); } else run('update'); });
  async function update() {
    if (!(st && st.update && st.update.how === 'mac')) return run('update');
    $('upd-go').disabled = true; $('upd-text').textContent = 'Downloading the new version…';
    try { const r = await call('/api/mac', { do: 'update' }); $('upd-text').textContent = r.text; }
    catch (e) { $('upd-text').textContent = e.message; $('upd-go').disabled = false; }
  }
  $('upd-go').addEventListener('click', update);
  $('do-pause').addEventListener('click', function () { run($('do-pause').dataset.act || 'pause'); });
  $('job-cancel').addEventListener('click', function () { call('/api/run', { action: 'cancel' }).then(function () { refresh(true); }); });
  $('job-close').addEventListener('click', function () { if (st && st.job) jobSeen = st.job.started + ':' + st.job.kind + ':closed'; refresh(true); });
  document.querySelectorAll('[data-open]').forEach(function (b) { b.addEventListener('click', function (e) { e.preventDefault(); call('/api/open', { what: b.dataset.open }).catch(function (x) { say(st && st.set_up ? 'home-msg' : 'f-msg', x.message, true); }); }); });
  refresh(true);
})();
