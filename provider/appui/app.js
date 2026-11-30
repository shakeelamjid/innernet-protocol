'use strict';
/* The INNERNET machine window: it shows where this machine stands and runs the same commands as the terminal. */
(function () {
  const $ = function (id) { return document.getElementById(id); };
  let st = null, timer = null, jobSeen = null;

  async function call(path, body) {
    const r = await fetch(path, body === undefined ? { cache: 'no-store' } : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-App': '1' }, body: JSON.stringify(body) });
    const t = await r.text();
    if (!r.ok) throw new Error(t.trim() || r.statusText);
    return t ? JSON.parse(t) : {};
  }
  function show(v) { ['v-start', 'v-job', 'v-home'].forEach(function (id) { $(id).hidden = id !== v; }); }
  function say(id, text, bad) { $(id).textContent = text || ''; $(id).classList.toggle('error', !!bad); }
  function ago(ts) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
    return s < 90 ? s + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago';
  }
  function tile(id, cls, main, sub) { const t = $(id); t.className = 'tile ' + (cls || ''); t.querySelector('strong').textContent = main; t.querySelector('em').textContent = sub || ''; }
  const LABEL = { testing: 'Being checked', listed: 'Listed', paused: 'Paused', leaving: 'Leaving', suspended: 'Suspended', gone: 'Not heard from', removed: 'Removed' };

  function paintJob(j) {
    const connect = j.kind === 'connect' || j.kind === 'again';
    show('v-job');
    $('code-box').hidden = !j.code; $('code').textContent = j.code || '';
    $('claim-row').hidden = !(connect && j.code) || j.done;
    $('reach').hidden = !j.reach || j.done;
    $('log').textContent = (j.lines || []).join('\n');
    $('job-cancel').hidden = j.done; $('job-close').hidden = !j.done;
    const last = (j.lines || []).slice(-1)[0] || '';
    if (!connect) {
      $('job-h').textContent = { pause: 'Pausing new files', resume: 'Taking new files again', service: 'Running in the background', unservice: 'Stopping the background service', dashboard: 'Opening your dashboard', update: 'Checking for updates' }[j.kind] || 'Working';
      $('job-lede').textContent = j.done ? (j.error ? '' : 'Done.') : 'One moment…';
    } else if (j.done) {
      $('job-h').textContent = j.error ? 'Setup stopped' : 'This machine is connected';
      $('job-lede').textContent = j.error ? '' : 'It is checked by the network now, then listed. You can close this window: the background service keeps it running.';
    } else if (j.code) {
      $('job-h').textContent = /Signed in on the website/.test(j.lines.join('\n')) ? 'Signed in. Press Apply on the website' : 'Finish on the website';
      $('job-lede').textContent = 'This window follows along and applies what you choose there.';
    } else {
      $('job-h').textContent = 'Checking this machine…';
      $('job-lede').textContent = last.trim() || 'This takes a few seconds.';
    }
    say('job-msg', j.error || '', !!j.error);
  }

  function paintHome(s) {
    show('v-home');
    const m = s.machine || {}, v = s.status || {};
    $('m-name').textContent = m.name || 'This machine';
    const bits = [];
    if (m.storage_gib) bits.push(m.storage_gib + ' GB of storage');
    if (m.relay_gib) bits.push(m.relay_gib + ' GB of relay a day');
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
    $('m-code').textContent = s.code || '–'; $('m-id').textContent = (v.provider || '').slice(0, 16) + '…';
  }

  async function refresh(fresh) {
    clearTimeout(timer);
    try {
      st = await call('/api/state' + (fresh ? '?fresh=1' : ''));
      $('ver').textContent = 'v' + st.version;
      const u = st.update;
      $('upd').hidden = !u;
      if (u) {
        $('upd-text').textContent = 'Version ' + u.version + ' is ready.' + (u.how === 'image' ? ' Pull the new image to update.' : u.how === 'download' ? ' Download it and replace INNERNET in Applications.' : '');
        $('upd-go').textContent = u.how === 'download' ? 'Download' : 'Update now'; $('upd-go').hidden = u.how === 'image';
      }
      const j = st.job;
      if (j && j.done && !j.error && j.kind !== 'connect' && j.kind !== 'again' && jobSeen !== j.started + ':' + j.kind + ':done') {
        jobSeen = j.started + ':' + j.kind + ':done';            // a quick command: back to the overview, with its last line
        say('home-msg', ((j.lines || []).slice(-1)[0] || 'Done.').trim());
      }
      if (j && (!j.done || jobSeen !== j.started + ':' + j.kind + ':done')) {
        paintJob(j);
        if (j.done) jobSeen = j.started + ':' + j.kind + ':done-shown';
      } else if (st.set_up) paintHome(st);
      else show('v-start');
      timer = setTimeout(refresh, j && !j.done ? 1500 : 10000);
    } catch (e) {
      timer = setTimeout(refresh, 4000);
    }
  }

  async function run(action) {
    document.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
    try { jobSeen = null; await call('/api/run', { action: action }); }
    catch (e) { say(st && st.set_up ? 'home-msg' : 'job-msg', e.message, true); }
    document.querySelectorAll('button').forEach(function (b) { b.disabled = false; });
    refresh(true);
  }

  $('go-connect').addEventListener('click', function () { run('connect'); });
  $('do-again').addEventListener('click', function () { run('again'); });
  $('do-service').addEventListener('click', function () { run('service'); });
  $('do-unservice').addEventListener('click', function () { run('unservice'); });
  $('do-dashboard').addEventListener('click', function () { run('dashboard'); });
  $('do-update').addEventListener('click', function () { run('update'); });
  $('upd-go').addEventListener('click', function () { run('update'); });
  $('do-pause').addEventListener('click', function () { run($('do-pause').dataset.act || 'pause'); });
  $('job-cancel').addEventListener('click', function () { call('/api/run', { action: 'cancel' }).then(function () { refresh(true); }); });
  $('job-close').addEventListener('click', function () { if (st && st.job) jobSeen = st.job.started + ':' + st.job.kind + ':done'; refresh(true); });
  $('open-claim').addEventListener('click', function () { call('/api/open', { what: 'claim' }).catch(function (e) { say('job-msg', e.message, true); }); });
  $('copy-code').addEventListener('click', function () { navigator.clipboard.writeText($('code').textContent).then(function () { $('copy-code').textContent = 'Copied'; }); });
  document.querySelectorAll('[data-key]').forEach(function (b) { b.addEventListener('click', function () { call('/api/key', { k: b.dataset.key }).then(function () { refresh(true); }).catch(function (e) { say('job-msg', e.message, true); }); }); });
  document.querySelectorAll('[data-open]').forEach(function (b) { b.addEventListener('click', function (e) { e.preventDefault(); call('/api/open', { what: b.dataset.open }); }); });
  refresh(true);
})();
