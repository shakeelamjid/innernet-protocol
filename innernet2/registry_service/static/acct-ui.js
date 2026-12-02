'use strict';
/* The account screens of INNERNET Send: sign in, create (person or company), recovery, balance, your things,
   a company's members and limits, and password and recovery settings. */
(function () {
  const A = window.InnernetAcct, St = window.InnernetSendStore;
  function $(id) { return document.getElementById(id); }
  function el(tag, text, cls) { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
  function say(id, text, bad) { const e = $(id); if (!e) return; e.textContent = text || ''; e.classList.toggle('error', !!bad); }
  function money(s) { const n = Number(s); return (Math.round(n * 100) / 100).toFixed(2); }
  function gb(n) { return n >= 1073741824 ? (n / 1073741824).toFixed(2) + ' GB' : St.size(n); }
  let hooks = { onIn: function () {}, onOut: function () {}, onChange: function () {} }, poll = null, nameTimer = null;

  function setNav() {
    const me = A.me(), b = $('nav-account');
    b.textContent = me ? (me.kind === 'person' ? '@' + me.name : me.name) : 'Sign in';
    b.classList.toggle('on-acct', !!me);
    const up = $('nav-signup'); if (up) up.hidden = !!me;
    const offer = $('acct-offer'); if (offer) offer.hidden = !!me;
    ['nav-home-in', 'nav-machines'].forEach(function (id) { const a = $(id); if (a) a.hidden = !me; });
  }
  let shown = 'home';
  function show(name) {                                 // one part of the signed-in screens: home, machines, balance, activity, people
    shown = name || 'home';
    const box = $('ac-in-view');
    if (box) box.dataset.show = shown === 'activity' ? 'balance' : shown;
    const h = $('bal-hist'); if (h && shown === 'activity') h.open = true;
    const me = A.me();
    $('ac-title').textContent = !me ? 'Your account' : ({ machines: 'Your machines', balance: 'Balance', activity: 'Activity', people: 'People' }[shown] || (me.kind === 'person' ? '@' + me.name : me.name));
    return render();
  }
  function signup(company) {                            // straight to the sign-up form, as a person or a company
    if (A.me()) return;
    only('ac-out'); tab('new');
    const r = document.querySelector('input[name=new-kind][value=' + (company ? 'company' : 'person') + ']');
    if (r) { r.checked = true; r.dispatchEvent(new Event('change', { bubbles: true })); }
    const f = $('new-name'); if (f) setTimeout(function () { f.focus(); }, 50);
  }
  function only(id) {                                   // one panel of the signed-out screens at a time
    ['ac-out', 'ac-code', 'ac-txt', 'ac-first', 'ac-in-view'].forEach(function (x) { $(x).hidden = x !== id; });
  }
  function tab(v) {
    document.querySelector('input[name=ac-tab][value=' + v + ']').checked = true;
    $('ac-in').hidden = v !== 'in'; $('ac-new').hidden = v !== 'new'; $('ac-lost').hidden = v !== 'lost';
  }
  function pwOk(a, b, msg) {
    if ($(a).value.length < 10) { say(msg, 'The password needs at least 10 characters. A few words together are easy to remember and hard to guess.', true); return false; }
    if ($(a).value !== $(b).value) { say(msg, 'The two passwords are not the same.', true); return false; }
    return true;
  }
  function busy(form, on) { form.querySelectorAll('button, input').forEach(function (x) { x.disabled = on; }); }

  /* The recovery code, shown once, then the next step. */
  function showCode(code, then) {
    only('ac-code'); window.scrollTo(0, 0);
    $('code-out').textContent = code; $('code-ok').checked = false; $('code-done').disabled = true;
    $('code-copy').onclick = function () { navigator.clipboard.writeText(code).then(function () { $('code-copy').textContent = 'Copied'; }); };
    $('code-save').onclick = function () {
      const me = A.me(), who = me ? (me.kind === 'person' ? '@' + me.name : me.name) : '';
      St.download('innernet-recovery-code.txt', new Blob(['INNERNET account recovery code\n\nAccount: ' + who + '\nCode: ' + code +
        '\n\nKeep this somewhere safe and away from this device. Anyone with it and your account name can set a new password.\n'], { type: 'text/plain' }));
    };
    $('code-ok').onchange = function () { $('code-done').disabled = !$('code-ok').checked; };
    $('code-done').onclick = function () { then(); };
  }

  /* A company proves its website. */
  function showTxt(c) {
    only('ac-txt');
    $('txt-domain').textContent = c.name; $('txt-host').textContent = c.record.host; $('txt-value').textContent = c.record.value;
    sessionStorage.setItem('innernet-claim-show', JSON.stringify(c));
    $('txt-check').onclick = async function () {
      $('txt-check').disabled = true; say('txt-msg', 'Looking up the record…');
      try {
        await A.verify(c.claim);
        sessionStorage.removeItem('innernet-claim-show');
        if (!A.unlocked()) { say('txt-msg', 'Proven. Sign in once on this device to finish.'); tab('in'); $('in-name').value = c.name; only('ac-out'); return; }
        await signedIn();
      } catch (e) { say('txt-msg', e.message, true); }
      $('txt-check').disabled = false;
    };
  }

  async function signedIn() { setNav(); await hooks.onIn(); await render(); }

  function bindOut() {
    document.querySelectorAll('input[name=ac-tab]').forEach(function (r) { r.addEventListener('change', function () { tab(r.value); }); });
    document.querySelectorAll('input[name=new-kind]').forEach(function (r) {
      r.addEventListener('change', function () {
        const co = r.value === 'company' && r.checked;
        $('new-name-l').textContent = co ? 'Your website' : 'Username';
        $('new-name').placeholder = co ? 'yourcompany.com' : 'asma';
        $('new-display-l').textContent = co ? 'Company name, as others see it' : 'Your name, as others see it';
        $('new-about').textContent = co ? 'Your website is your company’s name here. You prove it by adding one DNS record, then add your people as name@yourcompany.com, pay for them from one balance and set their limits.'
          : 'A name of your own, such as @asma. Your sends follow you to every device.';
        say('new-name-msg', ''); checkName();
      });
    });
    function checkName() {
      clearTimeout(nameTimer);
      const v = $('new-name').value.trim();
      if (!v) return say('new-name-msg', '');
      nameTimer = setTimeout(async function () {
        try {
          const r = await A.name(v), want = document.querySelector('input[name=new-kind]:checked').value;
          if (r.kind !== want) say('new-name-msg', want === 'company' ? 'A company signs up with its website, such as example.com.' : 'A username is 3 to 20 letters, digits or _.', true);
          else say('new-name-msg', r.free ? (want === 'company' ? r.name + ': you will prove it with a DNS record.' : '@' + r.name + ' is free.') : (want === 'company' ? r.name + ' already has an account.' : '@' + r.name + ' is taken.'), !r.free);
        } catch (e) { say('new-name-msg', e.message, true); }
      }, 350);
    }
    $('new-name').addEventListener('input', checkName);

    $('ac-in').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const f = $('ac-in');
      if (!$('in-name').value.trim() || !$('in-pw').value) return say('in-msg', 'Add your name and password.', true);
      busy(f, true); say('in-msg', 'Checking…');
      try {
        const r = await A.login($('in-name').value.trim(), $('in-pw').value);
        $('in-pw').value = '';
        if (r.first) { only('ac-first'); say('in-msg', ''); }
        else { say('in-msg', ''); await signedIn(); }
      } catch (e) { say('in-msg', e.status === 404 ? 'No account has that name.' : e.message, true); }
      busy(f, false);
    });

    $('ac-new').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const f = $('ac-new'), co = document.querySelector('input[name=new-kind]:checked').value === 'company';
      if (!$('new-name').value.trim()) return say('new-msg', co ? 'Add your website.' : 'Choose a username.', true);
      if ($('new-display').value.trim().length < 2) return say('new-msg', 'Add the name others should see.', true);
      if (!pwOk('new-pw', 'new-pw2', 'new-msg')) return;
      if (!$('new-agree').checked) return say('new-msg', 'Tick the box to confirm you understand how recovery works.', true);
      busy(f, true); say('new-msg', 'Making your keys on this device…');
      try {
        if (co) {
          const c = await A.claim($('new-name').value.trim(), $('new-display').value.trim(), $('new-pw').value);
          $('new-pw').value = $('new-pw2').value = '';
          say('new-msg', '');
          showCode(c.code, function () { showTxt(c); });
        } else {
          const r = await A.signup($('new-name').value.trim(), $('new-display').value.trim(), $('new-pw').value);
          $('new-pw').value = $('new-pw2').value = '';
          say('new-msg', '');
          showCode(r.code, signedIn);
        }
      } catch (e) { say('new-msg', e.message, true); }
      busy(f, false);
    });

    $('ac-lost').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const f = $('ac-lost');
      if (!$('lost-name').value.trim() || A.cleanCode($('lost-code').value).length < 32) return say('lost-msg', 'Add your name and the whole recovery code.', true);
      if (!pwOk('lost-pw', 'lost-pw2', 'lost-msg')) return;
      busy(f, true); say('lost-msg', 'Checking the code…');
      try {
        const r = await A.recover($('lost-name').value.trim(), $('lost-code').value, $('lost-pw').value);
        $('lost-pw').value = $('lost-pw2').value = $('lost-code').value = '';
        say('lost-msg', '');
        showCode(r.code, signedIn);
      } catch (e) { say('lost-msg', e.message, true); }
      busy(f, false);
    });

    $('ac-first').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const f = $('ac-first');
      if (!pwOk('first-pw', 'first-pw2', 'first-msg')) return;
      busy(f, true); say('first-msg', 'Making your keys on this device…');
      try {
        const r = await A.first($('first-pw').value);
        $('first-pw').value = $('first-pw2').value = '';
        say('first-msg', '');
        showCode(r.code, signedIn);
      } catch (e) { say('first-msg', e.message, true); }
      busy(f, false);
    });
    document.querySelectorAll('[data-copy]').forEach(function (b) {
      b.addEventListener('click', function () { navigator.clipboard.writeText($(b.dataset.copy).textContent).then(function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); }); });
    });
  }

  // ---- signed in ---------------------------------------------------------------------------------

  async function balance() {
    const me = A.me(), b = await A.api('GET', '/balance');
    $('bal-amount').textContent = money(b.balance) + ' USDC';
    $('bal-own').hidden = b.member;
    $('bal-note').textContent = b.member ? me.company_display + ' pays for your sends from its balance.' :
      'Pays for paid sends and renewals on every device, with no wallet step. It is a prepayment for INNERNET’s fees: it cannot be sent to anyone or used to pay a seller.';
    if (b.member) return;
    const tb = $('bal-ledger'); tb.textContent = '';
    const KIND = { topup: 'Added', send: 'Paid send', renew: 'Renewal', refund: 'Paid back', adjust: 'Correction' };
    $('tile-bal').textContent = money(b.balance) + ' USDC'; $('side-bal-n').textContent = money(b.balance);
    if (!b.ledger.length) { const tr = el('tr'); const td = el('td', 'Nothing yet.', 'dim'); td.colSpan = 3; tr.append(td); tb.append(tr); }
    b.ledger.forEach(function (l) {
      const tr = el('tr');
      tr.append(el('td', St.when(l.ts), 'dim'), el('td', (KIND[l.kind] || l.kind) + (l.member ? ' by ' + l.member : '')), el('td', (l.micro > 0 ? '+' : '') + money(l.usdc), 'mono'));
      tb.append(tr);
    });
    if (b.topups.length && $('bal-pay').hidden) watch(b.topups[0].micro);
  }

  function chips() {
    const box = $('bal-chips'); box.textContent = '';
    box.append(el('span', 'Add', 'dim'));
    ['5', '10', '25', '50'].forEach(function (v) {
      const b = el('button', v + ' USDC', 'btn btn-sm'); b.type = 'button';
      b.addEventListener('click', function () { topup(v); });
      box.append(b);
    });
    const other = el('input', null, 'field field-sm'); other.placeholder = 'Other'; other.inputMode = 'decimal'; other.setAttribute('aria-label', 'Other amount in USDC');
    const go = el('button', 'Add', 'btn btn-sm'); go.type = 'button';
    go.addEventListener('click', function () { if (Number(other.value) >= 1) topup(other.value); else say('bal-msg', 'At least 1 USDC.', true); });
    box.append(other, go);
  }
  async function topup(v) {
    try {
      const r = await A.api('POST', '/topup', { usdc: String(v) });
      showPay(r.pay);
    } catch (e) { $('bal-pay').hidden = false; say('bal-msg', e.message, true); }
  }
  function showPay(p) {
    $('bal-pay').hidden = false;
    $('bal-exact').textContent = p.amount; $('bal-net').textContent = p.network_name; $('bal-to').textContent = p.to;
    St.payWays($('bal-qr'), $('bal-link'), p);
    say('bal-msg', 'Waiting for the payment…');
    watch(p.micro);
  }
  function watch(micro) {
    clearInterval(poll);
    async function look(tx) {
      try {
        const r = await A.api('POST', '/topup/check', tx ? { tx: tx, micro: micro } : { micro: micro });
        if (r.credited) {
          clearInterval(poll); $('bal-pay').hidden = true; say('bal-msg', '');
          const me = (await A.api('GET', '/me')).me; A.setMe(me); hooks.onChange(me);
          await balance();
          say('bal-note', 'Added ' + money(r.credited) + ' USDC.');
        } else if (tx) say('bal-msg', 'That transaction is not a payment of this exact amount to this address yet. Check the amount and the network.', true);
      } catch (e) { if (tx) say('bal-msg', e.message, true); }
    }
    poll = setInterval(function () { if (!document.hidden && !$('ac-bal').closest('[hidden]')) look(); }, 8000);
    $('bal-check').onclick = function () { const t = $('bal-tx').value.trim(); if (!/^0x[0-9a-fA-F]{64}$/.test(t)) return say('bal-msg', 'A transaction hash is 0x and 64 characters.', true); look(t); };
  }

  const GROUP = [['sends', 'Sent'], ['held', 'Held until the right moment'], ['collected', 'Collecting'], ['sales', 'Selling']];
  let thingsRun = 0;
  async function things() {
    const box = $('things'), run = ++thingsRun;
    let list = [];
    try { list = (await A.api('GET', '/sends')).sends; } catch (e) { if (run === thingsRun) box.replaceChildren(el('p', e.message, 'msg error')); return; }
    if (run !== thingsRun) return;                       // a newer render is filling it
    box.textContent = '';
    if (!list.length) { box.append(el('p', 'Nothing yet. Sends you make while signed in appear here.', 'dim')); return; }
    const me = A.me();
    GROUP.forEach(function (g) {
      const mine = list.filter(function (s) { return s.group === g[0]; });
      if (!mine.length) return;
      const sec = el('section', null, 'thing-group');
      sec.append(el('h3', g[1] + ' (' + mine.length + ')'));
      const ul = el('ul', null, 'plain thing-list');
      mine.forEach(function (s) {
        const li = el('li'), live = s.state === 'live';
        const what = s.state === 'dead' ? 'Ended: ' + s.reason : s.state === 'spent' ? 'Opened' : s.state === 'unpaid' ? 'Waiting for payment' : s.state === 'uploading' ? 'Upload not finished' : 'Waiting, until ' + St.when(s.expires_at);
        li.append(el('div', St.when(s.created_at) + ' · ' + St.size(s.size) + (s.by ? ' · by ' + s.by : '') + (s.paid ? ' · paid ' + money(s.paid) + ' USDC' : ''), 'dim'), el('div', what));
        const row = el('div', null, 'row-actions'), msg = el('p', '', 'msg');
        if (live && s.paid) {
          const ren = el('button', 'Renew 30 days, ' + money(s.renew_30) + ' USDC', 'btn btn-sm'); ren.type = 'button';
          ren.addEventListener('click', async function () { ren.disabled = true; try { await A.api('POST', '/sends/' + s.id + '/renew', { days: 30 }); await refreshAll(); } catch (e) { msg.textContent = e.message; ren.disabled = false; } });
          const auto = el('label', null, 'check'), cb = el('input'); cb.type = 'checkbox'; cb.checked = s.auto_renew;
          auto.append(cb, ' Renew by itself from the balance');
          cb.addEventListener('change', async function () { try { await A.api('POST', '/sends/' + s.id + '/auto', { on: cb.checked }); } catch (e) { cb.checked = !cb.checked; msg.textContent = e.message; } });
          row.append(ren, auto);
        }
        if (s.state !== 'dead') {
          const end = el('button', 'End it', 'btn btn-sm btn-danger'); end.type = 'button';
          let armed = false;
          end.addEventListener('click', async function () {
            if (!armed) { armed = true; end.textContent = 'End it for good: click again'; return; }
            end.disabled = true; try { await A.api('POST', '/sends/' + s.id + '/end'); await things(); } catch (e) { msg.textContent = e.message; end.disabled = false; }
          });
          row.append(end);
        }
        li.append(row, msg); ul.append(li);
      });
      sec.append(ul); box.append(sec);
    });
    if (me && me.kind === 'company') box.prepend(el('p', 'Your members’ sends are included, marked with who sent them.', 'note'));
  }

  function limitsText(l) {
    const out = [];
    if (l.usdc_month) out.push(money(l.usdc_month) + ' USDC a month');
    if (l.apps && l.apps.send) out.push(money(l.apps.send) + ' USDC a month on Send');
    if (l.gb_month !== null && l.gb_month !== undefined) out.push(l.gb_month + ' GB a month');
    return out.length ? out.join(', ') : 'No limits';
  }

  async function company() {
    const me = A.me();
    $('ac-company').hidden = me.kind !== 'company'; $('ac-member').hidden = me.kind !== 'member';
    if (me.kind === 'member') {
      const u = me.usage.send;
      $('mem-line').textContent = 'You are ' + me.name + ', a member of ' + me.company_display + ' (' + me.company + (me.verified ? ' ✓ proven' : ', not proven right now') + '). ' + me.company_display + ' pays for your paid sends.';
      $('mem-limits').textContent = 'This month: ' + u.sends + ' sends, ' + gb(u.bytes) + ', ' + money(u.usdc) + ' USDC. Your limits: ' + limitsText(me.limits || {}) + '.';
      return;
    }
    if (me.kind !== 'company') return;
    const d = await A.api('GET', '/company'), c = d.me;
    $('co-dom').textContent = c.name;
    $('co-status').textContent = c.verified ? '✓ ' + c.name + ' is proven by its DNS record. Receivers see the tick on what you and your members send, when you choose to show it.'
      : 'The DNS record was not found at the last check, so the tick is off and members cannot be added. Put the record back, then check.';
    const rec = $('co-record'); rec.textContent = '';
    rec.append(el('dt', 'Record'), el('dd', 'TXT at ' + c.record.host, 'mono'), el('dt', 'Value'), el('dd', c.record.value, 'mono'));
    $('co-recheck').onclick = async function () { try { const r = await A.api('POST', '/company/recheck'); A.setMe(r.me); await company(); } catch (e) { say('co-msg', e.message, true); } };
    const tb = $('co-members'); tb.textContent = '';
    if (!d.members.length) { const tr = el('tr'); const td = el('td', 'No members yet.', 'dim'); td.colSpan = 4; tr.append(td); tb.append(tr); }
    d.members.forEach(function (m) {
      const tr = el('tr'), u = m.usage.send;
      const who = el('td'); who.append(el('div', m.name, 'mono'), el('div', m.display + (m.first_sign_in_done ? '' : ' · has not signed in yet'), 'dim'));
      const use = el('td', u.sends + ' sends, ' + gb(u.bytes) + ', ' + money(u.usdc) + ' USDC');
      const lim = el('td', limitsText(m.limits));
      const act = el('td');
      const bLim = el('button', 'Limits', 'btn btn-sm'), bPw = el('button', 'New temporary password', 'btn btn-sm'), bDel = el('button', 'Remove', 'btn btn-sm btn-danger');
      [bLim, bPw, bDel].forEach(function (b) { b.type = 'button'; act.append(b, ' '); });
      const form = el('div', null, 'inline lim-form'); form.hidden = true;
      const f1 = el('input', null, 'field field-sm'), f2 = el('input', null, 'field field-sm'), f3 = el('input', null, 'field field-sm'), save = el('button', 'Save', 'btn btn-sm btn-light');
      f1.placeholder = 'USDC a month'; f2.placeholder = 'USDC a month on Send'; f3.placeholder = 'GB a month'; save.type = 'button';
      f1.value = m.limits.usdc_month ? money(m.limits.usdc_month) : ''; f2.value = m.limits.apps.send ? money(m.limits.apps.send) : ''; f3.value = m.limits.gb_month !== null && m.limits.gb_month !== undefined ? m.limits.gb_month : '';
      [f1, f2, f3].forEach(function (f) { f.inputMode = 'decimal'; f.setAttribute('aria-label', f.placeholder); });
      form.append(f1, f2, f3, save, el('span', 'Empty means no limit.', 'dim'));
      act.append(form);
      bLim.addEventListener('click', function () { form.hidden = !form.hidden; });
      save.addEventListener('click', async function () {
        try { await A.api('POST', '/company/members/' + m.local + '/limits', { usdc_month: f1.value.trim(), apps: { send: f2.value.trim() }, gb_month: f3.value.trim() }); await company(); }
        catch (e) { say('co-msg', e.message, true); }
      });
      bPw.addEventListener('click', async function () {
        bPw.disabled = true;
        try {
          const pw = A.tempPassword(), k = await A.tempKeys(pw);
          await A.api('POST', '/company/members/' + m.local + '/reset', k);
          say('co-msg', 'Give ' + m.name + ' this temporary password, in person or by phone: ' + pw + '. It is shown only now. They choose their own at the next sign-in; what they saved before cannot be read with it.');
        } catch (e) { say('co-msg', e.message, true); }
        bPw.disabled = false;
      });
      let armed = false;
      bDel.addEventListener('click', async function () {
        if (!armed) { armed = true; bDel.textContent = 'Remove for good: click again'; return; }
        try { await A.api('POST', '/company/members/' + m.local + '/remove'); await company(); say('co-msg', m.name + ' was removed. The name cannot be given to anyone else for a year.'); } catch (e) { say('co-msg', e.message, true); }
      });
      tr.append(who, use, lim, act); tb.append(tr);
    });
    $('co-add').onsubmit = async function (ev) {
      ev.preventDefault();
      const local = $('co-local').value.trim().toLowerCase(), disp = $('co-display').value.trim();
      if (!/^[a-z0-9_]{2,30}$/.test(local)) return say('co-msg', 'A member name is 2 to 30 letters, digits or _.', true);
      if (disp.length < 2) return say('co-msg', 'Add how the member is shown, such as Sales desk or a person’s name.', true);
      try {
        const pw = A.tempPassword(), k = await A.tempKeys(pw);
        await A.api('POST', '/company/members', Object.assign({ local: local, display: disp }, k));
        $('co-local').value = $('co-display').value = '';
        await company();
        say('co-msg', 'Added ' + local + '@' + c.name + '. Give them this temporary password, in person or by phone: ' + pw + '. It is shown only now; they choose their own at the first sign-in.');
      } catch (e) { say('co-msg', e.message, true); }
    };
  }

  function bindIn() {
    chips();
    $('who-out').addEventListener('click', async function () { await A.logout(); clearInterval(poll); await hooks.onOut(); setNav(); render(); });
    document.querySelectorAll('[data-copy]').forEach(function (b) {
      b.addEventListener('click', function () { navigator.clipboard.writeText($(b.dataset.copy).textContent).then(function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); }); });
    });
    $('add-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      const code = $('add-code').value.trim();
      if (!code) return say('mach-msg', 'Type the code the terminal shows, such as ABCD-EFGH.', true);
      try { sessionStorage.setItem('innernet-machine-add', code); } catch (e) { /* private mode */ }
      $('add-code').value = ''; linkCard();
    });
    $('pw-form').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      if (!pwOk('pw-new', 'pw-new2', 'pw-msg')) return;
      say('pw-msg', 'Changing…');
      try { await A.changePassword($('pw-old').value, $('pw-new').value); $('pw-old').value = $('pw-new').value = $('pw-new2').value = ''; say('pw-msg', 'Changed. Other devices are signed out.'); }
      catch (e) { say('pw-msg', e.message, true); }
    });
    $('rc-form').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      say('rc-msg', 'Making a new code…');
      try { const code = await A.newRecovery($('rc-pw').value); $('rc-pw').value = ''; say('rc-msg', ''); showCode(code, render); }
      catch (e) { say('rc-msg', e.message, true); }
    });
  }

  async function refreshAll() {
    try { const me = (await A.api('GET', '/me')).me; A.setMe(me); hooks.onChange(me); } catch (e) { /* stays */ }
    await render();
  }

  async function render() {
    const me = A.me();
    setNav();
    if (!me) {
      const pending = JSON.parse(sessionStorage.getItem('innernet-claim-show') || 'null');
      $('ac-title').textContent = 'Your account';
      if (pending) { showTxt(pending); return; }
      only('ac-out'); return;
    }
    if (me.must_change) { only('ac-first'); return; }
    only('ac-in-view');
    $('ac-title').textContent = me.kind === 'person' ? '@' + me.name : me.name;
    $('ac-lede').textContent = shown !== 'home' ? '' : me.kind === 'company' ? 'Your company account: send, machines, its balance and its people.' : me.kind === 'member' ? 'Your account at ' + me.company_display + '.' : 'Everything INNERNET, in one account.';
    $('ac-title').textContent = ({ machines: 'Your machines', balance: 'Balance', activity: 'Activity', people: 'People' }[shown]) || $('ac-title').textContent;
    $('tile-people').hidden = $('tile-act').hidden = me.kind !== 'company';
    $('tile-team').hidden = me.kind === 'person';
    $('tile-bal-a').hidden = me.kind === 'member';
    $('who-name').textContent = me.display;
    $('who-line').textContent = (me.kind === 'person' ? 'Personal account @' + me.name : me.kind === 'company' ? 'Company account ' + me.name + (me.verified ? ' ✓ proven' : ' (record not found)') : 'Member ' + me.name) + ' · since ' + St.when(me.created).replace(/,[^,]*$/, '');
    $('who-lock').hidden = A.unlocked();
    await Promise.all([linkCard(), machines().catch(function (e) { say('mach-msg', e.message, true); }), balance().catch(function (e) { say('bal-msg', e.message, true); }), company().catch(function (e) { say('co-msg', e.message, true); })]);
  }

  const BASE = location.pathname.replace(/\/send(\/.*)?$/, '');
  function linkCode() { try { return sessionStorage.getItem('innernet-machine-add') || ''; } catch (e) { return ''; } }
  function dropLink() { try { sessionStorage.removeItem('innernet-machine-add'); } catch (e) { /* private mode */ } $('ac-link').hidden = true; }
  function settingsOf(id) { location.href = BASE + '/setup?m=' + id; }
  async function linkCard() {                           // the link the terminal showed, with its code: add that machine here
    const code = linkCode();
    $('ac-link').hidden = !code;
    if (!code) return;
    say('lk-msg', '');
    let v;
    try { v = await A.api('GET', '/machines/add?code=' + encodeURIComponent(code)); }
    catch (e) { $('lk-what').textContent = e.message; $('lk-note').textContent = ''; $('lk-go').hidden = true; $('lk-no').textContent = 'Close'; $('lk-no').onclick = dropLink; return; }
    $('lk-go').hidden = false; $('lk-no').textContent = 'Not now';
    $('lk-what').textContent = v.already ? '"' + v.name + '" is in ' + v.to + '. Continue to choose what it shares.' : 'Add "' + v.name + '"' + (v.os ? ' (' + v.os + (v.host ? ', ' + v.host : '') + ')' : '') + ' to ' + v.to + '?';
    $('lk-note').textContent = v.from_account && !v.already ? 'It moves here from ' + v.from_account + '.' : 'Only add a machine whose terminal you are looking at: the code proves you are at it.';
    $('lk-go').textContent = v.already ? 'Continue' : 'Add this machine';
    $('lk-go').onclick = async function () {
      $('lk-go').disabled = true;
      try { const r = await A.api('POST', '/machines/add', { code: code }); dropLink(); say('mach-msg', '"' + v.name + '" is added. Opening its settings…'); settingsOf(r.machine); }
      catch (e) { say('lk-msg', e.message, true); }
      $('lk-go').disabled = false;
    };
    $('lk-no').onclick = dropLink;
  }

  const STATE = { setup: 'waiting for you to set it up', testing: 'being checked', listed: 'sharing', paused: 'paused', leaving: 'leaving',
    suspended: 'suspended by the registry', gone: 'not heard from', removed: 'removed by the operator' };
  async function removeMachine(m) {
    let control = null;
    if (A.unlocked()) {
      const key = await A.machineKey(), me = A.me(), b = crypto.getRandomValues(new Uint8Array(16));
      const payload = { version: 'REG-1-CONTROL', provider: m.id, action: 'remove', account: me.kind === 'person' ? '@' + me.name : me.name, owner_key: key.pub,
        nonce: Array.from(b, function (x) { return x.toString(16).padStart(2, '0'); }).join(''), issued_at: Math.floor(Date.now() / 1000) };
      control = { payload: payload, signature: await key.sign('INNERnet/REG-1/machine-control\u0000', payload) };
    }
    return A.api('POST', '/machines/' + m.id + '/remove', control ? { control: control } : {});
  }
  function stateCell(m) {                               // a dot: solid white while it shares and is online, a ring otherwise
    const td = el('td'), b = el('span', null, 'sbadge'), d = el('span', null, 'sdot' + (m.state === 'listed' && m.online ? ' on' : m.state === 'setup' || m.state === 'testing' ? ' wait' : ''));
    b.append(d, (m.state === 'setup' ? '' : (m.online ? 'online, ' : 'offline, ')) + (STATE[m.state] || m.state));
    td.append(b); return td;
  }
  async function machines() {
    const d = await A.api('GET', '/machines'), body = $('mach-list');
    body.replaceChildren();
    const live = d.machines.filter(function (m) { return m.state === 'listed'; }).length;
    $('side-mach-n').textContent = d.machines.length ? String(d.machines.length) : '';
    $('tile-mach').textContent = d.machines.length ? d.machines.length + (d.machines.length === 1 ? ' machine' : ' machines') + (live ? ', ' + live + ' sharing' : '') : 'Share a computer, earn USDC';
    if (!d.machines.length) { const tr = el('tr'), td = el('td', 'None yet. Run the command below on a computer to add it.', 'dim'); td.colSpan = 5; tr.append(td); body.append(tr); return; }
    d.machines.forEach(function (m) {
      const name = m.name || m.id.slice(0, 12), tr = el('tr');
      tr.append(el('td', name + (m.region ? ' · ' + m.region : '')),
        stateCell(m),
        el('td', m.uptime_7d == null ? '–' : String(m.uptime_7d)),
        el('td', m.earned_30d + ' USDC'));
      const td = el('td'); td.className = 'acts';
      const set = el('button', m.state === 'setup' ? 'Set up' : 'Settings', 'btn btn-sm' + (m.state === 'setup' ? ' btn-light' : ''));
      set.addEventListener('click', function () { settingsOf(m.id); });
      td.append(set);
      const off = m.state === 'paused' || m.state === 'leaving';
      if (m.state !== 'setup' && m.state !== 'removed') {
        const pz = el('button', off ? 'Resume' : 'Pause', 'btn btn-sm');
        pz.addEventListener('click', async function () {
          pz.disabled = true;
          try { await A.api('POST', '/machines/' + m.id + '/intent', { action: off ? 'resume' : 'pause' }); say('mach-msg', '"' + name + (off ? '" takes new work again.' : '" is paused: it keeps what it holds and takes nothing new.')); await machines(); }
          catch (e) { say('mach-msg', e.message, true); pz.disabled = false; }
        });
        td.append(pz);
      }
      const del = el('button', 'Delete', 'btn btn-sm');
      let armed = null;
      del.addEventListener('click', async function () {
        if (!armed) {                                     // one more click to be sure, no dialog
          del.textContent = 'Delete for good?'; del.classList.add('danger');
          armed = setTimeout(function () { armed = null; del.textContent = 'Delete'; del.classList.remove('danger'); }, 5000);
          return;
        }
        clearTimeout(armed); del.disabled = true;
        try {
          const r = await removeMachine(m);
          say('mach-msg', '"' + name + '" is deleted from your account. ' + (r.machine_told ? 'INNERNET removes itself from the machine (its key, settings and stored pieces) the next time it is online.' : 'This device does not hold your account key, so the machine was not told: run innernet-provider uninstall on it.'));
          await machines();
        } catch (e) { say('mach-msg', e.message, true); del.disabled = false; }
      });
      td.append(del); tr.append(td);
      body.append(tr);
    });
  }

  window.InnernetAcctUI = {
    start: function (h) { hooks = Object.assign(hooks, h || {}); bindOut(); bindIn(); setNav(); },
    render: render, setNav: setNav, signup: signup, show: show,
    things: function () { const me = A.me(); $('ac-things').hidden = !me; if (me) return things(); }
  };
})();
