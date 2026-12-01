'use strict';
/* ACCT-1 in the browser. The password never leaves this page: PBKDF2 (SHA-256, 600 000 rounds) turns it into a proof,
   which the keeper stores only as a hash, and a key that seals a random vault key. What the account saves is sealed
   with the vault key before upload. The recovery code works the same way with its own two keys. */
(function () {
  const BASE = (function () { const m = location.pathname.match(/^(.*?)\/send(\/|$)/); return m ? m[1] : '/registry'; })();
  const ROUNDS = 600000, REC_ROUNDS = 100000, enc = new TextEncoder();
  const ALPHA = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';           // Crockford base 32: no I, L, O or U to misread
  let me = null, vault = null;                                 // the signed-in account, and its vault key (bytes)

  function b64u(bytes) { let s = ''; bytes.forEach(function (b) { s += String.fromCharCode(b); }); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64u(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const b = atob(s), out = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i); return out; }
  function rand(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  async function api(method, path, body) {
    const h = { 'X-Innernet': '1' };
    if (body) h['Content-Type'] = 'application/json';
    const r = await fetch(BASE + '/acct/api' + path, { method: method, headers: h, body: body ? JSON.stringify(body) : undefined, credentials: 'same-origin', cache: 'no-store' });
    let j = null;
    try { j = await r.json(); } catch (e) { /* not JSON */ }
    if (!r.ok) { const err = new Error((j && j.detail) || 'The server answered ' + r.status + '.'); err.status = r.status; throw err; }
    return j;
  }

  async function stretch(secret, salt, rounds) {
    const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: rounds }, base, 512));
    return { auth: b64u(bits.slice(0, 32)), wrap: await crypto.subtle.importKey('raw', bits.slice(32), 'AES-GCM', false, ['encrypt', 'decrypt']) };
  }
  function fromPassword(password, salt) { return stretch(password.normalize('NFKC'), unb64u(salt), ROUNDS); }
  function cleanCode(code) {
    return String(code).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  }
  function fromCode(code, name) { return stretch(cleanCode(code), enc.encode('innernet-recovery:' + name), REC_ROUNDS); }
  function newCode() {
    const b = rand(20); let bits = 0, n = 0, out = '';
    b.forEach(function (x) { n = (n << 8) | x; bits += 8; while (bits >= 5) { out += ALPHA[(n >> (bits - 5)) & 31]; bits -= 5; } });
    return out.match(/.{4}/g).join('-');
  }
  async function wrap(key, bytes, label) {
    const iv = rand(12), ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: enc.encode(label) }, key, bytes));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return b64u(out);
  }
  async function unwrap(key, b64, label) {
    const raw = unb64u(b64);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: enc.encode(label) }, key, raw.slice(12)));
  }

  /* The vault key stays in this browser between visits, until sign-out. */
  function db() {
    return new Promise(function (ok, bad) {
      const r = indexedDB.open('innernet-account', 1);
      r.onupgradeneeded = function () { r.result.createObjectStore('k'); };
      r.onsuccess = function () { ok(r.result); }; r.onerror = function () { bad(r.error); };
    });
  }
  function kv(mode, fn) {
    return db().then(function (d) { return new Promise(function (ok, bad) { const t = d.transaction('k', mode), q = fn(t.objectStore('k')); t.oncomplete = function () { ok(q && q.result); }; t.onerror = function () { bad(t.error); }; }); });
  }
  async function keep(name, key) { vault = key; await kv('readwrite', function (s) { return s.put({ name: name, key: key }, 'vault'); }); }
  async function forgetKey() { vault = null; await kv('readwrite', function (s) { return s.delete('vault'); }).catch(function () {}); }

  /* New keys for a password, and a new recovery code, for a vault key (made here when there is none yet). */
  async function keysFor(name, password, vaultKey) {
    const salt = b64u(rand(16)), code = newCode(), pw = await fromPassword(password, salt), rc = await fromCode(code, name);
    const v = vaultKey || rand(32);
    return { body: { salt: salt, auth: pw.auth, vault: await wrap(pw.wrap, v, 'vault'), rec_auth: rc.auth, rec_vault: await wrap(rc.wrap, v, 'vault') }, code: code, vault: v };
  }
  /* A temporary password a company gives a member: only the proof is sent; the member makes their vault later. */
  async function tempKeys(password) {
    const salt = b64u(rand(16)), pw = await fromPassword(password, salt);
    return { salt: salt, auth: pw.auth };
  }
  function tempPassword() { return newCode().slice(0, 14); }

  async function name(n) { return api('GET', '/name?name=' + encodeURIComponent(n)); }

  async function signup(n, display, password) {
    const look = await name(n);
    if (look.kind !== 'person') throw new Error('A personal name is 3 to 20 letters, digits or _. A company signs up with its website.');
    if (!look.free) throw new Error('That name is taken.');
    const k = await keysFor(look.name, password);
    const r = await api('POST', '/signup', Object.assign({ name: look.name, display: display }, k.body));
    me = r.me; await keep(me.name, k.vault);
    return { me: me, code: k.code };
  }
  async function claim(domain, display, password) {
    const look = await name(domain);                            // the keeper's own form of the name (no https://, no www.)
    if (look.kind !== 'company') throw new Error('A company signs up with its website, such as example.com.');
    const k = await keysFor(look.name, password);
    const r = await api('POST', '/company/claim', Object.assign({ name: look.name, display: display }, k.body));
    sessionStorage.setItem('innernet-claim', JSON.stringify({ claim: r.claim, name: r.name, vault: b64u(k.vault) }));
    return Object.assign(r, { code: k.code });
  }
  async function verify(claimId) {
    const r = await api('POST', '/company/verify', { claim: claimId });
    me = r.me;
    const saved = JSON.parse(sessionStorage.getItem('innernet-claim') || 'null');
    if (saved && saved.claim === claimId) { await keep(me.name, unb64u(saved.vault)); sessionStorage.removeItem('innernet-claim'); }
    return me;
  }
  async function login(n, password) {
    const look = await name(n);
    const pw = await fromPassword(password, look.salt);
    const r = await api('POST', '/login', { name: look.name, auth: pw.auth });
    me = r.me;
    if (r.must_change) return { me: me, first: true };
    await keep(me.name, await unwrap(pw.wrap, r.vault, 'vault'));
    return { me: me };
  }
  async function first(password) {                            // a member's own password, vault and recovery code
    const k = await keysFor(me.name, password);
    const r = await api('POST', '/first', k.body);
    me = r.me; await keep(me.name, k.vault);
    return { me: me, code: k.code };
  }
  async function recover(n, code, password) {
    const look = await name(n), rc = await fromCode(code, look.name);
    const r = await api('POST', '/recover', { name: look.name, rec_auth: rc.auth });
    const v = await unwrap(rc.wrap, r.rec_vault, 'vault');
    const k = await keysFor(look.name, password, v);
    const done = await api('POST', '/reset', Object.assign({ token: r.token }, k.body));
    me = done.me; await keep(me.name, v);
    return { me: me, code: k.code };
  }
  async function changePassword(oldPassword, password) {
    const look = await name(me.name), old = await fromPassword(oldPassword, look.salt);
    if (!vault) throw new Error('Sign in again on this device first.');
    const salt = b64u(rand(16)), pw = await fromPassword(password, salt);
    await api('POST', '/password', { auth: old.auth, salt: salt, new_auth: pw.auth, vault: await wrap(pw.wrap, vault, 'vault') });
  }
  async function newRecovery(password) {
    const look = await name(me.name), pw = await fromPassword(password, look.salt);
    if (!vault) throw new Error('Sign in again on this device first.');
    const code = newCode(), rc = await fromCode(code, me.name);
    await api('POST', '/recovery', { auth: pw.auth, rec_auth: rc.auth, rec_vault: await wrap(rc.wrap, vault, 'vault') });
    return code;
  }
  async function logout() { await api('POST', '/logout').catch(function () {}); me = null; recv = null; await forgetKey(); }

  /* Saved sends: each record sealed with the vault key, the send id bound in. */
  async function vaultKey() { return crypto.subtle.importKey('raw', vault, 'AES-GCM', false, ['encrypt', 'decrypt']); }
  async function push(recs) {
    if (!me || !vault || !recs.length) return;
    const k = await vaultKey();
    for (let i = 0; i < recs.length; i += 100) {
      const items = [];
      for (const rec of recs.slice(i, i + 100)) items.push({ id: rec.id, blob: await wrap(k, enc.encode(JSON.stringify(rec)), 'item:' + rec.id) });
      await api('POST', '/items', { items: items });
    }
  }
  async function pull() {
    if (!me || !vault) return [];
    const k = await vaultKey(), out = [];
    for (const it of (await api('GET', '/items')).items) {
      try { out.push(JSON.parse(new TextDecoder().decode(await unwrap(k, it.blob, 'item:' + it.id)))); } catch (e) { /* sealed with an earlier vault key */ }
    }
    return out;
  }

  /* The receiving key (ECDH P-256). The public half is published with the account; the private half is kept sealed with
     the vault key, so the keeper holds it and cannot use it. A drop is sealed to it: a fresh key pair for each envelope,
     HKDF-SHA256 over the shared secret (salt: the fresh public key, info: the receiver's name), AES-256-GCM. */
  let recv = null;
  const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
  async function ensureRecv() {
    if (!me || !vault || me.must_change) return null;
    if (recv && recv.name === me.name) return recv.key;
    const k = await vaultKey();
    if (me.recv_pub && me.recv_priv) {
      try {
        const pk = await crypto.subtle.importKey('pkcs8', await unwrap(k, me.recv_priv, 'recv'), ECDH, false, ['deriveBits']);
        recv = { name: me.name, key: pk }; return pk;
      } catch (e) { /* sealed with an earlier vault key (a reset): make a new one */ }
    }
    const pair = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
    const pub = b64u(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
    const priv = await wrap(k, new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)), 'recv');
    await api('POST', '/recv', { pub: pub, priv: priv });
    me.recv_pub = pub; me.recv_priv = priv;
    recv = { name: me.name, key: await crypto.subtle.importKey('pkcs8', await unwrap(k, priv, 'recv'), ECDH, false, ['deriveBits']) };
    return recv.key;
  }
  async function dropKey(priv, pubRaw, salt, to) {
    const other = await crypto.subtle.importKey('raw', pubRaw, ECDH, false, []);
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: other }, priv, 256);
    const base = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: salt, info: enc.encode('INNERNET/DROP-1:' + to) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function sealTo(pubB64, to, obj) {
    const eph = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
    const ephRaw = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    const key = await dropKey(eph.privateKey, unb64u(pubB64), ephRaw, to);
    const iv = rand(12), ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: enc.encode('drop:' + to) }, key, enc.encode(JSON.stringify(obj))));
    const out = new Uint8Array(65 + 12 + ct.length); out.set(ephRaw); out.set(iv, 65); out.set(ct, 77);
    return b64u(out);
  }
  async function openDrop(env) {
    const priv = await ensureRecv();
    if (!priv) throw new Error('Sign in again on this device to open it.');
    const raw = unb64u(env), ephRaw = raw.slice(0, 65);
    const key = await dropKey(priv, ephRaw, ephRaw, me.name);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(65, 77), additionalData: enc.encode('drop:' + me.name) }, key, raw.slice(77));
    return JSON.parse(new TextDecoder().decode(pt));
  }
  async function fingerprint(pubB64) {               // 4 groups of 4: compare it in person when it matters
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', unb64u(pubB64)));
    let bits = 0, n = 0, out = '';
    h.slice(0, 10).forEach(function (x) { n = (n << 8) | x; bits += 8; while (bits >= 5) { out += ALPHA[(n >> (bits - 5)) & 31]; bits -= 5; } });
    return out.match(/.{4}/g).join(' ');
  }

  /* The account's machine key (Ed25519). It is made here from the vault key, so it is the same on every device you sign in
     on, and the keeper never has it. A machine keeps this key when it is added to the account, and applies settings or a
     removal only when this key signed them. */
  function hex(bytes) { return Array.from(bytes, function (b) { return b.toString(16).padStart(2, '0'); }).join(''); }
  async function machineKey() {
    if (!vault) throw new Error('This device does not hold your account key. Sign out and sign in again here to manage machines.');
    const hk = await crypto.subtle.importKey('raw', vault, 'HKDF', false, ['deriveBits']);
    const seed = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('INNERNET machine control v1') }, hk, 256));
    const pk8 = new Uint8Array(48);
    pk8.set([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]); pk8.set(seed, 16);
    let priv;
    try { priv = await crypto.subtle.importKey('pkcs8', pk8, { name: 'Ed25519' }, true, ['sign']); }
    catch (e) { throw new Error('This browser cannot sign for your machines. Use a current Chrome, Edge, Firefox or Safari.'); }
    const pub = hex(unb64u((await crypto.subtle.exportKey('jwk', priv)).x));
    if (me && me.ctl_pub !== pub) { await api('POST', '/ctl', { pub: pub }); me.ctl_pub = pub; }
    return { pub: pub, sign: async function (domain, value) {
      const a = enc.encode(domain), b = enc.encode(canonical(value)), m = new Uint8Array(a.length + b.length);
      m.set(a); m.set(b, a.length);
      return hex(new Uint8Array(await crypto.subtle.sign('Ed25519', priv, m)));
    } };
  }
  /* The JSON every INNERNET signature covers: sorted keys, no spaces, non-ASCII escaped, whole numbers only. */
  function canonical(v) {
    if (v === null) return 'null';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') { if (!Number.isInteger(v)) throw new Error('a signed value has a fraction'); return String(v); }
    if (typeof v === 'string') return JSON.stringify(v).replace(/[\u007f-\uffff]/g, function (c) { return '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'); });
    if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
    return '{' + Object.keys(v).sort().map(function (k) { return canonical(k) + ':' + canonical(v[k]); }).join(',') + '}';
  }

  async function init() {
    try { me = (await api('GET', '/me')).me; } catch (e) { me = null; }
    const saved = await kv('readonly', function (s) { return s.get('vault'); }).catch(function () { return null; });
    if (me && saved && saved.name === me.name) vault = saved.key;
    else if (!me && saved) await forgetKey();
    return me;
  }

  window.InnernetAcct = {
    init: init, api: api, name: name, signup: signup, claim: claim, verify: verify, login: login, first: first, recover: recover,
    changePassword: changePassword, newRecovery: newRecovery, logout: logout, push: push, pull: pull, tempKeys: tempKeys, tempPassword: tempPassword,
    ensureRecv: ensureRecv, sealTo: sealTo, openDrop: openDrop, fingerprint: fingerprint, machineKey: machineKey, canonical: canonical,
    me: function () { return me; }, unlocked: function () { return !!vault; }, setMe: function (m) { me = m; }, cleanCode: cleanCode
  };
})();
