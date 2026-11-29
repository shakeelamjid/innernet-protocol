'use strict';
// Browser-wallet helpers (EIP-1193). Transactions are signed in the user's wallet; no keys reach the server.
(function () {
  const SEL = { splitOf: '41890891', create: '9ed93318', preview: '13a69df9', release: '19165587', createAt: '4e92569f', publish: '321b6413', balanceOf: '70a08231' };
  const ZERO = '0x0000000000000000000000000000000000000000';
  let prov = null;                       // a phone wallet over WalletConnect, when the owner chose that
  function eth() { return prov || window.ethereum; }
  function pad(addr) { return '0'.repeat(24) + addr.slice(2).toLowerCase(); }
  function word(hex, i) { return '0x' + hex.slice(2 + 64 * i + 24, 2 + 64 * (i + 1)); }
  let chain = 0;                         // the chain the connected wallet was asked to use
  /* Send a transaction from the connected wallet. Phone wallets are given every field (chain, nonce, gas, value),
     because some refuse a request that leaves any of them out. */
  async function send(tx) {
    const t = Object.assign({ value: '0x0' }, tx);
    if (prov) {
      try {
        if (chain) t.chainId = '0x' + chain.toString(16);
        t.nonce = await eth().request({ method: 'eth_getTransactionCount', params: [t.from, 'pending'] });
        const est = BigInt(await eth().request({ method: 'eth_estimateGas', params: [{ from: t.from, to: t.to, data: t.data, value: '0x0' }] }));
        t.gas = '0x' + (est * 13n / 10n + 20000n).toString(16);
      } catch (e) { /* the wallet fills in what it can */ }
    }
    return eth().request({ method: 'eth_sendTransaction', params: [t] });
  }
  const PROXY = '0x4e59b44847b379578588920cA78FbF26c0B4956C';   // the deterministic deployment proxy carried by Base
  /* Deploy a contract and return its address. Through the deployment proxy when the chain has it, so the request has
     a "to" (phone wallets refuse one without); otherwise as a plain creation. The contract must emit an event in its
     constructor: through the proxy its address is read from that event. */
  async function deploy(account, initcode) {
    const code = await eth().request({ method: 'eth_getCode', params: [PROXY, 'latest'] }).catch(function () { return '0x'; });
    if (code && code.length > 4) {
      const salt = Array.from(crypto.getRandomValues(new Uint8Array(32)), function (b) { return b.toString(16).padStart(2, '0'); }).join('');
      const r = await waitReceipt(await send({ from: account, to: PROXY, data: '0x' + salt + initcode.slice(2) }));
      if (!r.logs || !r.logs.length) throw new Error('The deployment did not create the contract. Nothing was changed; try again.');
      return r.logs[0].address;
    }
    const r = await waitReceipt(await eth().request({ method: 'eth_sendTransaction', params: [{ from: account, data: initcode }] }));
    if (!r.contractAddress) throw new Error('The deployment was not confirmed. Check your wallet and try again.');
    return r.contractAddress;
  }
  async function call(to, data) { return eth().request({ method: 'eth_call', params: [{ to: to, data: data }, 'latest'] }); }
  async function waitReceipt(hash) {
    for (let i = 0; i < 120; i++) {
      const r = await eth().request({ method: 'eth_getTransactionReceipt', params: [hash] });
      if (r) { if (r.status !== '0x1') throw new Error('The transaction failed on-chain.'); return r; }
      await new Promise(function (res) { setTimeout(res, 2000); });
    }
    throw new Error('Still waiting for the transaction. Check your wallet, then try again.');
  }
  async function ensureChain(chainId) {
    if (prov) return;                    // the phone wallet was paired for this network
    const want = '0x' + chainId.toString(16);
    if (await eth().request({ method: 'eth_chainId' }) === want) return;
    try {
      await eth().request({ method: 'wallet_switchEthereumChain', params: [{ chainId: want }] });
    } catch (err) {
      if (err && err.code === 4902 && (chainId === 84532 || chainId === 8453)) {
        const main = chainId === 8453;
        await eth().request({ method: 'wallet_addEthereumChain', params: [{ chainId: want, chainName: main ? 'Base' : 'Base Sepolia',
          nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: [main ? 'https://mainnet.base.org' : 'https://sepolia.base.org'],
          blockExplorerUrls: [main ? 'https://basescan.org' : 'https://sepolia.basescan.org'] }] });
      } else { throw err; }
    }
  }
  function loadWC(base) {
    if (window.InnernetWC) return Promise.resolve();
    return new Promise(function (resolve, reject) {
      const s = document.createElement('script');
      s.src = base + '/static/walletconnect.js';
      s.onload = resolve;
      s.onerror = function () { reject(new Error('Could not load the phone wallet module. Reload and try again.')); };
      document.head.append(s);
    });
  }
  // Pair a phone wallet app by QR code (or a link on phones). onUri(uri, svg) shows the code.
  async function connectPhone(base, cfg, net, onUri) {
    if (!cfg.walletconnect) throw new Error('Phone wallets are not switched on yet. Use a browser wallet for now.');
    await loadWC(base);
    const rpcMap = {};
    rpcMap[net.chain_id] = (cfg.rpc || {})[net.caip2] || (net.chain_id === 8453 ? 'https://mainnet.base.org' : 'https://sepolia.base.org');
    prov = await window.InnernetWC.connect({ projectId: cfg.walletconnect.project_id, chainId: net.chain_id, rpcMap: rpcMap, onUri: onUri });
    chain = net.chain_id;
    return (await prov.request({ method: 'eth_accounts' }))[0];
  }
  async function connect(chainId) {
    prov = null;
    if (!eth()) throw new Error('No browser wallet here. Use the wallet app on your phone instead, or install MetaMask, Rabby or Trust Wallet in this browser and reload.');
    const accounts = await eth().request({ method: 'eth_requestAccounts' });
    await ensureChain(chainId);
    chain = chainId;
    return accounts[0];
  }
  async function splitOf(factory, receiver) {
    const a = word(await call(factory, '0x' + SEL.splitOf + pad(receiver)), 0);
    return a === ZERO ? null : a;
  }
  async function findOrCreate(factory, account, receiver, onStatus) {
    let split = await splitOf(factory, receiver);
    if (split) return split;
    onStatus('Confirm in your wallet…');
    const hash = await eth().request({ method: 'eth_sendTransaction', params: [{ from: account, to: factory, data: '0x' + SEL.create + pad(receiver) }] });
    onStatus('Creating your payout contract…');
    await waitReceipt(hash);
    split = await splitOf(factory, receiver);
    if (!split) throw new Error('The contract was not found after creation. Reload and try again.');
    return split;
  }
  function num(n) { return BigInt(n).toString(16).padStart(64, '0'); }
  /* Collect a seller's sales from the contract of the term their job began in: create it if it is not on the chain yet, then release.
     list: [{ to, term }]. Contracts holding nothing are skipped. Returns how many were collected. */
  async function collectTerms(factory, account, receiver, list, token, onStatus) {
    let done = 0;
    for (const x of list) {
      const held = BigInt(await call(token, '0x' + SEL.balanceOf + pad(x.to)));
      if (held === 0n) continue;
      const code = await eth().request({ method: 'eth_getCode', params: [x.to, 'latest'] });
      if (!code || code === '0x') {
        onStatus('Confirm in your wallet: create your sales contract…');
        await waitReceipt(await send({ from: account, to: factory, data: '0x' + SEL.createAt + num(x.term) + pad(receiver) }));
      }
      onStatus('Confirm the collection in your wallet…');
      await waitReceipt(await send({ from: account, to: x.to, data: '0x' + SEL.release + pad(token) }));
      done++;
    }
    return done;
  }
  function friendly(err) {
    if (err && err.code === 4001) return 'You cancelled in the wallet.';
    return (err && (err.message || err.reason)) || 'Something went wrong. Try again.';
  }
  function request(method, params) { return eth().request({ method: method, params: params }); }
  window.InnernetWallet = { SEL: SEL, connect: connect, connectPhone: connectPhone, request: request, ensureChain: ensureChain, splitOf: splitOf, findOrCreate: findOrCreate, collectTerms: collectTerms, num: num, send: send, deploy: deploy,
    waitReceipt: waitReceipt, call: call, pad: pad, friendly: friendly };
})();
