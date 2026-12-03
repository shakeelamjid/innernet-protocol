"""Deterministic SEND-1 races, isolated from the registry's WebAuthn routes."""
import asyncio
import hashlib
import json
import os
import socket
import threading
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from innernet2.registry_service import send
from innernet2.registry_service.config import Settings, USDC
from innernet2.registry_service.store import Store

API = '/registry/send/api'
H = {'X-Innernet': '1'}


class Device:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = send.b64u(self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                                serialization.PublicFormat.UncompressedPoint))

    def sign(self, action, fid):
        ts = int(time.time())
        r, s = decode_dss_signature(self.key.sign(send.signed_message(action, fid, ts), ec.ECDSA(hashes.SHA256())))
        return {'ts': ts, 'sig': send.b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}

    def opening(self, fid, pin='aa' * 32):
        return {'auth': send.b64u(b'A' * 32), 'device_pub': self.pub, 'pin_proof': pin, **self.sign('open', fid)}


class Limit:
    def check(self, *args):
        pass


def setup(tmp_path, monkeypatch, *, machines=None, rpc=None):
    monkeypatch.setenv('INNERNET_SEND_ALL_RULES', '1')
    monkeypatch.setenv('INNERNET_SEND_DISK_RESERVE_GB', '0')
    monkeypatch.setenv('INNERNET_SEND_NETWORK', 'eip155:8453')
    app = FastAPI()
    store = Store(str(tmp_path / 'db.sqlite'))
    settings = Settings(db_path=str(tmp_path / 'db.sqlite'), workers=False,
                        fee_payto={'eip155:8453': '0x' + '11' * 20} if rpc else {},
                        rpc={'eip155:8453': 'mock'} if rpc else {})
    app.state.store = store
    send.register(app, store=store, settings=settings, P='/registry', guard=lambda r: None,
                  client_ip=lambda r: 'test', limiter=Limit(), page=lambda p: p, rpc=rpc,
                  signer=ed25519.Ed25519PrivateKey.generate(), machines=machines)
    return app, TestClient(app), store


def create(client, owner, *, data=None, size=None, **rules):
    fid = os.urandom(16).hex()
    data = data if data is not None else b'A' * (10 + send.TAG)
    size = size or len(data)
    parts = max(1, (size + send.PART + send.TAG - 1) // (send.PART + send.TAG))
    response = client.post(API + '/files', json={'id': fid, 'size': size, 'parts': parts, 'keep': 86400,
        'max_opens': 1, 'forward': False, 'auth_hash': hashlib.sha256(b'A' * 32).hexdigest(), 'pin_tag': 'aa' * 32,
        'owner_pub': owner.pub, 'keeper_share': send.b64u(b'S' * 32), 'preview': send.b64u(b'p'), 'meta': send.b64u(b'm'), **rules})
    assert response.status_code == 200, response.text
    return fid, response.json()['upload'], data


def upload(client, fid, token, data, n=0):
    return client.put(API + f'/files/{fid}/parts/{n}', content=data, headers={'X-Send-Upload': token})


def handler(app, suffix, method):
    return next(r.endpoint for r in app.routes if getattr(r, 'path', None) == API + suffix and method in r.methods)


def delayed_request(payload, entered, release, headers=()):
    async def receive():
        entered.set()
        await release.wait()
        return {'type': 'http.request', 'body': payload, 'more_body': False}
    return Request({'type': 'http', 'method': 'POST', 'path': '/', 'headers': list(headers)}, receive)


def test_single_open_cannot_be_released_twice_after_slow_body(tmp_path, monkeypatch):
    app, client, store = setup(tmp_path, monkeypatch)
    owner, a, b = Device(), Device(), Device()
    fid, token, data = create(client, owner)
    assert upload(client, fid, token, data).json()['live']
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        task = asyncio.create_task(handler(app, '/files/{fid}/open', 'POST')(
            fid, delayed_request(json.dumps(a.opening(fid)).encode(), entered, release)))
        await asyncio.wait_for(entered.wait(), timeout=5)
        try:
            result = await asyncio.to_thread(client.post, API + f'/files/{fid}/open', json=b.opening(fid))
            assert result.status_code == 200, result.text
        finally:
            release.set()
        with pytest.raises(HTTPException) as exc:
            await asyncio.wait_for(task, timeout=5)
        assert exc.value.status_code == 410
    asyncio.run(scenario())
    assert store.one('SELECT opens,state,keeper_share FROM send_files WHERE id=?', (fid,))['opens'] == 1
    assert store.one('SELECT COUNT(*) AS n FROM send_tokens WHERE file=?', (fid,))['n'] == 1


def test_wrong_pin_count_persists_on_rejection(tmp_path, monkeypatch):
    _, client, store = setup(tmp_path, monkeypatch)
    owner, rx = Device(), Device()
    fid, token, data = create(client, owner)
    assert upload(client, fid, token, data).status_code == 200
    for n in range(send.PIN_TRIES):
        r = client.post(API + f'/files/{fid}/open', json=rx.opening(fid, 'bb' * 32))
        assert r.status_code == (410 if n == send.PIN_TRIES - 1 else 403), r.text
    row = store.one('SELECT state,pin_fails,keeper_share FROM send_files WHERE id=?', (fid,))
    assert row['state'] == 'dead' and row['pin_fails'] == send.PIN_TRIES and row['keeper_share'] is None


def test_delayed_part_cannot_overwrite_completed_upload(tmp_path, monkeypatch):
    app, client, store = setup(tmp_path, monkeypatch)
    owner = Device()
    first = b'A' * (send.PART + send.TAG)
    last = b'B' * 26
    fid, token, _ = create(client, owner, size=len(first) + len(last))
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        task = asyncio.create_task(handler(app, '/files/{fid}/parts/{n}', 'PUT')(
            fid, 0, delayed_request(b'X' * len(first), entered, release, [(b'x-send-upload', token.encode())])))
        await asyncio.wait_for(entered.wait(), timeout=5)
        try:
            assert (await asyncio.to_thread(upload, client, fid, token, first)).status_code == 200
            assert (await asyncio.to_thread(upload, client, fid, token, last, 1)).json()['live']
        finally:
            release.set()
        with pytest.raises(HTTPException) as exc:
            await asyncio.wait_for(task, timeout=5)
        assert exc.value.status_code == 409
    asyncio.run(scenario())
    assert (tmp_path / 'send' / (fid + '.bin')).read_bytes() == first + last
    assert store.one('SELECT got,state FROM send_files WHERE id=?', (fid,))['state'] == 'live'


def test_revoke_while_upload_body_is_in_flight(tmp_path, monkeypatch):
    app, client, store = setup(tmp_path, monkeypatch)
    owner = Device()
    fid, token, data = create(client, owner)
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        task = asyncio.create_task(handler(app, '/files/{fid}/parts/{n}', 'PUT')(
            fid, 0, delayed_request(data, entered, release, [(b'x-send-upload', token.encode())])))
        await asyncio.wait_for(entered.wait(), timeout=5)
        try:
            assert (await asyncio.to_thread(client.post, API + f'/files/{fid}/revoke', json=owner.sign('revoke', fid))).status_code == 200
        finally:
            release.set()
        with pytest.raises(HTTPException) as exc:
            await asyncio.wait_for(task, timeout=5)
        assert exc.value.status_code == 409
    asyncio.run(scenario())
    assert not (tmp_path / 'send' / (fid + '.bin')).exists()
    assert store.one('SELECT state FROM send_files WHERE id=?', (fid,))['state'] == 'dead'


class Fleet:
    def __init__(self):
        self.disk = {}
        self.on_put = None
    def candidates(self):
        return [{'id': str(n), 'name': str(n), 'region': str(n), 'uptime': 1, 'load': 0} for n in range(6)]
    def put(self, c, lease, obj, idx, data):
        self.disk[c['id'], lease, obj, idx] = data
        if self.on_put:
            fn, self.on_put = self.on_put, None
            fn()
    def get(self, c, lease, obj, idx):
        return self.disk[c['id'], lease, obj, idx]
    def delete(self, c, lease):
        self.disk = {k: v for k, v in self.disk.items() if k[:2] != (c['id'], lease)}


def test_placement_revoked_mid_transfer_is_cleaned_up(tmp_path, monkeypatch):
    fleet = Fleet()
    app, client, store = setup(tmp_path, monkeypatch, machines=fleet)
    owner = Device()
    fid, token, data = create(client, owner, extras={'spread': 6})
    assert upload(client, fid, token, data).status_code == 200
    fleet.on_put = lambda: app.state.send_kill(fid, 'test revoke')
    app.state.send_place()
    assert not store.q('SELECT * FROM send_shards WHERE file=?', (fid,))
    assert store.one('SELECT state FROM send_files WHERE id=?', (fid,))['state'] == 'dead'
    app.state.send_place()
    assert not fleet.disk


def test_distributed_download_after_normal_placement(tmp_path, monkeypatch):
    fleet = Fleet()
    app, client, store = setup(tmp_path, monkeypatch, machines=fleet)
    owner, reader = Device(), Device()
    fid, token, data = create(client, owner, extras={'spread': 6})
    assert upload(client, fid, token, data).status_code == 200
    app.state.send_place()
    assert not (tmp_path / 'send' / (fid + '.bin')).exists()
    result = client.post(API + f'/files/{fid}/open', json=reader.opening(fid))
    assert result.status_code == 200, result.text
    part = client.get(API + f'/files/{fid}/parts/0', headers={'X-Send-Token': result.json()['token']})
    assert part.status_code == 200 and part.content == data
    assert part.headers['X-Send-From'].startswith('machines:')


@pytest.mark.parametrize("mode", ["auto", "st81"])
def test_send_provider_adapter_uses_native_st81(monkeypatch, mode):
    """Real authenticated ST81 frames through Send's adapter; no HTTP fallback."""
    from innernet2 import stream_v080 as st, irm_client
    monkeypatch.setenv('INNERNET_TRANSPORT', mode)
    server_key, client_key = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(5)
    host, port = listener.getsockname()
    seen, errors = [], []
    data = b'sealed bytes'
    def serve():
        try:
            with listener.accept()[0] as conn:
                session = st.accept(conn, server_key, {client_key.public_key().public_bytes_raw()})
                for expected in ('PUT', 'GET', 'DELETE'):
                    head, body = session.read()
                    assert head['method'] == expected
                    seen.append((head['path'], body))
                    response = data if expected == 'GET' else b'{}'
                    signature = server_key.sign(irm_client.RESPONSE_DOMAIN + response).hex()
                    session.write({'rid': head['rid'], 'status': 200, 'headers': {'x-innernet-signature': signature}}, response)
        except Exception as exc:
            errors.append(exc)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    pid = server_key.public_key().public_bytes_raw().hex()
    candidate = {'id': pid, 'entry': {'id': pid, 'name': 'local test', 'endpoints': [{'host': host, 'port': port}]},
                 'route': {'path': 'direct', 'host': host, 'port': port}}
    adapter = send.network_machines(None, None, '', client_key)
    try:
        adapter.put(candidate, 'lease', 'obj', 0, data)
        assert adapter.get(candidate, 'lease', 'obj', 0) == data
        adapter.delete(candidate, 'lease')
        thread.join(5)
        assert not errors and not thread.is_alive()
        assert len(seen) == 3 and seen[0][1] == data
        assert seen[0][0] == '/sto/v1/leases/lease/objects/obj/chunks/0'
    finally:
        listener.close()
        with irm_client._LOCK:
            for key in list(irm_client._SESSIONS):
                if key[0] == pid:
                    for sess in irm_client._SESSIONS.pop(key):
                        sess.sock.close()


class PaymentChain:
    """A deterministic JSON-RPC transfer receipt, not a live settlement."""
    def __init__(self):
        self.receipts = {}
        self.on_receipt = None

    def payment(self, amount):
        tx = '0x' + os.urandom(32).hex()
        self.receipts[tx] = {'status': '0x1', 'logs': [{'address': USDC['eip155:8453'],
            'transactionHash': tx, 'data': hex(amount), 'topics': [send.TRANSFER_TOPIC,
                '0x' + '0' * 24 + '22' * 20, '0x' + '0' * 24 + '11' * 20]}]}
        return tx

    def __call__(self, url, method, params):
        if method == 'eth_getTransactionReceipt':
            if self.on_receipt:
                fn, self.on_receipt = self.on_receipt, None
                fn()
            return self.receipts.get(params[0])
        if method == 'eth_blockNumber':
            return '0x1000'
        if method == 'eth_getLogs':
            return [log for receipt in self.receipts.values() for log in receipt['logs']]
        raise AssertionError(method)


def test_paid_send_is_not_resurrected_if_revoked_during_rpc(tmp_path, monkeypatch):
    chain = PaymentChain()
    app, client, store = setup(tmp_path, monkeypatch, rpc=chain)
    monkeypatch.delenv('INNERNET_SEND_ALL_RULES')
    owner = Device()
    fid, _, _ = create(client, owner, max_opens=3, keep=30 * send.DAY)
    row = store.one('SELECT state, price FROM send_files WHERE id=?', (fid,))
    assert row['state'] == 'unpaid' and row['price'] > 0
    tx = chain.payment(row['price'])
    chain.on_receipt = lambda: app.state.send_kill(fid, 'revoked while checking payment')
    result = client.post(API + f'/files/{fid}/pay', json={**owner.sign('pay', fid), 'tx': tx})
    assert result.status_code == 410, result.text
    assert store.one('SELECT state FROM send_files WHERE id=?', (fid,))['state'] == 'dead'
    receipt = store.one('SELECT tx, what FROM send_payments WHERE file=?', (fid,))
    assert tuple(receipt) == (tx, 'unapplied')


def test_payment_check_and_expiry_sweep_do_not_double_settle(tmp_path, monkeypatch):
    chain = PaymentChain()
    app, client, store = setup(tmp_path, monkeypatch, rpc=chain)
    monkeypatch.delenv('INNERNET_SEND_ALL_RULES')
    owner = Device()
    fid, _, _ = create(client, owner, max_opens=3, keep=30 * send.DAY)
    row = store.one('SELECT state, price, pay_by FROM send_files WHERE id=?', (fid,))
    assert row['state'] == 'unpaid' and row['price'] > 0
    tx1, tx2 = chain.payment(row['price']), chain.payment(row['price'])
    # The sweep settles the first matching transfer during the HTTP request's RPC lookup.
    chain.on_receipt = lambda: app.state.send_sweep(row['pay_by'] + send.PAY_GRACE + 1)
    result = client.post(API + f'/files/{fid}/pay', json={**owner.sign('pay', fid), 'tx': tx2})
    assert result.status_code == 200 and result.json()['paid'] is True, result.text
    payments = store.q('SELECT tx, what FROM send_payments WHERE file=?', (fid,))
    assert {p['tx']: p['what'] for p in payments} == {tx1: 'send', tx2: 'unapplied'}
    assert store.one("SELECT n FROM send_totals WHERE k='paid'")[0] == 1
    assert store.one('SELECT state FROM send_files WHERE id=?', (fid,))['state'] == 'uploading'


def test_version_replacement_during_placement_does_not_lose_new_file(tmp_path, monkeypatch):
    fleet = Fleet()
    app, client, store = setup(tmp_path, monkeypatch, machines=fleet)
    owner, reader = Device(), Device()
    fid, token, data = create(client, owner, extras={'spread': 6, 'versions': 1}, max_opens=0, forward=True)
    assert upload(client, fid, token, data).status_code == 200
    replacement = b'N' * (send.PART + send.TAG) + b'Z' * 26
    def replace():
        response = client.post(API + f'/files/{fid}/version', json={**owner.sign('version', fid),
            'size': len(replacement), 'parts': 2, 'keeper_share': send.b64u(b'N' * 32), 'meta': send.b64u(b'new')})
        assert response.status_code == 200, response.text
        new_token = response.json()['upload']
        for n, part in enumerate((replacement[:send.PART + send.TAG], replacement[send.PART + send.TAG:])):
            up = client.put(API + f'/files/{fid}/vparts/{n}', content=part, headers={'X-Send-Upload': new_token})
            assert up.status_code == 200, up.text
    fleet.on_put = replace
    app.state.send_place()
    # The obsolete placements must not remove the replacement's local copy.
    row = store.one('SELECT version, local, got, parts FROM send_files WHERE id=?', (fid,))
    assert tuple(row) == (2, 1, 2, 2)
    assert (tmp_path / 'send' / (fid + '.bin')).read_bytes() == replacement
    app.state.send_place()
    assert store.one('SELECT local FROM send_files WHERE id=?', (fid,))['local'] == 0
    opened = client.post(API + f'/files/{fid}/open', json=reader.opening(fid))
    assert opened.status_code == 200, opened.text
    parts = [client.get(API + f'/files/{fid}/parts/{n}', headers={'X-Send-Token': opened.json()['token']}) for n in range(2)]
    assert all(p.status_code == 200 for p in parts)
    assert b''.join(p.content for p in parts) == replacement


def test_stale_expiry_snapshot_cannot_destroy_a_renewed_file(tmp_path, monkeypatch):
    app, client, store = setup(tmp_path, monkeypatch)
    owner = Device()
    fid, token, data = create(client, owner)
    assert upload(client, fid, token, data).status_code == 200
    now = int(time.time())
    store.x('UPDATE send_files SET expires_at=? WHERE id=?', (now - 1, fid))
    query = store.q
    def q(sql, args=()):
        rows = query(sql, args)
        if sql.startswith('SELECT id, state, expires_at, die_at,'):
            store.x('UPDATE send_files SET expires_at=? WHERE id=?', (now + send.DAY, fid))
        return rows
    monkeypatch.setattr(store, 'q', q)
    app.state.send_sweep(now)
    assert store.one('SELECT state FROM send_files WHERE id=?', (fid,))['state'] == 'live'
    assert (tmp_path / 'send' / (fid + '.bin')).read_bytes() == data


def test_checkin_updated_after_sweep_snapshot_is_not_released(tmp_path, monkeypatch):
    app, client, store = setup(tmp_path, monkeypatch)
    owner = Device()
    fid, token, data = create(client, owner)
    assert upload(client, fid, token, data).status_code == 200
    now = int(time.time())
    store.x('UPDATE send_files SET checkin_every=?,checkin_due=? WHERE id=?',
            (send.DAY, now - send.RELEASE_DELAY - 1, fid))
    query = store.q
    def q(sql, args=()):
        rows = query(sql, args)
        if sql.startswith("SELECT id FROM send_files WHERE state='live' AND checkin_every>0"):
            store.x('UPDATE send_files SET checkin_due=? WHERE id=?', (now + send.DAY, fid))
        return rows
    monkeypatch.setattr(store, 'q', q)
    app.state.send_sweep(now)
    assert store.one('SELECT checkin_every FROM send_files WHERE id=?', (fid,))[0] == send.DAY


def test_overlapping_automatic_renewal_sweeps_charge_once(tmp_path, monkeypatch):
    app, client, store = setup(tmp_path, monkeypatch)
    owner = Device()
    fid, token, data = create(client, owner)
    assert upload(client, fid, token, data).status_code == 200
    now = int(time.time())
    store.x('UPDATE send_files SET auto_renew=1,account=1,paid_at=?,expires_at=? WHERE id=?', (now - 100, now + 1, fid))
    entered, release = threading.Event(), threading.Event()
    charges, errors = [], []
    monkeypatch.setattr(app.state.accounts, 'acct_row', lambda aid: {'id': aid, 'status': 'active'})
    def charge(*args):
        charges.append(args)
        entered.set()
        if not release.wait(5):
            raise RuntimeError('test timed out')
    monkeypatch.setattr(app.state.accounts, 'charge', charge)
    def run():
        try:
            app.state.send_sweep(now)
        except Exception as e:
            errors.append(e)
    a = threading.Thread(target=run, daemon=True)
    b = threading.Thread(target=run, daemon=True)
    a.start()
    try:
        assert entered.wait(5)
        b.start()
        b.join(2)
        assert not b.is_alive()
    finally:
        release.set()
        a.join(5)
        if b.ident is not None:
            b.join(5)
    assert not errors and len(charges) == 1
    assert store.one('SELECT expires_at FROM send_files WHERE id=?', (fid,))[0] == now + 1 + 30 * send.DAY
