"""INNERNET Send: the general blocks (who adds, who opens, when, what comes back), keeper side."""
import hashlib
import json
import os
import re
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from innernet2.registry_service import chain as chain_mod, send
from innernet2.registry_service.app import create_app
from tests.test_registry_service import FEE_WALLET, ORIGIN, SEPOLIA, FakeChain, settings

FACTORY = "0x" + "fa" * 20
split_for = lambda w: "0x" + hashlib.sha256(("split" + w[2:].lower()).encode()).hexdigest()[:40]   # noqa: E731
from tests.test_send import API, H, Device, PayChain, info, make, open_

h64 = lambda b: hashlib.sha256(b).hexdigest()   # noqa: E731
TAG = "bb" * 32


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("INNERNET_SEND_ALL_RULES", "1")
    a = create_app(settings(tmp_path), rpc=FakeChain(), connect=lambda h, p, t: 3.0)
    a.state.calls = []
    a.state.send_http = lambda url, data=None: (a.state.calls.append((url, data)), a.state.pages.get(url, ""))[1]
    a.state.pages = {}
    return TestClient(a, base_url=ORIGIN), a, tmp_path


def status(client, fid, owner):
    return client.post(API + f"/files/{fid}/status", json=owner.sign("status", fid), headers=H).json()


def checked(signed):
    raw = json.dumps(signed["record"], sort_keys=True, separators=(",", ":")).encode()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(signed["key"])).verify(send.unb64u(signed["sig"]), raw)
    return signed["record"]


def test_named_recipients_and_passing_on_to_the_next_person(app):
    client, a, tmp = app
    owner, d1, d2, d3 = Device(), Device(), Device(), Device()
    now = int(time.time())
    recs = [{"pin_tag": "11" * 32, "wrap": send.b64u(b"w1" * 24)}, {"pin_tag": "22" * 32, "wrap": send.b64u(b"w2" * 24)}]
    fid, _ = make(client, owner, keep=30 * 86400, max_opens=2, recipients=recs)
    assert info(client, fid).json()["named"] == 2
    assert open_(client, fid, d1, pin_tag="aa" * 32).status_code == 403            # the file-level PIN opens nothing
    one = open_(client, fid, d1, pin_tag="11" * 32).json()
    assert one["wrap"] == recs[0]["wrap"] and one["who"] == 0 and one["last"] is False
    assert open_(client, fid, d3, pin_tag="11" * 32).status_code == 403            # that PIN is bound to its first device
    assert open_(client, fid, d2, pin_tag="22" * 32).json()["last"] is True
    assert [e["event"] for e in status(client, fid, owner)["events"]][-2:] == ["opened by recipient 1", "opened by recipient 2"]
    # Succession: the second PIN works only after the first one's time, and only if the first did not claim.
    chain = [{"pin_tag": "11" * 32, "wrap": send.b64u(b"w1" * 24), "until": now + 5 * 86400},
             {"pin_tag": "22" * 32, "wrap": send.b64u(b"w2" * 24), "after": now + 5 * 86400, "unless": 0}]
    f2, _ = make(client, owner, keep=30 * 86400, max_opens=1, recipients=chain, succession=True)
    assert open_(client, f2, d2, pin_tag="22" * 32).status_code == 403 and "not valid yet" in open_(client, f2, d2, pin_tag="22" * 32).text
    a.state.send_store.x("UPDATE send_recipients SET until=? WHERE file=? AND idx=0", (now - 10, f2))
    a.state.send_store.x("UPDATE send_recipients SET after=? WHERE file=? AND idx=1", (now - 10, f2))
    assert "has passed" in open_(client, f2, d1, pin_tag="11" * 32).text
    assert open_(client, f2, d2, pin_tag="22" * 32).json()["who"] == 1
    f3, _ = make(client, owner, keep=30 * 86400, max_opens=2, recipients=[chain[0], {**chain[1], "after": 0}])
    assert open_(client, f3, d1, pin_tag="11" * 32).status_code == 200
    assert "already claimed" in open_(client, f3, d2, pin_tag="22" * 32).text


def test_approvers_release_without_reading_and_a_witness_gets_the_signed_record(app):
    client, a, tmp = app
    owner, rx = Device(), Device()
    toks, wit = [os.urandom(32) for _ in range(3)], os.urandom(32)
    fid, _ = make(client, owner, keep=30 * 86400, approvers={"need": 2, "hashes": [h64(t) for t in toks]}, witness_hash=h64(wit),
                  extras={"record": True, "alarm_url": "https://hooks.example/x"})
    assert "0 of 2" in open_(client, fid, rx).text
    ap = lambda i, **kw: client.post(API + f"/files/{fid}/approve", json={"idx": i, "token": send.b64u(toks[i]), **kw}, headers=H)   # noqa: E731
    assert client.post(API + f"/files/{fid}/approve", json={"idx": 0, "token": send.b64u(toks[1]), "approve": True}, headers=H).status_code == 403
    assert ap(0).json()["have"] == 0 and ap(0, approve=True).json()["have"] == 1
    assert "keeper_share" not in ap(0).json() and open_(client, fid, rx).status_code == 403
    assert ap(2, approve=True).json()["who"] == [True, False, True]
    assert open_(client, fid, rx).status_code == 200
    w = client.post(API + f"/files/{fid}/witness", json={"token": send.b64u(wit)}, headers=H).json()
    assert w["approvals"]["have"] == 2 and "keeper_share" not in w
    rec = checked(w["signed"])
    assert rec["opened"] == 1 and rec["send"] == fid and len(rec["seal_sha256"]) == 64 and rec["sealed_at"] <= rec["issued_at"]
    assert client.post(API + f"/files/{fid}/witness", json={"token": send.b64u(toks[0])}, headers=H).status_code == 403
    assert checked(client.post(API + f"/files/{fid}/record", json={"auth": send.b64u(b"A" * 32)}, headers=H).json())["opened"] == 1
    assert checked(client.post(API + f"/files/{fid}/record", json=owner.sign("record", fid), headers=H).json())["state"] == "spent"
    assert [c[1]["event"] for c in a.state.calls if c[0] == "https://hooks.example/x"] == ["approved by approver 1", "approved by approver 3", "opened"]
    # Never opened: the record says so.
    f2, _ = make(client, owner, control=True)
    client.post(API + f"/files/{f2}/revoke", json=owner.sign("revoke", f2), headers=H)
    never = checked(client.post(API + f"/files/{f2}/record", json=owner.sign("record", f2), headers=H).json())
    assert never["opened"] == 0 and never["state"] == "dead" and never["reason"] == "taken back by the sender"
    assert client.post(API + f"/files/{f2}/record", json={"auth": send.b64u(b"A" * 32)}, headers=H).status_code == 403


def test_duress_pin_recovery_code_link_name_origin_and_display_rules(app):
    client, a, tmp = app
    owner, rx, new = Device(), Device(), Device()
    code = os.urandom(32)
    fid = os.urandom(16).hex()
    body = {"id": fid, "size": 100 + send.TAG, "parts": 1, "keep": 30 * 86400, "max_opens": 3, "auth_hash": h64(b"A" * 32), "pin_tag": "aa" * 32,
            "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"),
            "summary": send.b64u(b"sealed summary"), "recover_hash": h64(code),
            "duress": {"pin_tag": TAG, "share": send.b64u(b"D" * 32), "meta": send.b64u(b"dm"), "size": 40},
            "extras": {"recovery": True, "view_only": True, "view_secs": 120, "card": "gift", "name": "acme-tender", "origin": "example.com",
                       "alarm_url": "https://hooks.example/y", "qr": True}}
    r = client.post(API + "/files", json=body, headers=H)
    assert r.status_code == 200, r.text
    up = {**H, "X-Send-Upload": r.json()["upload"]}
    assert client.put(API + f"/files/{fid}/decoy", content=b"x" * 39, headers=up).status_code == 422
    assert client.put(API + f"/files/{fid}/decoy", content=b"decoy" * 8, headers=up).status_code == 200
    assert client.put(API + f"/files/{fid}/parts/0", content=b"r" * (100 + send.TAG), headers=up).json()["live"]
    i = info(client, fid).json()
    assert i["extras"] == {"view_only": 1, "view_secs": 120, "card": "gift", "qr": 1, "name": "acme-tender"} and i["summary"] == body["summary"]
    assert i["origin"] is None and i["origin_pending"] == "example.com"
    assert client.get(API + "/names/acme-tender").json() == {"id": fid} and client.get(API + "/names/none").status_code == 404
    assert client.post(API + "/files", json={**body, "id": os.urandom(16).hex()}, headers=H).status_code == 409       # the name is taken
    # The duress PIN looks like an opening, gives the decoy, and tells the sender.
    d = open_(client, fid, rx, pin_tag=TAG).json()
    assert d["keeper_share"] == send.b64u(b"D" * 32) and d["meta"] == send.b64u(b"dm") and d["parts"] == 1 and set(d) == set(open_(client, fid, rx).json()) - {"wrap", "who"}
    assert client.get(API + f"/files/{fid}/parts/0", headers={"X-Send-Token": d["token"]}).content == b"decoy" * 8
    st = status(client, fid, owner)
    assert "duress PIN used" in [e["event"] for e in st["events"]] and ("https://hooks.example/y", "duress PIN used") in [(c[0], c[1]["event"]) for c in a.state.calls]
    # Origin: the domain must publish the sender's device key.
    assert client.post(API + f"/files/{fid}/origin", json=owner.sign("origin", fid), headers=H).status_code == 422
    a.state.pages["https://example.com/.well-known/innernet-send.txt"] = "keys:\n" + owner.pub + "\n"
    assert client.post(API + f"/files/{fid}/origin", json=owner.sign("origin", fid), headers=H).json() == {"origin": "example.com"}
    assert info(client, fid).json()["origin"] == "example.com"
    # Recovery: control moves to another device with the code.
    move = lambda c, dev: client.post(API + f"/files/{fid}/recover", json={"code": send.b64u(c), "owner_pub": dev.pub, **dev.sign("recover", fid)}, headers=H)   # noqa: E731
    assert move(os.urandom(32), new).status_code == 403 and move(code, new).status_code == 200
    assert client.post(API + f"/files/{fid}/status", json=owner.sign("status", fid), headers=H).status_code == 403
    assert status(client, fid, new)["state"] == "live"


def test_others_add_and_replace_until_it_opens_then_all_open_together(app):
    client, a, tmp = app
    owner, b1, b2, b3 = Device(), Device(), Device(), Device()
    now = int(time.time())
    fid, _ = make(client, owner, keep=30 * 86400, max_opens=0, forward=True, open_after=now + 3 * 86400,
                  collect={"audience": "all", "seats": 2, "form": send.b64u(b"form")})
    assert open_(client, fid, b1).status_code == 200                                # the documents themselves open at once
    put = lambda dev, data, f=fid: client.put(API + f"/files/{f}/adds", content=data, headers={   # noqa: E731
        **H, "X-Send-Auth": send.b64u(b"A" * 32), "X-Send-Device": dev.pub, "X-Send-Ts": str(dev.sign("add", f)["ts"]), "X-Send-Sig": dev.sign("add", f)["sig"]})
    lst = lambda dev=None, f=fid, **kw: client.post(API + f"/files/{f}/adds/list", json={"auth": send.b64u(b"A" * 32), "device_pub": dev.pub if dev else "", **kw}, headers=H).json()   # noqa: E731
    r1 = checked(put(b1, b"bid one, sealed....").json())
    assert r1["entry"] == 1 and r1["changes"] == 0 and r1["sha256"] == h64(b"bid one, sealed....")
    assert checked(put(b1, b"bid one, changed...").json())["changes"] == 1      # replaced, not added
    assert put(b2, b"bid two, sealed....").status_code == 200 and put(b3, b"bid three, sealed..").status_code == 409   # two places
    before = lst(b1)
    assert before["count"] == 2 and before["revealed"] is False and before["entries"] is None and before["mine"]["changes"] == 1
    get = lambda n, body: client.post(API + f"/files/{fid}/adds/{n}", json=body, headers=H)   # noqa: E731
    assert get(1, {"auth": send.b64u(b"A" * 32)}).status_code == 403 and get(1, owner.sign("adds", fid)).status_code == 403   # not even the sender
    a.state.send_store.x("UPDATE send_files SET open_after=? WHERE id=?", (now - 5, fid))
    assert put(b1, b"too late, sealed...").status_code == 403                     # closed at the opening time
    after = lst()
    assert after["revealed"] and [e["changes"] for e in after["entries"]] == [1, 0]
    assert get(1, {"auth": send.b64u(b"A" * 32)}).content == b"bid one, changed..." and get(2, {"auth": send.b64u(b"A" * 32)}).content == b"bid two, sealed...."
    # An inbox: only the sender reads, at any time.
    f2, _ = make(client, owner, keep=30 * 86400, max_opens=0, forward=True, collect={"audience": "owner", "seats": 5, "pub": send.b64u(b"\x04" + b"k" * 64)})
    assert put(b1, b"a client's document", f2).status_code == 200
    assert lst(b2, f2)["entries"] is None and lst(b2, f2)["pub"] == send.b64u(b"\x04" + b"k" * 64)
    mine = client.post(API + f"/files/{f2}/adds/list", json=owner.sign("adds", f2), headers=H).json()
    assert mine["may_read"] and client.post(API + f"/files/{f2}/adds/1", json=owner.sign("adds", f2), headers=H).content == b"a client's document"
    # A swap: it opens to both only when both have added.
    f3, _ = make(client, owner, keep=30 * 86400, max_opens=0, forward=True, collect={"audience": "all", "seats": 2, "reveal_count": 2})
    put(b1, b"my half of the swap", f3)
    assert lst(b1, f3)["revealed"] is False
    put(b2, b"the other half.....", f3)
    assert lst(b1, f3)["revealed"] is True and len(lst(b1, f3)["entries"]) == 2


def test_payment_as_a_lock_new_versions_and_the_hand_on_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("INNERNET_SEND_ALL_RULES", "1")
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    chain = PayChain()
    a = create_app(settings(tmp_path, split_factory={SEPOLIA: FACTORY}), rpc=chain, connect=lambda h, p, t: 3.0)
    client = TestClient(a, base_url=ORIGIN)
    owner, r1, r2 = Device(), Device(), Device()
    wallet = "0x" + "5e" * 20
    seller = split_for(wallet)
    fid, _ = make(client, owner, keep=30 * 86400, max_opens=0, forward=True, pay={"mode": "each", "price": "2", "to": wallet, "buyers": 1},
                  extras={"versions": 1, "chain": True})
    assert open_(client, fid, r1).status_code == 402
    who = lambda dev: {"auth": send.b64u(b"A" * 32), "device_pub": dev.pub, **dev.sign("buy", fid)}   # noqa: E731
    q = client.post(API + f"/files/{fid}/buy", json=who(r1), headers=H).json()
    assert 2_000_000 < q["micro"] < 2_001_000 and q["to"] == seller and q["fee_bps"] == 250
    assert client.post(API + f"/files/{fid}/buy/check", json=who(r1), headers=H).json()["access"] is False
    chain.pay(FEE_WALLET, q["micro"], 990)                              # paid to the wrong address: not counted
    chain.pay(wallet, q["micro"], 991)                                  # paid around the split, to the raw wallet: not counted either
    assert client.post(API + f"/files/{fid}/buy/check", json=who(r1), headers=H).json()["access"] is False
    chain.pay(seller, q["micro"], 995)
    done = client.post(API + f"/files/{fid}/buy/check", json=who(r1), headers=H).json()
    assert done["access"] is True and done["sold"] == 1 and done["raised"] == send.usdc(q["micro"])
    assert client.post(API + f"/files/{fid}/info", json={"auth": send.b64u(b"A" * 32), "device_pub": r1.pub}, headers=H).json()["access"] is True
    assert client.post(API + f"/files/{fid}/buy", json=who(r2), headers=H).status_code == 409        # sold out
    rel = open_(client, fid, r1).json()
    assert open_(client, fid, r2).status_code == 402
    # Hand-on: whoever opened it can seal it on, and the chain is kept.
    child = os.urandom(16).hex()
    body = {"id": child, "size": 30 + send.TAG, "parts": 1, "keep": 86400, "auth_hash": hashlib.sha256(b"C" * 32).hexdigest(), "pin_tag": "aa" * 32,
            "owner_pub": r1.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), "parent": fid}
    assert client.post(API + "/files", json={**body, "parent_token": send.b64u(os.urandom(32))}, headers=H).status_code == 403
    made = client.post(API + "/files", json={**body, "parent_token": rel["token"]}, headers=H)
    assert made.status_code == 200
    client.put(API + f"/files/{child}/parts/0", content=b"c" * (30 + send.TAG), headers={**H, "X-Send-Upload": made.json()["upload"]})
    assert [c["id"] for c in info(client, child, auth=b"C" * 32).json()["chain"]] == [fid[:8]]
    # A new version on the same link: new keeper part, new sealed bytes.
    v = client.post(API + f"/files/{fid}/version", json={**owner.sign("version", fid), "size": 26, "parts": 1,
                                                        "keeper_share": send.b64u(b"N" * 32), "meta": send.b64u(b"m2")}, headers=H).json()
    assert client.put(API + f"/files/{fid}/vparts/0", content=b"v" * 26, headers={**H, "X-Send-Upload": v["upload"]}).json()["version"] == 2
    again = open_(client, fid, r1).json()
    assert again["keeper_share"] == send.b64u(b"N" * 32) and again["size"] == 26
    assert client.get(API + f"/files/{fid}/parts/0", headers={"X-Send-Token": again["token"]}).content == b"v" * 26
    assert client.post(API + f"/files/{fid}/version", json={**owner.sign("version", fid), "size": 26, "parts": 1,
                                                            "keeper_share": send.b64u(b"N" * 32), "meta": send.b64u(b"m2")}, headers=H).status_code == 402
    # A crowd lock opens for everyone once the target is reached.
    f2, _ = make(client, owner, keep=30 * 86400, max_opens=0, forward=True, pay={"mode": "crowd", "price": "1", "target": "3", "to": wallet, "buyers": 10})
    who2 = lambda dev: {"auth": send.b64u(b"A" * 32), "device_pub": dev.pub, **dev.sign("buy", f2)}   # noqa: E731
    for dev, amt in ((r1, "1"), (r2, "2.5")):
        q2 = client.post(API + f"/files/{f2}/buy", json={**who2(dev), "amount": amt}, headers=H).json()
        chain.pay(seller, q2["micro"], 996)
        state = client.post(API + f"/files/{f2}/buy/check", json=who2(dev), headers=H).json()
    assert state["access"] is True and open_(client, f2, owner).status_code == 200      # open to all, payer or not


def test_every_block_has_a_price(tmp_path, monkeypatch):
    monkeypatch.delenv("INNERNET_SEND_ALL_RULES", raising=False)
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    client = TestClient(create_app(settings(tmp_path, split_factory={SEPOLIA: FACTORY}), rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    q = client.post(API + "/quote", headers=H, json={
        "plain": 100, "keep": 30 * 86400, "recipients": 3, "succession": True, "approvers": {"count": 3, "need": 2}, "duress": True,
        "summary": "x", "collect": {"seats": 4}, "pay": {"mode": "each", "price": "10", "to": "0x" + "5e" * 20, "buyers": 20},
        "extras": {"view_only": 1, "view_secs": 60, "presence": 1, "card": "gift", "alarm_url": "https://x.example/h", "record": 1, "witness": 1,
                   "origin": "example.com", "name": "my-name", "chain": 1, "qr": 1, "recovery": 1, "versions": 2, "spread": 8}}).json()
    got = {l["label"]: l["usdc"] for l in q["lines"]}
    assert got == {"Advanced send: several people, approvals, collecting or proof": "5.000000"} and q["micro"] == 5_000_000   # everything at once is still one price
    assert len(q["uses"]) == 18 and "Spread on 8 machines (any 4 rebuild it)" in q["uses"] and "Payment before opening" not in q["uses"]   # a price costs nothing upfront
    one = lambda **kw: client.post(API + "/quote", headers=H, json={"plain": 100, "keep": 30 * 86400, **kw}).json()["micro"]   # noqa: E731
    assert one() == 1_000_000 and one(recipients=3) == 1_000_000 and one(extras={"qr": 1, "view_only": 1}) == 1_000_000      # Standard
    assert one(pay={"mode": "each", "price": "10", "to": "0x" + "5e" * 20, "buyers": 2}) == 0                                 # selling: nothing upfront for 30 days
    assert one(holders=3, need=2) == 5_000_000 and one(collect={"seats": 2}) == 5_000_000 and one(extras={"record": 1}) == 5_000_000   # Advanced
    assert client.post(API + "/quote", headers=H, json={"plain": 100}).json()["micro"] == 0                                   # Free


def test_the_sender_key_controls_a_send_from_any_device(app):
    client, a, tmp = app
    owner, rx = Device(), Device()
    code, now = os.urandom(32), int(time.time())
    key = {"code": send.b64u(code)}                           # what a device that only has the sender key sends
    fid, _ = make(client, owner, keep=30 * 86400, max_opens=5, open_after=now + 86400, open_until=now + 10 * 86400, recover_hash=h64(code))
    post = lambda path, **kw: client.post(API + f"/files/{fid}/{path}", json={**key, **kw}, headers=H)   # noqa: E731
    assert client.post(API + f"/files/{fid}/status", json={"code": send.b64u(os.urandom(32))}, headers=H).status_code == 403
    st = post("status").json()
    assert st["state"] == "live" and st["has_key"] and st["paused"] is False
    # The sender's own pack, sealed by them, readable only with the sender key.
    assert post("pack").status_code == 404 and post("pack", pack=send.b64u(b"sealed pack")).status_code == 200
    assert post("pack").json()["pack"] == send.b64u(b"sealed pack")
    assert client.post(API + f"/files/{fid}/pack", json=rx.sign("pack", fid), headers=H).status_code == 403
    # Check in, change the rules while it is waiting, pause and resume, then delete.
    ed = post("edit", open_after=now + 2 * 86400, open_until=now + 5 * 86400, max_opens=2).json()
    assert ed["open_after"] == now + 2 * 86400 and ed["open_until"] == now + 5 * 86400 and ed["max_opens"] == 2
    assert post("edit", checkin_days=14).status_code == 402
    assert post("edit", max_opens=3).status_code == 422 and post("edit", open_after=now - 5).status_code == 422 and post("edit").status_code == 422
    assert post("edit", open_after=0, preview=send.b64u(b"new line")).json()["open_after"] == 0
    assert post("edit", open_after=now + 86400).status_code == 402          # once dropped, it is not part of the send any more
    assert post("pause", on=True).json() == {"paused": True}
    assert "paused" in open_(client, fid, rx).text and info(client, fid).json()["paused"] is True
    assert post("pause", on=False).json() == {"paused": False} and open_(client, fid, rx).status_code == 200
    assert post("revoke").json()["state"] == "dead"
    assert [e["event"] for e in post("status").json()["events"]][-1] == "ended: taken back by the sender"
    f2, _ = make(client, owner)                                              # every send can be taken back, free
    assert client.post(API + f"/files/{f2}/revoke", json=owner.sign("revoke", f2), headers=H).json()["state"] == "dead"
    f3, _ = make(client, owner, keep=30 * 86400, checkin_days=7, recover_hash=h64(code))
    assert client.post(API + f"/files/{f3}/checkin", json=key, headers=H).json()["checkin_due"] >= now + 7 * 86400 - 5
    assert client.post(API + f"/files/{f3}/edit", json={**key, "checkin_days": 14}, headers=H).json()["checkin_every"] == 14 * 86400


def test_only_a_device_the_sender_approved_can_open_it(app):
    client, a, tmp = app
    owner, right, wrong = Device(), Device(), Device()
    fid, _ = make(client, owner, keep=30 * 86400, max_opens=3, forward=True, extras={"device": True})
    ask = lambda dev, name: client.post(API + f"/files/{fid}/claim", headers=H, json={   # noqa: E731
        "auth": send.b64u(b"A" * 32), "device_pub": dev.pub, "name": name, **dev.sign("claim", fid)})
    assert "must approve this device first" in open_(client, fid, right).text          # link and PIN alone open nothing
    c1, c2 = ask(right, "Bilal").json(), ask(wrong, "Someone else").json()
    assert re.fullmatch(r"\d{4}", c1["code"]) and c1["approved"] is False and ask(right, "x").json()["code"] == c1["code"]
    seen = status(client, fid, owner)["claims"]
    assert sorted((c["name"], c["code"], c["approved"]) for c in seen) == [("Bilal", c1["code"], 0), ("Someone else", c2["code"], 0)]
    decide = lambda dev, ok, who=owner: client.post(API + f"/files/{fid}/claims", json={**who.sign("claims", fid), "device": dev.pub, "ok": ok}, headers=H)   # noqa: E731
    assert decide(right, True, who=wrong).status_code == 403                           # only the sender decides
    assert decide(right, True).status_code == 200 and decide(wrong, False).status_code == 200
    assert client.post(API + f"/files/{fid}/info", json={"auth": send.b64u(b"A" * 32), "device_pub": right.pub}, headers=H).json()["claim"]["approved"] is True
    assert open_(client, fid, right).status_code == 200 and open_(client, fid, wrong).status_code == 403


class FakeMachines:
    """Machines of the network, in memory: each holds chunks per (lease, object, index)."""
    def __init__(self, names):
        self.online = {n: True for n in names}
        self.disk = {n: {} for n in names}

    def candidates(self):
        return [{"id": n, "name": n, "region": "r" + str(i % 3), "uptime": 1.0 - i / 100, "load": 0}
                for i, n in enumerate(self.online) if self.online[n]]

    def put(self, c, lease, obj, idx, data):
        self.disk[c["id"]][(lease, obj, idx)] = bytes(data)

    def get(self, c, lease, obj, idx):
        return self.disk[c["id"]][(lease, obj, idx)]

    def delete(self, c, lease):
        self.disk[c["id"]] = {k: v for k, v in self.disk[c["id"]].items() if k[0] != lease}


def test_spread_moves_shards_onto_machines_as_they_come_and_any_four_rebuild_it(tmp_path, monkeypatch):
    monkeypatch.setenv("INNERNET_SEND_ALL_RULES", "1")
    from innernet2.registry_service import send as send_mod
    fleet = FakeMachines(["m%d" % i for i in range(8)])
    for n in fleet.online:
        fleet.online[n] = False                                # no machines at first
    real = send_mod.register
    monkeypatch.setattr(send_mod, "register", lambda *a, **kw: real(*a, **{**kw, "machines": fleet}))
    a = create_app(settings(tmp_path), rpc=FakeChain(), connect=lambda h, p, t: 3.0)
    client = TestClient(a, base_url=ORIGIN)
    owner, rx = Device(), Device()
    data = os.urandom(2 * send.PART + 12345)                      # three sealed parts
    parts = 3
    fid = os.urandom(16).hex()
    body = {"id": fid, "size": len(data), "parts": parts, "keep": 30 * 86400, "max_opens": 0, "forward": True,
            "auth_hash": h64(b"A" * 32), "pin_tag": "aa" * 32, "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32),
            "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), "extras": {"spread": 6}}
    r = client.post(API + "/files", json={**body, "size": len(data) + parts * send.TAG}, headers=H).json()
    sealed = data + os.urandom(parts * send.TAG)
    for n in range(parts):
        client.put(API + f"/files/{fid}/parts/{n}", content=sealed[n * (send.PART + send.TAG):(n + 1) * (send.PART + send.TAG)],
                   headers={**H, "X-Send-Upload": r["upload"]})
    a.state.send_place()                                         # nobody to take them: the keeper keeps the file
    sp = info(client, fid).json()["spread"]
    assert sp == {"n": 6, "k": 4, "keeper_copy": True, "machines": []}
    for n in ["m0", "m1", "m2"]:
        fleet.online[n] = True
    a.state.send_place()                                         # three machines came: three shards move
    sp = info(client, fid).json()["spread"]
    assert [m["name"] for m in sp["machines"]] == ["m0", "m1", "m2"] and sp["keeper_copy"] is True
    for n in fleet.online:
        fleet.online[n] = True
    a.state.send_place()                                         # enough machines: all six placed, one each, keeper copy removed
    sp = info(client, fid).json()["spread"]
    assert len({m["name"] for m in sp["machines"]}) == 6 and sp["keeper_copy"] is False
    rel = open_(client, fid, rx).json()
    for name in ["m0", "m3"]:                                    # two of six machines go away: any four still rebuild it
        fleet.online[name] = False
    resp = [client.get(API + f"/files/{fid}/parts/{n}", headers={"X-Send-Token": rel["token"]}) for n in range(parts)]
    assert b"".join(x.content for x in resp) == sealed and resp[0].headers["X-Send-From"] == "machines:2,3,5,6"
    fleet.online["m1"] = False                                   # only three left: it cannot be rebuilt now
    assert client.get(API + f"/files/{fid}/parts/0", headers={"X-Send-Token": rel["token"]}).status_code == 503
    for name in fleet.online:
        fleet.online[name] = True
    client.post(API + f"/files/{fid}/revoke", json=owner.sign("revoke", fid), headers=H)
    a.state.send_place()                                         # ended: every machine is told to delete its shard
    assert all(not d for d in fleet.disk.values())


def test_the_admin_sets_one_price_list_for_everyone(tmp_path, monkeypatch):
    monkeypatch.delenv("INNERNET_SEND_ALL_RULES", raising=False)
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    monkeypatch.setenv("INNERNET_ADMIN_USER", "shakeel")
    monkeypatch.setenv("INNERNET_ADMIN_PASSWORD", "a-long-admin-password-123")
    client = TestClient(create_app(settings(tmp_path, split_factory={SEPOLIA: FACTORY}), rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    ask = {"plain": 100, "keep": 90 * 86400, "approvers": {"count": 2, "need": 1}}
    total = lambda: client.post(API + "/quote", headers=H, json=ask).json()["micro"]   # noqa: E731
    before = total()
    assert before == 5_000_000 + 2 * 100_000
    # Nobody but the admin can read or change prices.
    assert client.get("/registry/api/admin/prices").status_code == 401
    assert client.post("/registry/api/admin/prices", json={"prices": {"advanced": "9"}}, headers=H).status_code == 401
    assert client.post("/registry/api/admin/login/password", json={"user": "shakeel", "password": "a-long-admin-password-123"},
                       headers=H).status_code == 200
    sheet = client.get("/registry/api/admin/prices").json()
    keys = [i["key"] for g in sheet["groups"] for i in g["items"]]
    assert keys == ["standard", "advanced", "keep_gb_month", "keep_min_month"]           # the whole price list is four numbers
    assert sheet["sale"]["fee_bps"] == 250 and sheet["sale"]["fee_to"] == FEE_WALLET and sheet["sale"]["factory"] == FACTORY
    for bad in ({"prices": {"advanced": "-1"}}, {"prices": {"advanced": "20000"}}, {"prices": {"approver": "1"}}, {"prices": {"advanced": "x"}}):
        assert client.post("/registry/api/admin/prices", json=bad, headers=H).status_code == 422
    r = client.post("/registry/api/admin/prices", json={"prices": {"advanced": "4", "keep_min_month": "0.25"}}, headers=H).json()
    assert r["changed"] == ["advanced=4.000000", "keep_min_month=0.250000"]
    assert total() == 4_000_000 + 2 * 250_000
    assert client.get(API + "/limits").json()["paid"]["levels"]["advanced"] == "4.000000"
    assert "admin-prices" in [a["event"] for a in client.get("/registry/api/admin/overview").json()["audit"]]
    client.post("/registry/api/admin/prices", json={"reset": ["advanced", "keep_min_month"]}, headers=H)
    assert total() == before


def test_a_seller_is_paid_through_their_split_and_nothing_is_charged_upfront(tmp_path, monkeypatch):
    monkeypatch.delenv("INNERNET_SEND_ALL_RULES", raising=False)
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    pay = {"mode": "each", "price": "10", "to": "0x" + "5e" * 20, "buyers": 2}
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()   # noqa: E702
    off = TestClient(create_app(settings(tmp_path / "a"), rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    assert off.post(API + "/quote", headers=H, json={"plain": 100, "keep": 30 * 86400, "pay": pay}).status_code == 503   # no factory: no selling
    client = TestClient(create_app(settings(tmp_path / "b", split_factory={SEPOLIA: FACTORY}), rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    lim = client.get(API + "/limits").json()["paid"]
    assert lim["sale"]["fee_bps"] == 250 and lim["sale"]["factory"] == FACTORY
    q = client.post(API + "/quote", headers=H, json={"plain": 100, "keep": 30 * 86400, "pay": pay}).json()
    assert q["micro"] == 0                                                # selling: 30 days on the free size is paid by the share of each sale
    big = client.post(API + "/quote", headers=H, json={"plain": 100, "keep": 90 * 86400, "pay": pay}).json()
    assert big["micro"] > 0                                              # keeping it longer is still charged
    week = client.post(API + "/quote", headers=H, json={"plain": 100, "keep": 7 * 86400, "pay": pay, "summary": send.b64u(b"s")}).json()
    assert week["micro"] == 0                                             # a price does not change the level: a small 7-day sale lists free
    (tmp_path / "c").mkdir()
    sale = "0x" + "5a" * 20                                               # sales can have their own factory (the same contract, another share)
    s3 = settings(tmp_path / "c", split_factory={SEPOLIA: FACTORY}); s3.sale_factory = {SEPOLIA: sale}
    c3 = TestClient(create_app(s3, rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    assert c3.get(API + "/limits").json()["paid"]["sale"]["factory"] == sale
    for ours in (lim["to"], FEE_WALLET):                                   # INNERNET's addresses cannot be a seller's wallet
        r = client.post(API + "/quote", headers=H, json={"plain": 100, "keep": 30 * 86400, "pay": {**pay, "to": ours}})
        assert r.status_code == 422 and ("INNERNET" in r.text), r.text


def test_the_sender_sets_how_many_wrong_pins_it_takes(app):
    client, a, tmp = app
    owner, rx = Device(), Device()
    fid, _ = make(client, owner, keep=86400, extras={"pin_tries": 2, "strong_pin": 1})
    got = info(client, fid).json()
    assert got["pin_tries_left"] == 2 and got["extras"]["strong_pin"] == 1 and got["extras"]["pin_tries"] == 2
    r = open_(client, fid, rx, pin_tag="cc" * 32)
    assert r.status_code == 403 and "1 try left" in r.text
    assert open_(client, fid, rx, pin_tag="cc" * 32).status_code == 410            # the second wrong PIN destroys it
    for bad in (0, 11, "x"):
        body = {"id": os.urandom(16).hex(), "size": 10 + send.TAG, "parts": 1, "keep": 86400, "auth_hash": "ab" * 32, "pin_tag": "aa" * 32,
                "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), "extras": {"pin_tries": bad}}
        assert client.post(API + "/files", json=body, headers=H).status_code == 422


def test_a_short_link_names_the_send_and_nothing_else(app):
    client, a, tmp = app
    owner = Device()
    body = {"id": os.urandom(16).hex(), "size": 10 + send.TAG, "parts": 1, "keep": 86400, "auth_hash": "ab" * 32, "pin_tag": "aa" * 32,
            "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), "short": "Ab3dEf7h"}
    assert client.post(API + "/files", json=body, headers=H).status_code == 200
    assert client.get(API + "/short/Ab3dEf7h").json() == {"id": body["id"]}
    assert client.get("/registry/send/s/Ab3dEf7h").status_code == 200
    assert client.get(API + "/short/Zz9zZz9z").status_code == 404 and client.get(API + "/short/bad").status_code == 404
    again = {**body, "id": os.urandom(16).hex()}
    assert client.post(API + "/files", json=again, headers=H).status_code == 409             # taken
    for bad in ("short", "has space", "toolongcode1", "ab-cd-ef"):
        assert client.post(API + "/files", json={**body, "id": os.urandom(16).hex(), "short": bad}, headers=H).status_code == 422


def test_fair_use_a_report_a_takedown_a_new_sender_key_and_a_late_payment(tmp_path, monkeypatch):
    monkeypatch.delenv("INNERNET_SEND_ALL_RULES", raising=False)
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    monkeypatch.setenv("INNERNET_SEND_FREE_PER_DAY", "2")
    monkeypatch.setenv("INNERNET_ADMIN_USER", "shakeel")
    monkeypatch.setenv("INNERNET_ADMIN_PASSWORD", "a-long-admin-password-123")
    from tests.test_send import PayChain
    chain = PayChain()
    a = create_app(settings(tmp_path), rpc=chain, connect=lambda h, p, t: 3.0)
    client = TestClient(a, base_url=ORIGIN)
    owner, rx = Device(), Device()
    new = lambda **kw: {"id": os.urandom(16).hex(), "size": 10 + send.TAG, "parts": 1, "auth_hash": "ab" * 32, "pin_tag": "aa" * 32,   # noqa: E731
                        "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), **kw}
    # Fair use: two free sends a day from one address here; a paid send still works.
    first = new(short="Rep0rt01", recover_hash=hashlib.sha256(b"k" * 32).hexdigest())
    made = client.post(API + "/files", json=first, headers=H).json()
    assert client.put(API + f"/files/{first['id']}/parts/0", content=b"x" * (10 + send.TAG), headers={**H, "X-Send-Upload": made["upload"]}).json()["live"] is True
    assert client.post(API + "/files", json=new(), headers=H).status_code == 200
    third = client.post(API + "/files", json=new(), headers=H)
    assert third.status_code == 429 and "paid send works" in third.text
    paid = new(keep=30 * 86400)
    r = client.post(API + "/files", json=paid, headers=H).json()
    assert r["pay"]["micro"] >= 1_000_000
    # A late payment: the sender paid and closed the page. The sweep finds it instead of destroying the send.
    chain.pay(FEE_WALLET, r["pay"]["micro"], 995)
    a.state.send_sweep(int(time.time()) + send.PAY_WINDOW + send.PAY_GRACE + 60)
    st = client.post(API + f"/files/{paid['id']}/status", json=owner.sign("status", paid["id"]), headers=H).json()
    assert st["state"] == "uploading"
    up = {**H, "X-Send-Upload": r["upload"]}
    assert client.put(API + f"/files/{paid['id']}/parts/0", content=b"x" * (10 + send.TAG), headers=up).json()["live"] is True
    # A leaked sender key is replaced: the old one stops working, the new one works.
    fid, old, fresh = first["id"], send.b64u(b"k" * 32), send.b64u(b"n" * 32)
    assert client.post(API + f"/files/{fid}/pause", json={"code": old, "on": True}, headers=H).status_code == 200
    assert client.post(API + f"/files/{fid}/rekey", json={"code": old, "recover_hash": hashlib.sha256(b"n" * 32).hexdigest()}, headers=H).status_code == 200
    assert client.post(API + f"/files/{fid}/pause", json={"code": old, "on": False}, headers=H).status_code == 403
    assert client.post(API + f"/files/{fid}/pause", json={"code": fresh, "on": False}, headers=H).status_code == 200
    assert client.post(API + f"/files/{fid}/rekey", json={**rx.sign("rekey", fid), "recover_hash": "cd" * 32}, headers=H).status_code == 403
    # Anyone can report a send by its link; the admin takes it down and it can never open again.
    assert client.post(API + "/report", json={"link": "https://innernetcorp.com/s/Nope0000#x", "reason": "a long enough reason"}, headers=H).status_code == 404
    assert client.post(API + "/report", json={"link": "https://innernetcorp.com/s/Rep0rt01#secret", "reason": "short"}, headers=H).status_code == 422
    assert client.post(API + "/report", json={"link": "https://innernetcorp.com/s/Rep0rt01#secret", "reason": "this is someone else's stolen document", "contact": "a@b.example"}, headers=H).status_code == 200
    assert client.get("/registry/api/admin/reports").status_code == 401
    client.post("/registry/api/admin/login/password", json={"user": "shakeel", "password": "a-long-admin-password-123"}, headers=H)
    reps = client.get("/registry/api/admin/reports").json()["reports"]
    assert len(reps) == 1 and reps[0]["file"] == fid and reps[0]["done"] is None
    assert client.post("/registry/api/admin/reports", json={"id": reps[0]["id"], "action": "takedown", "why": "stolen document"}, headers=H).status_code == 200
    gone = client.post(API + f"/files/{fid}/status", json=owner.sign("status", fid), headers=H).json()
    assert gone["state"] == "dead" and gone["reason"].startswith("taken down") and client.get("/registry/api/admin/reports").json()["reports"][0]["done"] == "takedown"


class TermChain(PayChain):
    """A sales factory whose share is set in terms (INNERnetTermFactory), as the keeper reads it."""
    def __init__(self):
        super().__init__()
        self.terms = [(1_700_000_000, 500, "0x" + "fe" * 20)]      # (start, share in bps, fee wallet); the last one is in force
        self.owner = "0x" + "0a" * 20

    def __call__(self, url, method, params):
        if method == "eth_call":
            data = params[0]["data"]
            sel, arg = data[2:10], data[10:]
            word = lambda v: format(v, "064x")  # noqa: E731
            index = len(self.terms) - 1
            if sel == chain_mod.SEL_TERM_INDEX:
                return "0x" + word(index)
            if sel == chain_mod.SEL_TERM_COUNT:
                return "0x" + word(len(self.terms))
            if sel == chain_mod.SEL_TERM:
                t = self.terms[int(arg, 16)]
                return "0x" + word(t[0]) + word(t[1]) + word(int(t[2], 16))
            if sel == chain_mod.SEL_OWNER:
                return "0x" + word(int(self.owner, 16))
            if sel == chain_mod.SEL_FEE_BPS:
                return "0x" + word(self.terms[index][1])
            if sel == chain_mod.SEL_FEE_RECIPIENT:
                return "0x" + word(int(self.terms[index][2], 16))
            if sel == chain_mod.SEL_PREDICT:                        # one contract per seller and term
                return "0x" + word(int(hashlib.sha256(f"split{index}{arg[-40:]}".encode()).hexdigest()[:40], 16))
        return super().__call__(url, method, params)


def test_a_new_share_is_for_new_sales_and_a_running_sale_keeps_its_own(tmp_path, monkeypatch):
    monkeypatch.setenv("INNERNET_SEND_ALL_RULES", "1")
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    chain = TermChain()
    s = settings(tmp_path, split_factory={SEPOLIA: FACTORY}); s.sale_factory = {SEPOLIA: "0x" + "7e" * 20}   # noqa: E702
    client = TestClient(create_app(s, rpc=chain, connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    sale = client.get(API + "/limits").json()["paid"]["sale"]
    assert sale["fee_bps"] == 500 and sale["term"] == 0 and sale["owner"] == chain.owner and "next" not in sale
    owner, r1, r2, r3 = Device(), Device(), Device(), Device()
    wallet = "0x" + "5e" * 20
    split = lambda i: "0x" + hashlib.sha256(f"split{i}{wallet[2:]}".encode()).hexdigest()[:40]   # noqa: E731
    pay = {"mode": "each", "price": "2", "to": wallet, "buyers": 5}
    old, _ = make(client, owner, keep=30 * 86400, max_opens=0, pay=pay)
    who = lambda dev, fid: {"auth": send.b64u(b"A" * 32), "device_pub": dev.pub, **dev.sign("buy", fid)}   # noqa: E731
    q1 = client.post(API + f"/files/{old}/buy", json=who(r1, old), headers=H).json()
    assert q1["to"] == split(0) and q1["fee_bps"] == 500
    # the owner sets 4%: in force at once, noticed by the keeper within a minute
    real = time.time
    chain.terms.append((int(real()), 400, "0x" + "fe" * 20))
    monkeypatch.setattr(time, "time", lambda: real() + 61)
    assert client.get(API + "/limits").json()["paid"]["sale"]["fee_bps"] == 400
    new, _ = make(client, owner, keep=30 * 86400, max_opens=0, pay=pay)               # a new sale opens on the new share
    q3 = client.post(API + f"/files/{new}/buy", json=who(r3, new), headers=H).json()
    assert q3["to"] == split(1) and q3["fee_bps"] == 400 and split(1) != split(0)
    q2 = client.post(API + f"/files/{old}/buy", json=who(r2, old), headers=H).json()  # the running sale keeps the share it began with
    assert q2["to"] == split(0) and q2["fee_bps"] == 500
    chain.pay(split(0), q2["micro"], 995); chain.pay(split(1), q3["micro"], 996)      # noqa: E702
    assert client.post(API + f"/files/{old}/buy/check", json=who(r2, old), headers=H).json()["access"] is True
    assert client.post(API + f"/files/{new}/buy/check", json=who(r3, new), headers=H).json()["access"] is True
    st_old = client.post(API + f"/files/{old}/status", json=owner.sign("status", old), headers=H).json()["paylock"]
    st_new = client.post(API + f"/files/{new}/status", json=owner.sign("status", new), headers=H).json()["paylock"]
    assert (st_old["term"], st_old["fee_bps"], st_old["to"]) == (0, 500, split(0))
    assert (st_new["term"], st_new["fee_bps"], st_new["to"]) == (1, 400, split(1))


def test_ads_run_only_on_their_own_address_and_only_with_free_sends(tmp_path, monkeypatch):
    monkeypatch.setenv("INNERNET_SEND_ALL_RULES", "1"); monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)   # noqa: E702
    monkeypatch.setenv("INNERNET_ADMIN_USER", "shakeel"); monkeypatch.setenv("INNERNET_ADMIN_PASSWORD", "a-long-admin-password-123")   # noqa: E702
    from innernet2.registry_service.config import Settings as S
    monkeypatch.setenv("INNERNET_REGISTRY_ORIGIN", ORIGIN)
    for bad in ("http://ads.example.com", "https://ads.example.com/path", ORIGIN):
        monkeypatch.setenv("INNERNET_SEND_AD_ORIGIN", bad)
        with pytest.raises(SystemExit):
            S.from_env()
    monkeypatch.delenv("INNERNET_SEND_AD_ORIGIN")
    s = settings(tmp_path, split_factory={SEPOLIA: FACTORY}); s.ad_origin = "https://ads.innernetcorp.test"   # noqa: E702
    client = TestClient(create_app(s, rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    AD = {"host": "ads.innernetcorp.test"}
    page = client.get("/registry/send")
    assert "frame-src https://ads.innernetcorp.test" in page.headers["content-security-policy"] and page.headers["x-frame-options"] == "DENY"
    assert client.get("/registry/send/api/ad-frame", headers=AD).status_code == 404                  # nothing set yet
    assert client.post("/registry/api/admin/login/password", json={"user": "shakeel", "password": "a-long-admin-password-123"}, headers=H).status_code == 200
    assert client.post("/registry/api/admin/ads", json={"on": True, "code": "", "size": "300x250"}, headers=H).status_code == 422
    assert client.post("/registry/api/admin/ads", json={"on": True, "code": "x", "size": "1x1"}, headers=H).status_code == 422
    code = '<div id="net">an ad</div><script src="https://ads.network.example/tag.js"></script>'
    got = client.post("/registry/api/admin/ads", json={"on": True, "code": code, "size": "320x100"}, headers=H).json()["ads"]
    assert got["on"] and (got["w"], got["h"]) == (320, 100) and got["origin"] == "https://ads.innernetcorp.test"
    # the ad code is served on the ad address only, may be framed by the app only, and nothing else answers there
    frame = client.get("/registry/send/api/ad-frame", headers=AD)
    assert frame.status_code == 200 and code in frame.text
    assert frame.headers["content-security-policy"] == f"frame-ancestors {ORIGIN}" and "x-frame-options" not in frame.headers
    assert client.get("/registry/send/api/ad-frame").status_code == 404                              # never on the app's own address
    for path in ("/registry/send", "/registry/admin", "/registry/send/api/limits", "/registry/api/admin/ads", "/registry/v1/config"):
        assert client.get(path, headers=AD).status_code == 404, path
    assert client.get("/registry/api/admin/ads").json()["ads"]["shown"] == 1
    # free sends carry the box; a priced one does not
    owner = Device()
    free, _ = make(client, owner)
    box = info(client, free).json()["ad"]
    assert box == {"src": "https://ads.innernetcorp.test/registry/send/api/ad-frame", "w": 320, "h": 100}
    assert client.get(API + "/limits").json()["paid"]["ad"] == box
    sold, _ = make(client, owner, keep=30 * 86400, max_opens=0, pay={"mode": "each", "price": "2", "to": "0x" + "5e" * 20, "buyers": 1})
    assert "ad" not in info(client, sold).json() or info(client, sold).json()["ad"] is None
    client.post("/registry/api/admin/ads", json={"on": False, "code": code, "size": "320x100"}, headers=H)
    assert info(client, free).json()["ad"] is None and client.get("/registry/send/api/ad-frame", headers=AD).status_code == 404
    # the operator's own ads: shown first, in turn, with no script; views and clicks counted; the network fills in
    import base64 as _b
    png = "data:image/png;base64," + _b.b64encode(b"\x89PNG\r\n\x1a\n" + b"\0" * 64).decode()
    OWN = "/registry/api/admin/ads/own"
    assert client.post(OWN, json={"image": png, "title": "Hi", "url": "https://shop.example.com"}, headers=H).status_code == 422
    assert client.post(OWN, json={"image": png, "title": "Premixes", "url": "http://shop.example.com"}, headers=H).status_code == 422
    fake = "data:image/png;base64," + _b.b64encode(b"<script>").decode()
    assert client.post(OWN, json={"image": fake, "title": "Premixes", "url": "https://shop.example.com"}, headers=H).status_code == 422
    assert TestClient(client.app, base_url=ORIGIN).post(OWN, json={"image": png, "title": "Premixes", "url": "https://shop.example.com/x"},
                                                       headers=H).status_code == 401           # admins only
    own = client.post(OWN, json={"image": png, "title": "Premixes <b>now</b>", "url": "https://shop.example.com/x"}, headers=H)
    assert own.status_code == 422                                                                  # no markup in a headline
    own = client.post(OWN, json={"image": png, "title": "Total Nutrition premixes", "url": "https://shop.example.com/x?a=1"}, headers=H).json()["ad"]
    box = info(client, free).json()["ad"]
    assert box == {"src": "https://ads.innernetcorp.test/registry/send/api/ad-frame?k=own", "w": 300, "h": 250}
    f = client.get("/registry/send/api/ad-frame?k=own", headers=AD)
    assert f.status_code == 200 and "Total Nutrition premixes" in f.text and "<script" not in f.text and png in f.text
    assert f.headers["content-security-policy"].startswith("default-src 'none'; img-src data:") and f"frame-ancestors {ORIGIN}" in f.headers["content-security-policy"]
    assert client.get(f"/registry/send/api/ad-click/{own['id']}").status_code == 404           # only on the ad address
    c = client.get(f"/registry/send/api/ad-click/{own['id']}", headers=AD, follow_redirects=False)
    assert c.status_code == 302 and c.headers["location"] == "https://shop.example.com/x?a=1"
    row = client.get("/registry/api/admin/ads").json()["booked"][0]
    assert (row["shown"], row["clicks"], row["on"]) == (1, 1, True)
    assert "ad" not in info(client, sold).json() or info(client, sold).json()["ad"] is None    # never on a paid send
    client.post(OWN + "/" + own["id"], json={"action": "off"}, headers=H)
    assert info(client, free).json()["ad"] is None                                                 # off, and no network
    client.post("/registry/api/admin/ads", json={"on": True, "code": code, "size": "320x100"}, headers=H)
    assert info(client, free).json()["ad"]["src"].endswith("/ad-frame")                            # the network fills in
    client.post(OWN + "/" + own["id"], json={"action": "on"}, headers=H)
    assert info(client, free).json()["ad"]["src"].endswith("?k=own")
    client.post(OWN + "/" + own["id"], json={"action": "delete"}, headers=H)
    assert client.get("/registry/api/admin/ads").json()["booked"] == []


def test_the_store_never_takes_the_disks_reserve(tmp_path, monkeypatch):
    import shutil
    from collections import namedtuple
    monkeypatch.setenv("INNERNET_SEND_TOTAL_GB", "9999999999")
    client = TestClient(create_app(settings(tmp_path), rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    du = namedtuple("du", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda p: du(100 << 30, 0, (5 << 30) + 1000))       # 5 GB free, 5 GB reserve on a 100 GB disk
    owner = Device()
    with pytest.raises(AssertionError):
        make(client, owner, plain=2000)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: du(100 << 30, 0, 6 << 30))
    make(client, owner, plain=2000)


def test_a_daily_time_slot_is_priced_and_checked(tmp_path, monkeypatch):
    monkeypatch.delenv("INNERNET_SEND_ALL_RULES", raising=False)
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    client = TestClient(create_app(settings(tmp_path, split_factory={SEPOLIA: FACTORY}), rpc=FakeChain(), connect=lambda h, p, t: 3.0), base_url=ORIGIN)
    q = lambda slot: client.post(API + "/quote", headers=H, json={"plain": 100, "keep": 7 * 86400, "max_opens": 1, "extras": {"slot": slot}})   # noqa: E731
    ok = q({"from": "09:00", "to": "17:00", "tz": 300}).json()
    assert ok["micro"] == 1_000_000 and "Opens only between 09:00 and 17:00 each day" in ok["uses"]
    assert q({"from": "22:00", "to": "06:00", "tz": 0}).status_code == 200                      # a window may run past midnight
    for bad in ({"from": "09:00", "to": "09:00", "tz": 0}, {"from": "9am", "to": "17:00", "tz": 0}, {"from": "09:00", "to": "17:00", "tz": 2000}):
        assert q(bad).status_code == 422


def test_a_time_slot_holds_the_keeper_part_outside_its_hours(app):
    client, a, tmp = app
    owner, rx = Device(), Device()
    m = (int(time.time()) // 60) % 1440
    hhmm = lambda x: f"{(x % 1440) // 60:02d}:{x % 60:02d}"   # noqa: E731
    shut, _ = make(client, owner, extras={"slot": {"from": hhmm(m + 120), "to": hhmm(m + 180), "tz": 0}})
    got = open_(client, shut, rx)
    assert got.status_code == 403 and "opens only between" in got.json()["detail"]
    assert info(client, shut).json()["extras"]["slot"]["from"] == hhmm(m + 120)
    shown, _ = make(client, owner, extras={"slot": {"from": hhmm(m - 60), "to": hhmm(m + 60), "tz": 0}})
    assert open_(client, shown, rx).status_code == 200
