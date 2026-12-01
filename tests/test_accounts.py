"""ACCT-1: accounts on the keeper. The browser turns a password into a proof and a vault key; here those are
random bytes, which is all the keeper ever sees."""
import os
import time

import pytest
from fastapi.testclient import TestClient

from innernet2.registry_service import accounts, send
from innernet2.registry_service.app import create_app
from tests.test_registry_service import FEE_WALLET, ORIGIN, SEPOLIA, settings
from tests.test_send import API, H, Device, PayChain, info, make

A = "/registry/acct/api"


def keys(**over):
    """What a browser sends when it sets a password: salt, proof, wrapped vault key, and the recovery code's two."""
    k = {"salt": send.b64u(os.urandom(16)), "auth": send.b64u(os.urandom(32)), "vault": send.b64u(os.urandom(60)),
         "rec_auth": send.b64u(os.urandom(32)), "rec_vault": send.b64u(os.urandom(60))}
    k.update(over)
    return k


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.delenv("INNERNET_SEND_ALL_RULES", raising=False)
    monkeypatch.setenv("INNERNET_SEND_NETWORK", SEPOLIA)
    chain = PayChain()
    app = create_app(settings(tmp_path), rpc=chain, connect=lambda h, p, t: 3.0)
    records = {}
    app.state.txt_lookup = lambda name: records.get(name, [])
    return app, chain, records


def client(app):
    return TestClient(app, base_url=ORIGIN)


def sign_up(c, name, display="Asma Khan", **over):
    k = keys(**over)
    r = c.post(A + "/signup", json={"name": name, "display": display, **k}, headers=H)
    return r, k


def test_a_person_signs_up_signs_in_and_out_and_is_paused_after_wrong_passwords(env):
    app, chain, _ = env
    c = client(app)
    assert c.get(A + "/name", params={"name": "@Asma_K"}).json() | {"salt": None} == {"name": "asma_k", "kind": "person", "free": True, "salt": None}
    for bad in ("ab", "admin", "no spaces", "x" * 21):
        r, _ = sign_up(c, bad)
        assert r.status_code in (409, 422), bad
    r, k = sign_up(c, "asma_k")
    assert r.status_code == 200 and r.json()["me"]["shown"] == "@asma_k" and r.json()["vault"] == k["vault"]
    assert c.get(A + "/me").json()["me"]["name"] == "asma_k"
    assert sign_up(client(app), "asma_k")[0].status_code == 409                         # one owner per name
    look = c.get(A + "/name", params={"name": "asma_k"}).json()
    assert look["free"] is False and look["salt"] == k["salt"]
    fake1, fake2 = (c.get(A + "/name", params={"name": "nobody_here"}).json()["salt"] for _ in range(2))
    assert fake1 == fake2                                                                # unknown names get a steady salt too
    c.post(A + "/logout", headers=H)
    assert c.get(A + "/me").json()["me"] is None
    other = client(app)
    for _ in range(accounts.LOCK_AFTER):
        assert other.post(A + "/login", json={"name": "asma_k", "auth": send.b64u(os.urandom(32))}, headers=H).status_code == 403
    paused = other.post(A + "/login", json={"name": "asma_k", "auth": k["auth"]}, headers=H)
    assert paused.status_code == 429                                                     # even the right password waits


def test_password_change_and_the_recovery_code(env):
    app, chain, _ = env
    c = client(app)
    r, k = sign_up(c, "bilal")
    new = keys()
    assert c.post(A + "/password", json={"auth": send.b64u(os.urandom(32)), "salt": new["salt"], "new_auth": new["auth"], "vault": new["vault"]}, headers=H).status_code == 403
    assert c.post(A + "/password", json={"auth": k["auth"], "salt": new["salt"], "new_auth": new["auth"], "vault": new["vault"]}, headers=H).status_code == 200
    fresh = client(app)
    assert fresh.post(A + "/login", json={"name": "bilal", "auth": k["auth"]}, headers=H).status_code == 403
    got = fresh.post(A + "/login", json={"name": "bilal", "auth": new["auth"]}, headers=H).json()
    assert got["vault"] == new["vault"]
    # Lost the password: the recovery code gives back the vault key, sealed to the code, and a short permission.
    lost = client(app)
    assert lost.post(A + "/recover", json={"name": "bilal", "rec_auth": send.b64u(os.urandom(32))}, headers=H).status_code == 403
    rec = lost.post(A + "/recover", json={"name": "bilal", "rec_auth": k["rec_auth"]}, headers=H).json()
    assert rec["rec_vault"] == k["rec_vault"] and rec["token"]
    after = keys()
    assert lost.post(A + "/reset", json={"token": "wrong", **after}, headers=H).status_code == 403
    assert lost.post(A + "/reset", json={"token": rec["token"], **after}, headers=H).json()["me"]["name"] == "bilal"
    assert lost.post(A + "/reset", json={"token": rec["token"], **keys()}, headers=H).status_code == 403   # used once
    assert client(app).post(A + "/recover", json={"name": "bilal", "rec_auth": k["rec_auth"]}, headers=H).status_code == 403   # the old code is spent
    assert client(app).post(A + "/login", json={"name": "bilal", "auth": after["auth"]}, headers=H).status_code == 200
    assert client(app).post(A + "/login", json={"name": "bilal", "auth": new["auth"]}, headers=H).status_code == 403
    # A new recovery code needs the password.
    me = client(app)
    me.post(A + "/login", json={"name": "bilal", "auth": after["auth"]}, headers=H)
    k2 = keys()
    assert me.post(A + "/recovery", json={"auth": send.b64u(os.urandom(32)), "rec_auth": k2["rec_auth"], "rec_vault": k2["rec_vault"]}, headers=H).status_code == 403
    assert me.post(A + "/recovery", json={"auth": after["auth"], "rec_auth": k2["rec_auth"], "rec_vault": k2["rec_vault"]}, headers=H).status_code == 200
    assert client(app).post(A + "/recover", json={"name": "bilal", "rec_auth": k2["rec_auth"]}, headers=H).status_code == 200


def test_the_vault_holds_sealed_items_only_for_its_owner(env):
    app, chain, _ = env
    c, other = client(app), client(app)
    sign_up(c, "carla")
    sign_up(other, "dawood")
    assert client(app).get(A + "/items").status_code == 401
    blob = send.b64u(os.urandom(300))
    assert c.post(A + "/items", json={"items": [{"id": "a" * 32, "blob": blob}, {"id": "note_1", "blob": blob}]}, headers=H).json()["count"] == 2
    assert c.post(A + "/items", json={"items": [{"id": "bad id!", "blob": blob}]}, headers=H).status_code == 422
    assert c.post(A + "/items", json={"items": [{"id": "big", "blob": send.b64u(os.urandom(70_000))}]}, headers=H).status_code == 422
    assert [i["id"] for i in c.get(A + "/items").json()["items"]] == ["a" * 32, "note_1"]
    assert other.get(A + "/items").json()["items"] == []
    c.delete(A + "/items/note_1", headers=H)
    assert [i["id"] for i in c.get(A + "/items").json()["items"]] == ["a" * 32]


def test_a_company_claims_its_website_and_runs_its_members(env):
    app, chain, records = env
    boss = client(app)
    assert boss.post(A + "/company/claim", json={"name": "not a site", "display": "X", **keys()}, headers=H).status_code == 422
    k = keys()
    claim = boss.post(A + "/company/claim", json={"name": "https://www.TotalNutrition.pk/about", "display": "Total Nutrition", **k}, headers=H).json()
    assert claim["name"] == "totalnutrition.pk" and claim["record"]["host"] == "_innernet.totalnutrition.pk"
    assert boss.post(A + "/company/verify", json={"claim": claim["claim"]}, headers=H).status_code == 409   # not in DNS yet
    squat = client(app).post(A + "/company/claim", json={"name": "totalnutrition.pk", "display": "Not them", **keys()}, headers=H).json()
    records["_innernet.totalnutrition.pk"] = [claim["record"]["value"]]
    got = boss.post(A + "/company/verify", json={"claim": claim["claim"]}, headers=H).json()
    assert got["me"]["kind"] == "company" and got["me"]["verified"] is True and got["me"]["shown"] == "totalnutrition.pk"
    assert client(app).post(A + "/company/verify", json={"claim": squat["claim"]}, headers=H).status_code in (404, 409)   # only the proven claim wins
    assert sign_up(client(app), "totalnutrition.pk")[0].status_code == 422             # a person name has no dot
    # Members: made with a temporary password; they choose their own at the first sign-in.
    temp = keys()
    assert boss.post(A + "/company/members", json={"local": "asma", "display": "Asma", "salt": temp["salt"], "auth": temp["auth"]}, headers=H).json()["name"] == "asma@totalnutrition.pk"
    assert boss.post(A + "/company/members", json={"local": "asma", "display": "Asma 2", "salt": temp["salt"], "auth": temp["auth"]}, headers=H).status_code == 409
    m = client(app)
    first = m.post(A + "/login", json={"name": "asma@totalnutrition.pk", "auth": temp["auth"]}, headers=H).json()
    assert first["must_change"] is True and first["vault"] is None
    assert m.get(A + "/items").status_code == 401                                        # the temporary password opens nothing else
    own = keys()
    done = m.post(A + "/first", json=own, headers=H).json()
    assert done["me"]["must_change"] is False and done["vault"] == own["vault"] and done["me"]["company"] == "totalnutrition.pk"
    assert m.post(A + "/items", json={"items": [{"id": "x1", "blob": send.b64u(b"sealed")}]}, headers=H).status_code == 200
    assert boss.get(A + "/items").json()["items"] == []                                  # the company never sees a member's vault
    # A reset gives a new temporary password and, at the next sign-in, an empty vault.
    t2 = keys()
    assert boss.post(A + "/company/members/asma/reset", json={"salt": t2["salt"], "auth": t2["auth"]}, headers=H).status_code == 200
    assert m.get(A + "/me").json()["me"] is None                                          # signed out everywhere
    m2 = client(app)
    m2.post(A + "/login", json={"name": "asma@totalnutrition.pk", "auth": t2["auth"]}, headers=H)
    m2.post(A + "/first", json=keys(), headers=H)
    assert m2.get(A + "/items").json()["items"] == []
    view = boss.get(A + "/company").json()
    assert [x["name"] for x in view["members"]] == ["asma@totalnutrition.pk"] and view["members"][0]["first_sign_in_done"]
    assert client(app).get(A + "/company").status_code == 401 and m2.get(A + "/company").status_code == 403
    assert boss.post(A + "/company/members/asma/remove", headers=H).status_code == 200
    assert client(app).post(A + "/login", json={"name": "asma@totalnutrition.pk", "auth": t2["auth"]}, headers=H).status_code == 403
    assert boss.post(A + "/company/members", json={"local": "asma", "display": "Asma", "salt": temp["salt"], "auth": temp["auth"]}, headers=H).status_code == 409
    # The tick lasts while the record stays.
    records.clear()
    assert boss.post(A + "/company/recheck", headers=H).json()["me"]["verified"] is False
    assert boss.post(A + "/company/members", json={"local": "zara", "display": "Zara", "salt": temp["salt"], "auth": temp["auth"]}, headers=H).status_code == 409
    records["totalnutrition.pk"] = ["v=spf1 -all", "innernet-verify=" + claim["record"]["value"].split("=")[1]]
    assert boss.post(A + "/company/recheck", headers=H).json()["me"]["verified"] is True   # the record at the root counts too


def test_a_balance_is_topped_up_on_the_chain_and_pays_for_sends_renewals_and_members(env, monkeypatch):
    app, chain, records = env
    c = client(app)
    sign_up(c, "erum")
    assert c.post(A + "/topup", json={"usdc": "0.5"}, headers=H).status_code == 422
    pay = c.post(A + "/topup", json={"usdc": "10"}, headers=H).json()["pay"]
    assert 10_000_000 < pay["micro"] < 10_001_000 and pay["to"] == FEE_WALLET
    assert c.post(A + "/topup/check", json={}, headers=H).json()["credited"] is None
    chain.pay(FEE_WALLET, pay["micro"], 990)
    got = c.post(A + "/topup/check", json={}, headers=H).json()
    assert got["credited"] == send.usdc(pay["micro"]) and got["balance"] == send.usdc(pay["micro"])
    assert c.post(A + "/topup/check", json={}, headers=H).json()["credited"] is None      # counted once
    # A paid send from the balance: no chain payment, no waiting.
    owner = Device()
    fid, _ = make(c, owner, plain=100, keep=30 * 86400, max_opens=3, from_balance=True, show_account=True)
    bal = c.get(A + "/balance").json()
    assert bal["balance"] == send.usdc(pay["micro"] - 1_000_000) and bal["ledger"][0]["kind"] == "send" and bal["ledger"][0]["ref"] == fid
    assert info(client(app), fid).json()["sender"] == {"name": "@erum", "display": "Asma Khan", "verified": False, "company": None}
    quiet, _ = make(c, owner, plain=100, keep=30 * 86400, max_opens=3, from_balance=True)
    assert info(client(app), quiet).json()["sender"] is None                               # shown only when the sender chose to
    # Renew from the balance, by hand and automatically a day before the end.
    sends = {s["id"]: s for s in c.get(A + "/sends").json()["sends"]}
    assert sends[fid]["paid"] == "1.000000" and sends[fid]["group"] == "sends"
    before = c.get(A + "/balance").json()["balance"]
    r = c.post(A + f"/sends/{fid}/renew", json={"days": 30}, headers=H).json()
    assert r["usdc"] == "0.100000" and c.get(A + "/balance").json()["balance"] == send.usdc(int(before.replace(".", "")) - 100_000)
    assert c.post(A + f"/sends/{fid}/auto", json={"on": True}, headers=H).json()["auto_renew"] is True
    end = c.get(A + "/sends").json()["sends"]
    real = time.time
    end_at = [s for s in end if s["id"] == fid][0]["expires_at"]
    monkeypatch.setattr(time, "time", lambda: end_at - 3600)
    app.state.send_sweep()
    monkeypatch.setattr(time, "time", real)
    again = [s for s in c.get(A + "/sends").json()["sends"] if s["id"] == fid][0]
    assert again["expires_at"] == end_at + 30 * 86400
    # Not enough balance: refused before anything is stored.
    poor = client(app)
    sign_up(poor, "faiza")
    body = {"id": os.urandom(16).hex(), "size": 100 + send.TAG, "parts": 1, "keep": 30 * 86400, "max_opens": 3, "auth_hash": "ab" * 32, "pin_tag": "aa" * 32,
            "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), "from_balance": True}
    assert poor.post(API + "/files", json=body, headers=H).status_code == 402
    # A refund is asked for, and done by the operator by hand.
    left = c.get(A + "/balance").json()["balance"]
    assert c.post(A + "/refund", json={"usdc": "999"}, headers=H).status_code == 422
    assert c.post(A + "/refund", json={"usdc": "2", "note": "please"}, headers=H).status_code == 200
    assert c.post(A + "/refund", json={"usdc": left}, headers=H).status_code == 422          # 2 USDC is already asked for
    ov = app.state.accounts.overview()
    rid = [x for x in ov["refunds"] if x["state"] == "asked"][0]["id"]
    app.state.accounts.refund_done(rid, "paid", "0x" + "ab" * 32)
    assert c.get(A + "/balance").json()["balance"] == send.usdc(int(left.replace(".", "")) - 2_000_000)


def test_a_member_spends_the_company_balance_within_its_limits(env):
    app, chain, records = env
    boss = client(app)
    claim = boss.post(A + "/company/claim", json={"name": "acme.test", "display": "Acme", **keys()}, headers=H).json()
    records["_innernet.acme.test"] = [claim["record"]["value"]]
    boss.post(A + "/company/verify", json={"claim": claim["claim"]}, headers=H)
    pay = boss.post(A + "/topup", json={"usdc": "5"}, headers=H).json()["pay"]
    chain.pay(FEE_WALLET, pay["micro"], 990)
    boss.post(A + "/topup/check", json={}, headers=H)
    temp = keys()
    boss.post(A + "/company/members", json={"local": "sales", "display": "Sales desk", "salt": temp["salt"], "auth": temp["auth"]}, headers=H)
    assert boss.post(A + "/company/members/sales/limits", json={"usdc_month": "3", "gb_month": "", "apps": {"send": "1.2"}}, headers=H).status_code == 200
    m = client(app)
    m.post(A + "/login", json={"name": "sales@acme.test", "auth": temp["auth"]}, headers=H)
    m.post(A + "/first", json=keys(), headers=H)
    assert m.post(A + "/topup", json={"usdc": "5"}, headers=H).status_code == 403             # the company manages the balance
    me = m.get(A + "/me").json()["me"]
    assert me["pays"] == "acme.test" and me["limits"]["usdc_month"] == "3.000000" and me["verified"] is True
    owner = Device()
    fid, _ = make(m, owner, plain=100, keep=30 * 86400, max_opens=3, from_balance=True, show_account=True)
    assert info(client(app), fid).json()["sender"] == {"name": "sales@acme.test", "display": "Sales desk", "verified": True, "company": "Acme"}
    body = {"id": os.urandom(16).hex(), "size": 100 + send.TAG, "parts": 1, "keep": 30 * 86400, "max_opens": 3, "auth_hash": "ab" * 32, "pin_tag": "aa" * 32,
            "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m"), "from_balance": True}
    over = m.post(API + "/files", json=body, headers=H)
    assert over.status_code == 402 and "1.200000" in over.text                                 # the app limit: 1.0 spent, 1.2 allowed
    view = boss.get(A + "/company").json()["members"][0]
    assert view["usage"]["send"]["usdc"] == "1.000000" and view["usage"]["send"]["sends"] == 1
    ledger = boss.get(A + "/balance").json()["ledger"]
    assert ledger[0]["member"] == "sales@acme.test" and ledger[0]["usdc"] == "-1.000000"
    # The company sees and can end its member's sends; the member's GB limit counts free sends too.
    assert [s["by"] for s in boss.get(A + "/sends").json()["sends"]] == ["sales@acme.test"]
    assert boss.post(A + f"/sends/{fid}/end", headers=H).status_code == 200
    assert info(client(app), fid).json()["state"] == "dead"
    boss.post(A + "/company/members/sales/limits", json={"gb_month": "0.0000001"}, headers=H)
    free = {**body, "id": os.urandom(16).hex(), "keep": 86400, "max_opens": 1, "from_balance": False}
    assert m.post(API + "/files", json=free, headers=H).status_code == 402


def test_a_company_space_drops_sealed_sends_to_its_people_under_the_company_rules(env):
    """People, receiving keys, drops to a Received list, the admin's rules and log. The keeper holds envelopes it cannot open."""
    app, chain, records = env
    boss = client(app)
    claim = boss.post(A + "/company/claim", json={"name": "lab.test", "display": "City Lab", **keys()}, headers=H).json()
    records["_innernet.lab.test"] = [claim["record"]["value"]]
    boss.post(A + "/company/verify", json={"claim": claim["claim"]}, headers=H)
    people = {}
    for local in ("ali", "sara", "new"):
        t = keys()
        boss.post(A + "/company/members", json={"local": local, "display": local.title(), "salt": t["salt"], "auth": t["auth"]}, headers=H)
        c = client(app)
        c.post(A + "/login", json={"name": f"{local}@lab.test", "auth": t["auth"]}, headers=H)
        if local != "new":
            c.post(A + "/first", json=keys(), headers=H)
        people[local] = c
    ali, sara = people["ali"], people["sara"]
    pub = Device().pub
    assert ali.post(A + "/recv", json={"pub": "short", "priv": send.b64u(b"x")}, headers=H).status_code == 422
    assert ali.post(A + "/recv", json={"pub": pub, "priv": send.b64u(os.urandom(150))}, headers=H).status_code == 200
    assert ali.get(A + "/me").json()["me"]["recv_pub"] == pub
    sara.post(A + "/recv", json={"pub": Device().pub, "priv": send.b64u(os.urandom(150))}, headers=H)
    seen = {p["name"]: p for p in sara.get(A + "/people").json()["people"]}
    assert set(seen) == {"lab.test", "ali@lab.test", "new@lab.test"} and seen["ali@lab.test"]["pub"] == pub and seen["ali@lab.test"]["ready"]
    assert not seen["new@lab.test"]["ready"]                                              # has not signed in: nothing to seal to
    outsider = client(app)
    sign_up(outsider, "stranger")
    assert outsider.get(A + "/people").status_code == 403                                  # a person has no company space
    # Sara sends one small file to Ali: a normal send made with her account, then the envelope for Ali.
    owner = Device()
    fid, _ = make(sara, owner, plain=100, team=True)
    env_ = send.b64u(os.urandom(300))
    assert sara.post(A + "/drops", json={"file": fid, "to": [{"name": "new@lab.test", "envelope": env_}]}, headers=H).status_code == 409
    assert sara.post(A + "/drops", json={"file": fid, "to": [{"name": "stranger", "envelope": env_}]}, headers=H).status_code == 404
    assert ali.post(A + "/drops", json={"file": fid, "to": [{"name": "sara@lab.test", "envelope": env_}]}, headers=H).status_code == 404   # not Ali's send
    made = sara.post(A + "/drops", json={"file": fid, "to": [{"name": "ali@lab.test", "envelope": env_}]}, headers=H)
    assert made.status_code == 200, made.text
    box = ali.get(A + "/drops").json()
    assert box["new"] == 1 and box["received"][0]["envelope"] == env_ and box["received"][0]["who"] == "sara@lab.test" and box["received"][0]["state"] == "live"
    did = box["received"][0]["id"]
    assert sara.get(A + "/drops").json()["sent"][0]["opened"] == 0
    assert outsider.post(A + f"/drops/{did}/opened", headers=H).status_code == 404
    ali.post(A + f"/drops/{did}/opened", headers=H)
    assert ali.get(A + "/drops").json()["new"] == 0 and sara.get(A + "/drops").json()["sent"][0]["opened"] > 0
    log = boss.get(A + "/company/log").json()["log"]
    assert [(x["sender"], x["receiver"]) for x in log] == [("sara@lab.test", "ali@lab.test")] and "envelope" not in log[0]
    assert ali.get(A + "/company/log").status_code == 403
    ali.post(A + f"/drops/{did}/hide", headers=H)
    assert ali.get(A + "/drops").json()["received"] == [] and sara.get(A + "/drops").json()["sent"]
    # The admin's rules hold for every member send.
    assert boss.post(A + "/company/rules", json={"keep_days_max": 5}, headers=H).status_code == 422
    r = boss.post(A + "/company/rules", json={"keep_days_max": 7, "view_only": True, "outside": False}, headers=H).json()["rules"]
    assert r == {"keep_days_max": 7, "view_only": True, "outside": False} and ali.get(A + "/people").json()["rules"] == r
    long = ali.post(API + "/files", json=_body(Device(), keep=30 * 86400, team=True, extras={"view_only": 1}), headers=H)
    assert long.status_code == 422 and "7 days" in long.text
    assert ali.post(API + "/files", json=_body(Device(), team=True), headers=H).status_code == 422                       # screen only is asked for
    assert ali.post(API + "/files", json=_body(Device(), extras={"view_only": 1}), headers=H).status_code == 403         # outside the company
    ok = ali.post(API + "/files", json=_body(Device(), team=True, extras={"view_only": 1}, from_balance=True), headers=H)
    assert ok.status_code in (200, 402), ok.text                                                                       # allowed; the price is another matter


def _body(owner, **over):
    b = {"id": os.urandom(16).hex(), "size": 100 + send.TAG, "parts": 1, "keep": 86400, "max_opens": 1, "auth_hash": "ab" * 32, "pin_tag": "aa" * 32,
         "owner_pub": owner.pub, "keeper_share": send.b64u(b"S" * 32), "preview": send.b64u(b"p"), "meta": send.b64u(b"m")}
    b.update(over)
    return b


def test_machines_link_to_an_account_from_the_app_and_unlink_from_either_side(env):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tests.test_registry_service import connect_record
    app, _, _ = env
    c = client(app)
    assert sign_up(c, "asma")[0].status_code == 200
    R = "/registry/v1/machines"
    det = {"os": "darwin", "arch": "arm64", "name": "studio-mac"}
    k1, k2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    n = iter(f"{i:032x}" for i in range(1, 100))
    rec = lambda k: connect_record(k, det, nonce=next(n))  # noqa: E731

    st = c.post(R + "/state", json=rec(k1)).json()
    assert st["linked"] is False and st["account"] is None
    r1 = rec(k1)
    ask = c.post(R + "/link", json=r1).json()
    assert c.post(R + "/link", json=r1).status_code == 409          # a signed request works once
    poll = {"x-poll-token": ask["poll"]}
    assert c.get(R + "/link/status", headers=poll).json()["status"] == "waiting"
    view = c.get(A + "/machines/link", params={"code": ask["code"]}).json()
    assert view["name"] == "studio-mac" and view["to"] == "@asma" and view["already"] is False
    assert c.post(A + "/machines/link", json={"code": ask["code"]}).status_code == 403   # no app header
    assert c.post(A + "/machines/link", json={"code": ask["code"]}, headers=H).json()["ok"] is True
    assert c.post(A + "/machines/link", json={"code": ask["code"]}, headers=H).status_code == 404   # used
    done = c.get(R + "/link/status", headers=poll).json()
    assert done["status"] == "linked" and done["linked"] and done["account"] == "@asma"

    # A second machine joins the same account.
    ask2 = c.post(R + "/link", json=rec(k2)).json()
    c.post(A + "/machines/link", json={"code": ask2["code"]}, headers=H)
    ids = [m["id"] for m in c.get(A + "/machines").json()["machines"]]
    m1, m2 = k1.public_key().public_bytes_raw().hex(), k2.public_key().public_bytes_raw().hex()
    assert ids == [m1, m2]

    # Unlink from the account, then from the machine; relink works again.
    assert c.post(A + f"/machines/{m2}/unlink", headers=H).json()["ok"]
    assert [m["id"] for m in c.get(A + "/machines").json()["machines"]] == [m1]
    assert c.post(R + "/unlink", json=rec(k1)).json()["linked"] is False
    assert c.get(A + "/machines").json()["machines"] == []
    again = c.post(R + "/link", json=rec(k1)).json()
    c.post(A + "/machines/link", json={"code": again["code"]}, headers=H)
    assert c.post(R + "/state", json=rec(k1)).json()["account"] == "@asma"

    # Another account cannot touch it; signed out sees nothing.
    other = client(app)
    sign_up(other, "bilal")
    assert other.post(A + f"/machines/{m1}/unlink", headers=H).status_code == 404
    assert client(app).get(A + "/machines").status_code == 401


def test_a_passkey_group_moves_into_an_account_in_one_click(env):
    import secrets as _s
    from innernet2.registry_service.store import token_hash
    from innernet2.registry_service import owners as own
    app, _, _ = env
    store = app.state.store if hasattr(app.state, "store") else None
    c = client(app)
    sign_up(c, "asma")
    root, other = "aa" * 32, "bb" * 32
    db = app.state.registry_store if hasattr(app.state, "registry_store") else store
    assert db is not None
    db.x("INSERT INTO claims(code_hash, poll_hash, provider, detected, created_at, expires_at, status) VALUES (?,?,?,?,?,?,?)",
         ("h1", "p1", root, "{}", 1, 2, "done"))
    own.link(db, other, root)
    tok = _s.token_urlsafe(16)
    db.x("INSERT INTO sessions(token_hash, id, provider, created_at, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?)",
         (token_hash(tok), "s1", root, 1, 2**40, "", ""))
    c.cookies.set("__Host-innernet_registry", tok)
    assert client(app).post("/registry/api/me/move-to-account", headers=H).status_code == 401
    r = c.post("/registry/api/me/move-to-account", headers=H).json()
    assert r["account"] == "@asma" and set(r["moved"]) == {root, other}
    assert {m["id"] for m in c.get(A + "/machines").json()["machines"]} == {root, other}
    assert c.post("/registry/api/me/move-to-account", headers=H).status_code == 401   # the passkey session is closed
    assert c.post(A + f"/machines/{root}/intent", json={"action": "pause"}, headers=H).status_code == 409   # not set up
    assert c.post(A + f"/machines/{root}/intent", json={"action": "explode"}, headers=H).status_code == 400
