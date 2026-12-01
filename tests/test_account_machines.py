"""A machine is added to an INNERNET account with the code its terminal shows, set up and removed in the browser.

The browser signs each setup and each removal with the account's machine key (Ed25519, made from the vault key);
the registry checks it and passes it on, and the machine checks it again itself.
"""
import secrets
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from innernet2 import irm_registry as reg
from innernet2.mailbox_e2ee import canonical
from innernet2.registry_service.app import create_app
from innernet2.registry_service.offer import DEFAULT_PRICES
from innernet2.registry_service.terms import current as current_terms
from tests.test_accounts import keys
from tests.test_registry_service import ORIGIN, SEPOLIA, FakeChain, connect_record, settings

P = "/registry"
A = P + "/acct/api"
H = {"X-Innernet": "1"}


def account(app, name):
    c = TestClient(app, base_url=ORIGIN)
    assert c.post(A + "/signup", json={"name": name, "display": name.title(), **keys()}, headers=H).status_code == 200
    ctl = Ed25519PrivateKey.generate()                      # what the browser makes from the vault key
    assert c.post(A + "/ctl", json={"pub": "zz"}, headers=H).status_code == 422
    assert c.post(A + "/ctl", json={"pub": ctl.public_key().public_bytes_raw().hex()}, headers=H).json()["ok"]
    assert c.get(A + "/me").json()["me"]["ctl_pub"] == ctl.public_key().public_bytes_raw().hex()
    return c, ctl


def test_add_with_the_terminal_code_set_up_and_delete_in_the_browser(tmp_path):
    fake = FakeChain()
    app = create_app(settings(tmp_path), rpc=fake, connect=lambda h, p, t: 3.0)
    store = app.state.store
    c, ctl = account(app, "asma")
    pub = ctl.public_key().public_bytes_raw().hex()
    key = Ed25519PrivateKey.generate()
    pid = key.public_key().public_bytes_raw().hex()
    det = {"name": "box", "region": "asia-south", "host": "203.0.113.7", "port": 9443, "storage_free_gib": 500,
           "cpus": 8, "memory_mib": 16384, "os": "linux", "arch": "amd64", "reachable": True, "version": "0.9.0"}
    started = c.post(P + "/v1/connect", json=connect_record(key, det)).json()
    poll = {"X-Poll-Token": started["poll"]}

    # The link from the terminal: signed in, the code shows which machine, and adds it.
    assert TestClient(app, base_url=ORIGIN).get(A + "/machines/add", params={"code": started["code"]}).status_code == 401
    view = c.get(A + "/machines/add", params={"code": started["code"]}).json()
    assert view["machine"] == pid and view["name"] == "box" and view["to"] == "@asma" and view["already"] is False
    assert c.post(A + "/machines/add", json={"code": started["code"]}).status_code == 403        # no app header
    assert c.post(A + "/machines/add", json={"code": started["code"]}, headers=H).json() == {"ok": True, "machine": pid}
    assert c.get(P + "/v1/connect/status", headers=poll).json()["status"] == "claimed"
    ms = c.get(A + "/machines").json()["machines"]
    assert [(m["id"], m["state"], m["needs_setup"]) for m in ms] == [(pid, "setup", True)]

    # Another account cannot open it.
    other, _ = account(app, "bilal")
    assert other.get(A + f"/machines/{pid}/setup").status_code == 404

    page = c.get(A + f"/machines/{pid}/setup").json()
    assert page["detected"]["host"] == "203.0.113.7" and page["ctl_pub"] == pub and page["account"] == "@asma"
    offer = {"name": "box", "region": "asia-south", "host": "203.0.113.7", "port": 9443, "storage_gib": 100,
             "relay_gib": 0, "compute": False, "cpus": 1, "memory_mib": 512,
             "prices": {"STO-1": "9.9999"}, "network": SEPOLIA, "payout": "0x" + "ab" * 20,
             "terms": current_terms("provider")["sha256"], "service": False}
    fake.code = "0x6080"
    r = c.post(A + f"/machines/{pid}/setup", json=offer, headers=H).json()
    su = r["setup"]
    # One price list for everyone, whatever was sent; always the background service; the account's key named.
    assert su["offer"]["prices"] == DEFAULT_PRICES and su["service"] is True
    assert su["provider"] == pid and su["owner_key"] == pub and su["account"] == "@asma"
    assert c.get(P + "/v1/connect/status", headers=poll).json() == {"status": "signing"}

    wrong = Ed25519PrivateKey.generate().sign(reg.SETUP_DOMAIN + canonical(su)).hex()
    assert c.post(A + f"/machines/{pid}/setup/confirm", json={"signature": wrong}, headers=H).status_code == 401
    other_setup = dict(su, nonce="00" * 16)
    assert c.post(A + f"/machines/{pid}/setup/confirm", json={"signature": ctl.sign(reg.SETUP_DOMAIN + canonical(other_setup)).hex()},
                  headers=H).status_code == 401                                  # signed something else
    sig = ctl.sign(reg.SETUP_DOMAIN + canonical(su)).hex()
    assert c.post(A + f"/machines/{pid}/setup/confirm", json={"signature": sig}, headers=H).json()["ok"]
    st = c.get(P + "/v1/connect/status", headers=poll).json()
    assert st["status"] == "submitted" and st["setup"] == su
    assert st["auth"] == {"kind": "account", "account": "@asma", "key": pub, "sig": sig}
    assert c.get(A + f"/machines/{pid}/setup/progress").json()["status"] == "submitted"

    # Delete: signed by the account's key; the machine gets the command with its next check-in.
    nonce = secrets.token_hex(16)
    pl = {"version": "REG-1-CONTROL", "provider": pid, "action": "remove", "account": "@asma", "owner_key": pub,
          "nonce": nonce, "issued_at": int(time.time())}
    bad = {"payload": dict(pl, action="pause"), "signature": ctl.sign(reg.CONTROL_DOMAIN + canonical(dict(pl, action="pause"))).hex()}
    assert c.post(A + f"/machines/{pid}/remove", json={"control": bad}, headers=H).status_code == 422
    forged = {"payload": pl, "signature": Ed25519PrivateKey.generate().sign(reg.CONTROL_DOMAIN + canonical(pl)).hex()}
    assert c.post(A + f"/machines/{pid}/remove", json={"control": forged}, headers=H).status_code == 401
    assert c.get(P + f"/v1/providers/{pid}/setup-pending").json() == {"pending": False, "control": None}
    cmd = {"payload": pl, "signature": ctl.sign(reg.CONTROL_DOMAIN + canonical(pl)).hex()}
    assert c.post(A + f"/machines/{pid}/remove", json={"control": cmd}, headers=H).json() == {"ok": True, "machine_told": True}
    assert c.get(A + "/machines").json()["machines"] == []
    got = c.get(P + f"/v1/providers/{pid}/setup-pending").json()
    assert got["pending"] is False and got["control"] == cmd
    assert c.post(A + f"/machines/{pid}/remove", json={}, headers=H).status_code == 404          # not in the account now
    assert store.one("SELECT 1 FROM audit WHERE provider=? AND event='machine-removed'", (pid,)) is not None


def test_no_refunds_and_old_codes_are_refused(tmp_path):
    app = create_app(settings(tmp_path), rpc=FakeChain(), connect=lambda h, p, t: 3.0)
    c, _ = account(app, "asma")
    assert c.post(A + "/refund", json={"usdc": "1"}, headers=H).status_code == 410
    assert c.get(A + "/machines/add", params={"code": "ABCD-EFGH-JKMN-PQRS"}).status_code == 404
    assert c.post(A + "/machines/add", json={"code": "AAAA-AAAA"}, headers=H).status_code == 404
