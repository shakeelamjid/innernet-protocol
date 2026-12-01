"""ACCT-1: accounts for INNERNET's apps (Send first).

Three kinds of account, one name space:

* person   ``shakeel``            shown as @shakeel. 3 to 20 of a-z, 0-9, _.
* company  ``totalnutrition.pk``  its website. Claimed by a DNS TXT record, rechecked monthly.
* member   ``asma@totalnutrition.pk``  made by its company, which pays for it and may limit it.

The keeper never learns a password. The browser derives two keys from the password (PBKDF2-SHA256, 600 000
rounds, a salt per account): one proves the password (the keeper keeps only its SHA-256), the other wraps a
random vault key. What the user saves (links, PINs, sender keys) is sealed with that vault key before it is
uploaded, so the keeper stores it and cannot read it. A recovery code does the same with its own keys; with
neither the password nor the code, an account cannot be opened by anyone, the operator included.

A company admin can make members, give one a new temporary password, set limits and see counts and costs.
A reset gives the member a new, empty vault: an admin can never read what a member saved.

Money: a balance is a prepayment for INNERNET's own fees. It is topped up with USDC on Base (found on the
chain by its exact amount), spent on paid sends and renewals, never withdrawn by the software, and refunded
only by the operator by hand.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

DAY = 86400
SESSION_TTL = 30 * DAY
FIRST_TTL = 3600                       # a temporary password opens only the "choose your own password" step
RESET_TTL = 900
LOCK_AFTER, LOCK_FOR = 10, 900         # wrong passwords before a pause, and how long
CLAIM_TTL = 7 * DAY
RECHECK = 30 * DAY
ITEM_MOST, ITEMS_MOST = 64 << 10, 5000
TOPUP_LEAST, TOPUP_MOST, TOPUP_WINDOW = 1_000_000, 10_000_000_000, 3600

PERSON = re.compile(r"^[a-z0-9_]{3,20}$")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
LOCAL = re.compile(r"^[a-z0-9_]{2,30}$")
RESERVED = {"admin", "administrator", "innernet", "innernetcorp", "support", "help", "root", "system", "security", "official",
            "team", "staff", "billing", "payments", "abuse", "postmaster", "webmaster", "keeper", "registry", "send", "api",
            "null", "undefined", "anonymous", "moderator", "operator"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS acct (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, display TEXT NOT NULL,
  company INTEGER, salt TEXT NOT NULL, auth_hash TEXT NOT NULL, vault TEXT, rec_hash TEXT, rec_vault TEXT, created INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', must_change INTEGER NOT NULL DEFAULT 0, fails INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0, checked_at INTEGER NOT NULL DEFAULT 0, token TEXT,
  limits TEXT NOT NULL DEFAULT '{}', removed_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS acct_claims (id TEXT PRIMARY KEY, domain TEXT NOT NULL, token TEXT NOT NULL, data TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS acct_sessions (token_hash TEXT PRIMARY KEY, acct INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  scope TEXT NOT NULL DEFAULT 'full');
CREATE TABLE IF NOT EXISTS acct_resets (token_hash TEXT PRIMARY KEY, acct INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS acct_items (acct INTEGER NOT NULL, id TEXT NOT NULL, blob TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY (acct, id));
CREATE TABLE IF NOT EXISTS acct_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, acct INTEGER NOT NULL, ts INTEGER NOT NULL, micro INTEGER NOT NULL,
  kind TEXT NOT NULL, ref TEXT, note TEXT, member INTEGER, app TEXT NOT NULL DEFAULT 'send');
CREATE TABLE IF NOT EXISTS acct_topups (amount INTEGER PRIMARY KEY, acct INTEGER NOT NULL, created INTEGER NOT NULL, pay_by INTEGER NOT NULL,
  tx TEXT, done INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS acct_refunds (id INTEGER PRIMARY KEY AUTOINCREMENT, acct INTEGER NOT NULL, ts INTEGER NOT NULL, micro INTEGER NOT NULL,
  note TEXT, state TEXT NOT NULL DEFAULT 'asked', done_ts INTEGER NOT NULL DEFAULT 0, tx TEXT);
CREATE TABLE IF NOT EXISTS acct_usage (acct INTEGER NOT NULL, month TEXT NOT NULL, app TEXT NOT NULL, micro INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0, sends INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (acct, month, app));
CREATE INDEX IF NOT EXISTS acct_ledger_acct ON acct_ledger(acct, id);
CREATE INDEX IF NOT EXISTS acct_company ON acct(company)
"""

APPS = ("send",)

# The company space: a drop is a send made for one account, with its link and PIN sealed to that account's receiving key.
TEAM_SCHEMA = """
CREATE TABLE IF NOT EXISTS acct_drops (id TEXT PRIMARY KEY, company INTEGER NOT NULL, sender INTEGER NOT NULL, to_acct INTEGER NOT NULL,
  file TEXT NOT NULL, envelope TEXT NOT NULL, size INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT 'file', created INTEGER NOT NULL,
  opened INTEGER NOT NULL DEFAULT 0, hidden_to INTEGER NOT NULL DEFAULT 0, hidden_from INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS acct_drops_to ON acct_drops(to_acct, created);
CREATE INDEX IF NOT EXISTS acct_drops_from ON acct_drops(sender, created);
CREATE INDEX IF NOT EXISTS acct_drops_company ON acct_drops(company, created)
"""
ENVELOPE_MOST = 4096
RULE_KEEP = (1, 3, 7, 30, 90, 365)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s, n: int | None = None, most: int | None = None) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(str(s) + "=" * (-len(str(s)) % 4))
    except Exception:  # noqa: BLE001
        raise HTTPException(422, "bad encoding")
    if (n is not None and len(raw) != n) or (most is not None and len(raw) > most) or not raw:
        raise HTTPException(422, "a value has the wrong length")
    return raw


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def usdc(micro: int) -> str:
    sign = "-" if micro < 0 else ""
    m = abs(int(micro))
    return f"{sign}{m // 1_000_000}.{m % 1_000_000:06d}"


def month(ts: int | None = None) -> str:
    return time.strftime("%Y-%m", time.gmtime(ts or time.time()))


def classify(name: str) -> tuple[str, str]:
    """(kind, normal form) of a name as typed: @shakeel, totalnutrition.pk, asma@totalnutrition.pk."""
    n = str(name or "").strip().lower()
    if n.startswith("@"):
        n = n[1:]
    n = re.sub(r"^https?://", "", n).split("/")[0].removeprefix("www.") if "@" not in n else n
    if "@" in n:
        local, _, dom = n.partition("@")
        if LOCAL.match(local) and DOMAIN.match(dom):
            return "member", n
    elif "." in n:
        if DOMAIN.match(n):
            return "company", n
    elif PERSON.match(n):
        return "person", n
    raise HTTPException(422, "a name is 3 to 20 letters, digits or _ (a person), a website such as example.com (a company), "
                             "or name@example.com (a member)")


def txt_lookup(name: str) -> list[str]:
    """TXT records of a DNS name, over DNS-over-HTTPS (two public resolvers, the first that answers)."""
    for base in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        try:
            req = urllib.request.Request(base + "?" + urllib.parse.urlencode({"name": name, "type": "TXT"}),
                                         headers={"Accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                data = json.loads(r.read(1 << 20))
            out = []
            for a in data.get("Answer") or []:
                if a.get("type") == 16:
                    out.append("".join(re.findall(r'"((?:[^"\\]|\\.)*)"', a.get("data", ""))) or a.get("data", "").strip('"'))
            return out
        except Exception:  # noqa: BLE001  (try the other resolver)
            continue
    raise RuntimeError("DNS could not be read just now")


def register(app, *, store, settings, P: str, guard, client_ip, limiter, money) -> object:
    """Accounts routes under P/acct/api. ``money`` carries what Send provides: payto, unique(), pay_info(), find_payment()."""
    for stmt in SCHEMA.strip().split(";"):
        if stmt.strip():
            store.x(stmt)
    have_cols = {r["name"] for r in store.q("PRAGMA table_info(acct)")}
    for col in ("recv_pub", "recv_priv", "ctl_pub"):      # the receiving key: public half in the clear, private half sealed with the vault key;
        # ctl_pub: the account's machine key (Ed25519, made in the browser from the vault key). Machines check it themselves.
        if col not in have_cols:
            store.x(f"ALTER TABLE acct ADD COLUMN {col} TEXT")
    for stmt in TEAM_SCHEMA.strip().split(";"):
        if stmt.strip():
            store.x(stmt)
    api = P + "/acct/api"
    cookie = "__Host-innernet_acct" if settings.cookie_secure else "innernet_acct"
    pepper = hashlib.sha256(b"innernet-acct-salt" + str(settings.db_path).encode() + secrets.token_bytes(0)).digest()
    lock = threading.Lock()
    lookup = getattr(app.state, "txt_lookup", None) or txt_lookup
    app.state.acct_txt = lambda name: (getattr(app.state, "txt_lookup", None) or lookup)(name)
    checking = {"at": 0}

    # ---- helpers -------------------------------------------------------------------------------

    async def body(request: Request, most: int = 256 << 10) -> dict:
        raw = await request.body()
        if len(raw) > most:
            raise HTTPException(413, "request too large")
        try:
            d = json.loads(raw or b"{}")
        except ValueError:
            raise HTTPException(422, "not JSON")
        if not isinstance(d, dict):
            raise HTTPException(422, "not an object")
        return d

    def acct_row(aid: int):
        r = store.one("SELECT * FROM acct WHERE id=?", (aid,))
        return dict(r) if r else None

    def by_name(name: str):
        r = store.one("SELECT * FROM acct WHERE name=?", (name,))
        return dict(r) if r else None

    def shown(a: dict) -> str:
        return "@" + a["name"] if a["kind"] == "person" else a["name"]

    def company_of(a: dict) -> dict | None:
        return a if a["kind"] == "company" else acct_row(a["company"]) if a["kind"] == "member" and a["company"] else None

    def payer_of(a: dict) -> dict:
        """Who pays: a member's company, otherwise the account itself."""
        return company_of(a) if a["kind"] == "member" else a

    def balance(aid: int) -> int:
        return store.one("SELECT COALESCE(SUM(micro),0) AS n FROM acct_ledger WHERE acct=?", (aid,))["n"]

    def asked_back(aid: int) -> int:
        return store.one("SELECT COALESCE(SUM(micro),0) AS n FROM acct_refunds WHERE acct=? AND state='asked'", (aid,))["n"]

    def usage(aid: int, mon: str | None = None) -> dict:
        out = {app_: {"micro": 0, "bytes": 0, "sends": 0} for app_ in APPS}
        for r in store.q("SELECT app, micro, bytes, sends FROM acct_usage WHERE acct=? AND month=?", (aid, mon or month())):
            out[r["app"]] = {"micro": r["micro"], "bytes": r["bytes"], "sends": r["sends"]}
        return out

    def use(aid: int, app_: str, micro: int = 0, nbytes: int = 0, sends: int = 0) -> None:
        store.x("INSERT INTO acct_usage(acct, month, app, micro, bytes, sends) VALUES (?,?,?,?,?,?) ON CONFLICT(acct, month, app) DO UPDATE SET "
                "micro=micro+excluded.micro, bytes=bytes+excluded.bytes, sends=sends+excluded.sends", (aid, month(), app_, micro, nbytes, sends))

    def limits_of(a: dict) -> dict:
        try:
            v = json.loads(a.get("limits") or "{}")
        except ValueError:
            v = {}
        return {"usdc_month": v.get("usdc_month"), "gb_month": v.get("gb_month"), "apps": v.get("apps") or {}}

    def rules_of(company: dict) -> dict:
        """What a company asks of every send its members make. Kept with the company's own account."""
        try:
            v = json.loads(company.get("limits") or "{}")
        except ValueError:
            v = {}
        r = v.get("rules") or {}
        return {"keep_days_max": r.get("keep_days_max"), "view_only": bool(r.get("view_only")), "outside": r.get("outside", True) is not False}

    def verified(a: dict | None) -> bool:
        return bool(a and a["kind"] == "company" and a["verified"] and a["status"] == "active")

    def keys_in(d: dict, need_vault: bool = True) -> dict:
        """The values a browser sends when it sets a password: a salt, a password proof, the wrapped vault key,
        and the same two for the recovery code."""
        out = {"salt": b64u(unb64u(d.get("salt"), 16)), "auth_hash": sha(unb64u(d.get("auth"), 32))}
        if need_vault:
            out["vault"] = b64u(unb64u(d.get("vault"), most=128))
            out["rec_hash"] = sha(unb64u(d.get("rec_auth"), 32))
            out["rec_vault"] = b64u(unb64u(d.get("rec_vault"), most=128))
        return out

    def display_in(d: dict, most: int = 80) -> str:
        t = re.sub(r"[\x00-\x1f<>]", " ", str(d.get("display") or "")).strip()
        t = " ".join(t.split())[:most]
        if len(t) < 2:
            raise HTTPException(422, "add a name to show (at least 2 characters)")
        return t

    def name_free(name: str) -> bool:
        r = store.one("SELECT status, removed_at FROM acct WHERE name=?", (name,))
        return r is None

    def me(a: dict) -> dict:
        comp = company_of(a)
        pays = payer_of(a)
        out = {"name": a["name"], "shown": shown(a), "kind": a["kind"], "display": a["display"], "created": a["created"],
               "must_change": bool(a["must_change"]), "has_vault": bool(a["vault"]),
               "verified": verified(comp), "company": comp["name"] if comp and a["kind"] == "member" else None,
               "company_display": comp["display"] if comp and a["kind"] == "member" else None,
               "balance": usdc(balance(pays["id"])) if pays else "0.000000", "pays": shown(pays) if pays else None,
               "usage": {k: {**v, "usdc": usdc(v["micro"])} for k, v in usage(a["id"]).items()}}
        if a["kind"] == "member":
            lim = limits_of(a)
            out["limits"] = {"usdc_month": usdc(lim["usdc_month"]) if lim["usdc_month"] is not None else None,
                             "gb_month": lim["gb_month"], "apps": {k: usdc(v) for k, v in lim["apps"].items() if v is not None}}
        out["recv_pub"], out["recv_priv"] = a.get("recv_pub"), a.get("recv_priv")
        out["ctl_pub"] = a.get("ctl_pub")
        if comp is not None:
            out["rules"] = rules_of(comp)
        if a["kind"] == "company":
            out["record"] = {"host": "_innernet." + a["name"], "value": "innernet-verify=" + (a["token"] or ""), "checked_at": a["checked_at"]}
        return out

    # ---- sessions --------------------------------------------------------------------------------

    def start_session(response, aid: int, scope: str = "full") -> None:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        ttl = FIRST_TTL if scope != "full" else SESSION_TTL
        store.x("INSERT INTO acct_sessions(token_hash, acct, created, expires, scope) VALUES (?,?,?,?,?)", (sha(token.encode()), aid, now, now + ttl, scope))
        response.set_cookie(cookie, token, max_age=ttl, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")

    def session(request: Request, scope: str = "full") -> dict | None:
        token = request.cookies.get(cookie)
        if not token:
            return None
        s = store.one("SELECT acct, scope FROM acct_sessions WHERE token_hash=? AND expires>?", (sha(token.encode()), int(time.time())))
        if s is None or (scope == "full" and s["scope"] != "full"):
            return None
        a = acct_row(s["acct"])
        return a if a and a["status"] == "active" else None

    def need(request: Request, scope: str = "full") -> dict:
        a = session(request, scope)
        if a is None:
            raise HTTPException(401, "sign in first")
        return a

    def end_sessions(aid: int) -> None:
        store.x("DELETE FROM acct_sessions WHERE acct=?", (aid,))

    def json_with_session(data: dict, aid: int, scope: str = "full") -> JSONResponse:
        resp = JSONResponse(data)
        start_session(resp, aid, scope)
        return resp

    def check_password(a: dict, auth) -> None:
        now = int(time.time())
        if a["locked_until"] > now:
            raise HTTPException(429, f"too many wrong passwords; try again in {max(1, (a['locked_until'] - now) // 60)} minutes")
        if not hmac.compare_digest(sha(unb64u(auth, 32)), a["auth_hash"]):
            fails = a["fails"] + 1
            store.x("UPDATE acct SET fails=?, locked_until=? WHERE id=?", (0 if fails >= LOCK_AFTER else fails, now + LOCK_FOR if fails >= LOCK_AFTER else 0, a["id"]))
            raise HTTPException(403, "wrong name or password")
        if a["fails"]:
            store.x("UPDATE acct SET fails=0 WHERE id=?", (a["id"],))

    # ---- names and salts -----------------------------------------------------------------------

    @app.get(api + "/name")
    def name_check(request: Request, name: str = ""):
        limiter.check("acct-name", client_ip(request), 300, 3600)
        kind, n = classify(name)
        a = by_name(n)
        fake = b64u(hmac.new(pepper, n.encode(), hashlib.sha256).digest()[:16])
        free = a is None and not (kind == "person" and n in RESERVED)
        return {"name": n, "kind": kind, "free": free, "salt": a["salt"] if a else fake}

    # ---- a person signs up -----------------------------------------------------------------------

    @app.post(api + "/signup")
    async def signup(request: Request):
        guard(request)
        limiter.check("acct-signup", client_ip(request), 20, DAY)
        d = await body(request)
        kind, n = classify(d.get("name"))
        if kind != "person":
            raise HTTPException(422, "a personal name is 3 to 20 letters, digits or _; a company signs up with its website")
        if n in RESERVED or not name_free(n):
            raise HTTPException(409, "that name is taken")
        k = keys_in(d)
        now = int(time.time())
        try:
            store.x("INSERT INTO acct(name, kind, display, salt, auth_hash, vault, rec_hash, rec_vault, created) VALUES (?,?,?,?,?,?,?,?,?)",
                    (n, "person", display_in(d), k["salt"], k["auth_hash"], k["vault"], k["rec_hash"], k["rec_vault"], now))
        except Exception:  # noqa: BLE001
            raise HTTPException(409, "that name is taken")
        a = by_name(n)
        return json_with_session({"me": me(a), "vault": a["vault"]}, a["id"])

    # ---- a company claims its website --------------------------------------------------------------

    @app.post(api + "/company/claim")
    async def company_claim(request: Request):
        guard(request)
        limiter.check("acct-claim", client_ip(request), 20, DAY)
        d = await body(request)
        kind, n = classify(d.get("name"))
        if kind != "company":
            raise HTTPException(422, "a company signs up with its website, such as example.com")
        if not name_free(n):
            raise HTTPException(409, "that website already has an account")
        k = keys_in(d)
        cid, token = secrets.token_hex(16), secrets.token_hex(16)
        now = int(time.time())
        store.x("DELETE FROM acct_claims WHERE created<?", (now - CLAIM_TTL,))
        if store.one("SELECT COUNT(*) AS n FROM acct_claims WHERE domain=?", (n,))["n"] >= 5:
            raise HTTPException(429, "too many claims for this website are waiting; try again tomorrow")
        store.x("INSERT INTO acct_claims(id, domain, token, data, created) VALUES (?,?,?,?,?)",
                (cid, n, token, json.dumps({**k, "display": display_in(d)}), now))
        return {"claim": cid, "name": n, "record": {"host": "_innernet." + n, "type": "TXT", "value": "innernet-verify=" + token},
                "expires": now + CLAIM_TTL}

    def txt_has(domain: str, token: str) -> bool:
        want = "innernet-verify=" + token
        for host in ("_innernet." + domain, domain):
            try:
                if any(want in t.replace(" ", "") for t in app.state.acct_txt(host)):
                    return True
            except Exception:  # noqa: BLE001
                continue
        return False

    @app.post(api + "/company/verify")
    async def company_verify(request: Request):
        guard(request)
        limiter.check("acct-verify", client_ip(request), 120, 3600)
        d = await body(request)
        c = store.one("SELECT * FROM acct_claims WHERE id=?", (str(d.get("claim") or ""),))
        if c is None or c["created"] < time.time() - CLAIM_TTL:
            raise HTTPException(404, "that claim has expired; start again")
        if not name_free(c["domain"]):
            raise HTTPException(409, "that website already has an account")
        if not txt_has(c["domain"], c["token"]):
            raise HTTPException(409, "the TXT record is not there yet. DNS changes can take up to an hour to show; check the host name and value, then try again")
        k = json.loads(c["data"])
        now = int(time.time())
        try:
            store.x("INSERT INTO acct(name, kind, display, salt, auth_hash, vault, rec_hash, rec_vault, created, verified, checked_at, token) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (c["domain"], "company", k["display"], k["salt"], k["auth_hash"], k["vault"],
                                                         k["rec_hash"], k["rec_vault"], now, now, now, c["token"]))
        except Exception:  # noqa: BLE001
            raise HTTPException(409, "that website already has an account")
        store.x("DELETE FROM acct_claims WHERE domain=?", (c["domain"],))
        a = by_name(c["domain"])
        return json_with_session({"me": me(a), "vault": a["vault"]}, a["id"])

    def recheck(force: int = 0) -> None:
        """Companies keep their tick only while their TXT record stays: checked monthly, daily once it is missing."""
        now = int(time.time())
        rows = store.q("SELECT id, name, token, verified, checked_at FROM acct WHERE kind='company' AND status='active' AND "
                       "(id=? OR (verified>0 AND checked_at<?) OR (verified=0 AND checked_at<?)) LIMIT 50", (force, now - RECHECK, now - DAY))
        for r in rows:
            ok = txt_has(r["name"], r["token"] or "")
            store.x("UPDATE acct SET verified=?, checked_at=? WHERE id=?", ((r["verified"] or now) if ok else 0, now, r["id"]))

    def recheck_soon() -> None:
        if time.time() - checking["at"] > 3600:
            checking["at"] = time.time()
            threading.Thread(target=recheck, daemon=True).start()

    @app.post(api + "/company/recheck")
    async def company_recheck(request: Request):
        guard(request)
        a = need(request)
        if a["kind"] != "company":
            raise HTTPException(403, "only the company account can do this")
        limiter.check("acct-recheck", client_ip(request), 30, 3600)
        recheck(force=a["id"])
        return {"me": me(acct_row(a["id"]))}

    # ---- signing in, out, and changing keys --------------------------------------------------------

    @app.post(api + "/login")
    async def login(request: Request):
        guard(request)
        limiter.check("acct-login", client_ip(request), 60, 3600)
        d = await body(request)
        _, n = classify(d.get("name"))
        a = by_name(n)
        if a is None or a["status"] != "active":
            unb64u(d.get("auth"), 32)
            raise HTTPException(403, "wrong name or password")
        check_password(a, d.get("auth"))
        recheck_soon()
        if a["must_change"]:
            return json_with_session({"me": me(a), "vault": None, "must_change": True}, a["id"], scope="first")
        return json_with_session({"me": me(a), "vault": a["vault"]}, a["id"])

    @app.post(api + "/logout")
    async def logout(request: Request):
        guard(request)
        token = request.cookies.get(cookie)
        if token:
            store.x("DELETE FROM acct_sessions WHERE token_hash=?", (sha(token.encode()),))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(cookie, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
        return resp

    @app.get(api + "/me")
    def whoami(request: Request):
        a = session(request) or session(request, scope="first")
        if a is None:
            return {"me": None}
        return {"me": me(a)}

    @app.post(api + "/first")
    async def first(request: Request):
        """A member's first sign-in with the temporary password the company gave: they choose their own, and get
        their own vault and recovery code."""
        guard(request)
        a = need(request, scope="first")
        if not a["must_change"]:
            raise HTTPException(409, "this account already has its own password")
        k = keys_in(await body(request))
        store.x("UPDATE acct SET salt=?, auth_hash=?, vault=?, rec_hash=?, rec_vault=?, must_change=0 WHERE id=?",
                (k["salt"], k["auth_hash"], k["vault"], k["rec_hash"], k["rec_vault"], a["id"]))
        store.x("DELETE FROM acct_items WHERE acct=?", (a["id"],))          # what an earlier vault sealed cannot be read any more
        end_sessions(a["id"])
        a = acct_row(a["id"])
        return json_with_session({"me": me(a), "vault": a["vault"]}, a["id"])

    @app.post(api + "/password")
    async def password(request: Request):
        guard(request)
        a = need(request)
        d = await body(request)
        check_password(a, d.get("auth"))
        k = {"salt": b64u(unb64u(d.get("salt"), 16)), "auth_hash": sha(unb64u(d.get("new_auth"), 32)), "vault": b64u(unb64u(d.get("vault"), most=128))}
        store.x("UPDATE acct SET salt=?, auth_hash=?, vault=? WHERE id=?", (k["salt"], k["auth_hash"], k["vault"], a["id"]))
        end_sessions(a["id"])
        return json_with_session({"me": me(acct_row(a["id"]))}, a["id"])

    @app.post(api + "/recovery")
    async def new_recovery(request: Request):
        guard(request)
        a = need(request)
        d = await body(request)
        check_password(a, d.get("auth"))
        store.x("UPDATE acct SET rec_hash=?, rec_vault=? WHERE id=?", (sha(unb64u(d.get("rec_auth"), 32)), b64u(unb64u(d.get("rec_vault"), most=128)), a["id"]))
        return {"ok": True}

    @app.post(api + "/recover")
    async def recover(request: Request):
        """With the recovery code: the wrapped vault key, and a short-lived permission to set a new password."""
        guard(request)
        limiter.check("acct-recover", client_ip(request), 30, 3600)
        d = await body(request)
        _, n = classify(d.get("name"))
        a = by_name(n)
        now = int(time.time())
        if a is None or a["status"] != "active" or not a["rec_hash"]:
            raise HTTPException(403, "wrong name or recovery code")
        if a["locked_until"] > now:
            raise HTTPException(429, "too many wrong tries; try again later")
        if not hmac.compare_digest(sha(unb64u(d.get("rec_auth"), 32)), a["rec_hash"]):
            fails = a["fails"] + 1
            store.x("UPDATE acct SET fails=?, locked_until=? WHERE id=?", (0 if fails >= LOCK_AFTER else fails, now + LOCK_FOR if fails >= LOCK_AFTER else 0, a["id"]))
            raise HTTPException(403, "wrong name or recovery code")
        token = secrets.token_urlsafe(32)
        store.x("DELETE FROM acct_resets WHERE expires<?", (now,))
        store.x("INSERT INTO acct_resets(token_hash, acct, expires) VALUES (?,?,?)", (sha(token.encode()), a["id"], now + RESET_TTL))
        return {"token": token, "rec_vault": a["rec_vault"]}

    @app.post(api + "/reset")
    async def reset(request: Request):
        """After the recovery code: a new password and a new recovery code (the used one stops working)."""
        guard(request)
        d = await body(request)
        r = store.one("SELECT acct FROM acct_resets WHERE token_hash=? AND expires>?", (sha(str(d.get("token") or "").encode()), int(time.time())))
        if r is None:
            raise HTTPException(403, "that recovery has expired; start again")
        k = keys_in(d)
        store.x("UPDATE acct SET salt=?, auth_hash=?, vault=?, rec_hash=?, rec_vault=?, must_change=0, fails=0, locked_until=0 WHERE id=?",
                (k["salt"], k["auth_hash"], k["vault"], k["rec_hash"], k["rec_vault"], r["acct"]))
        store.x("DELETE FROM acct_resets WHERE acct=?", (r["acct"],))
        end_sessions(r["acct"])
        a = acct_row(r["acct"])
        return json_with_session({"me": me(a), "vault": a["vault"]}, a["id"])

    # ---- the vault: what the user saved, sealed in the browser -------------------------------------

    ITEM = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

    @app.get(api + "/items")
    def items(request: Request):
        a = need(request)
        return {"items": [dict(r) for r in store.q("SELECT id, blob, updated FROM acct_items WHERE acct=? ORDER BY updated", (a["id"],))]}

    @app.post(api + "/items")
    async def put_items(request: Request):
        guard(request)
        a = need(request)
        d = await body(request, most=4 << 20)
        got = d.get("items")
        if not isinstance(got, list) or len(got) > 500:
            raise HTTPException(422, "items is a list of at most 500")
        have = store.one("SELECT COUNT(*) AS n FROM acct_items WHERE acct=?", (a["id"],))["n"]
        now = int(time.time())
        for it in got:
            iid, blob = str((it or {}).get("id") or ""), str((it or {}).get("blob") or "")
            if not ITEM.match(iid) or not blob or len(blob) > ITEM_MOST:
                raise HTTPException(422, "each item has an id and a sealed blob of at most 64 KB")
            unb64u(blob, most=ITEM_MOST)
            if store.one("SELECT 1 AS x FROM acct_items WHERE acct=? AND id=?", (a["id"], iid)) is None:
                if have >= ITEMS_MOST:
                    raise HTTPException(507, "this account holds the most items it can")
                have += 1
            store.x("INSERT INTO acct_items(acct, id, blob, updated) VALUES (?,?,?,?) ON CONFLICT(acct, id) DO UPDATE SET blob=excluded.blob, updated=excluded.updated",
                    (a["id"], iid, blob, now))
        return {"ok": True, "count": have}

    @app.delete(api + "/items/{iid}")
    def drop_item(iid: str, request: Request):
        guard(request)
        a = need(request)
        store.x("DELETE FROM acct_items WHERE acct=? AND id=?", (a["id"], iid))
        return {"ok": True}

    # ---- balance -----------------------------------------------------------------------------------

    def ledger_rows(aid: int, most: int = 100) -> list[dict]:
        out = []
        for r in store.q("SELECT l.id, l.ts, l.micro, l.kind, l.ref, l.note, l.app, m.name AS member FROM acct_ledger l "
                         "LEFT JOIN acct m ON m.id = l.member WHERE l.acct=? ORDER BY l.id DESC LIMIT ?", (aid, most)):
            out.append({**dict(r), "usdc": usdc(r["micro"])})
        return out

    @app.get(api + "/balance")
    def get_balance(request: Request):
        a = need(request)
        pays = payer_of(a)
        if a["kind"] == "member":
            return {"balance": usdc(balance(pays["id"])), "pays": shown(pays), "member": True, "ledger": [], "topups": []}
        return {"balance": usdc(balance(a["id"])), "pays": shown(a), "member": False, "ledger": ledger_rows(a["id"]),
                "topups": [{"amount": usdc(r["amount"]), "micro": r["amount"], "pay_by": r["pay_by"]} for r in
                           store.q("SELECT amount, pay_by FROM acct_topups WHERE acct=? AND done=0 AND pay_by>? ORDER BY created DESC", (a["id"], int(time.time()) - 900))]}

    def owner_only(a: dict) -> None:
        if a["kind"] == "member":
            raise HTTPException(403, "your company manages this balance")

    @app.post(api + "/topup")
    async def topup(request: Request):
        guard(request)
        a = need(request)
        owner_only(a)
        if not money.payto():
            raise HTTPException(503, "payments are switched off on this registry")
        d = await body(request)
        try:
            want = int(round(float(str(d.get("usdc"))) * 1_000_000))
        except ValueError:
            raise HTTPException(422, "usdc is an amount, such as 10")
        if not TOPUP_LEAST <= want <= TOPUP_MOST:
            raise HTTPException(422, f"top up between {usdc(TOPUP_LEAST)} and {usdc(TOPUP_MOST)} USDC")
        limiter.check("acct-topup", client_ip(request), 30, 3600)
        now = int(time.time())
        amount = money.unique(want)
        store.x("INSERT INTO acct_topups(amount, acct, created, pay_by) VALUES (?,?,?,?)", (amount, a["id"], now, now + TOPUP_WINDOW))
        return {"pay": money.pay_info(amount, now + TOPUP_WINDOW)}

    def credit(row: dict, found, now: int) -> bool:
        try:
            store.x("INSERT INTO send_payments(tx, file, amount, payer, ts, what) VALUES (?,?,?,?,?,?)", (found[0], "topup", row["amount"], found[1], now, "topup"))
        except Exception:  # noqa: BLE001  (counted already)
            return False
        store.x("UPDATE acct_topups SET done=1, tx=? WHERE amount=?", (found[0], row["amount"]))
        store.x("INSERT INTO acct_ledger(acct, ts, micro, kind, ref, note) VALUES (?,?,?,?,?,?)",
                (row["acct"], now, row["amount"], "topup", found[0], "USDC on Base"))
        return True

    @app.post(api + "/topup/check")
    async def topup_check(request: Request):
        guard(request)
        a = need(request)
        d = await body(request)
        tx = str(d.get("tx") or "").lower()
        if tx and not re.fullmatch(r"0x[0-9a-f]{64}", tx):
            raise HTTPException(422, "tx must be a transaction hash")
        limiter.check("acct-pay", client_ip(request), 600, 3600)
        now = int(time.time())
        rows = [dict(r) for r in store.q("SELECT * FROM acct_topups WHERE acct=? AND done=0 AND pay_by>? ORDER BY created DESC", (a["id"], now - 6 * 3600))]
        if d.get("micro"):
            rows = [r for r in rows if r["amount"] == int(d["micro"])] or rows
        got = None
        for r in rows:
            found = money.find_payment(r["amount"], tx or None)
            if found and credit(r, found, now):
                got = r["amount"]
                break
        return {"credited": usdc(got) if got else None, "balance": usdc(balance(a["id"]))}

    def sweep_topups() -> None:
        """Payments made in time are counted even when the page was closed."""
        now = int(time.time())
        for r in store.q("SELECT * FROM acct_topups WHERE done=0 AND pay_by>? LIMIT 20", (now - 6 * 3600,)):
            try:
                found = money.find_payment(r["amount"], None)
            except Exception:  # noqa: BLE001
                continue
            if found:
                credit(dict(r), found, now)

    @app.post(api + "/refund")
    async def ask_refund(request: Request):
        """A balance is spent on INNERNET; it is not paid back."""
        raise HTTPException(410, "INNERNET does not refund balances. A balance is spent on sends and other uses.")

    @app.post(api + "/ctl")
    async def set_ctl(request: Request):
        """The account's machine key: the browser makes it from the vault key and tells it here once. Machines
        keep the key they first saw and accept settings only when it signed them."""
        guard(request)
        a = need(request)
        pub = str((await body(request)).get("pub") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", pub):
            raise HTTPException(422, "pub: 64 hex characters (an Ed25519 public key)")
        store.x("UPDATE acct SET ctl_pub=? WHERE id=?", (pub, a["id"]))
        return {"ok": True}

    # ---- spending, for Send and later apps ---------------------------------------------------------

    def quota_check(a: dict, app_: str, micro: int, nbytes: int) -> None:
        """A member's monthly limits, set by the company. Raises when this would go over one."""
        if a["kind"] != "member":
            return
        lim, u = limits_of(a), usage(a["id"])
        spent = sum(v["micro"] for v in u.values())
        sent = sum(v["bytes"] for v in u.values())
        if lim["usdc_month"] is not None and spent + micro > int(lim["usdc_month"]):
            raise HTTPException(402, f"that would pass your monthly limit of {usdc(int(lim['usdc_month']))} USDC set by your company")
        if lim["apps"].get(app_) is not None and u[app_]["micro"] + micro > int(lim["apps"][app_]):
            raise HTTPException(402, f"that would pass your monthly limit for this app, {usdc(int(lim['apps'][app_]))} USDC, set by your company")
        if lim["gb_month"] is not None and sent + nbytes > float(lim["gb_month"]) * (1 << 30):
            raise HTTPException(402, f"that would pass your monthly limit of {lim['gb_month']} GB set by your company")

    def charge(a: dict, micro: int, kind: str, ref: str, app_: str = "send", nbytes: int = 0) -> None:
        """Take micro from the balance that pays for this account (its company's, for a member). Raises when it cannot."""
        quota_check(a, app_, micro, nbytes)
        pays = payer_of(a)
        if pays is None or pays["status"] != "active":
            raise HTTPException(402, "this account has no balance to pay from")
        with lock:
            have = balance(pays["id"]) - asked_back(pays["id"])
            if have < micro:
                raise HTTPException(402, f"the balance is {usdc(max(0, have))} USDC; this needs {usdc(micro)}")
            store.x("INSERT INTO acct_ledger(acct, ts, micro, kind, ref, note, member, app) VALUES (?,?,?,?,?,?,?,?)",
                    (pays["id"], int(time.time()), -micro, kind, ref, None, a["id"] if a["id"] != pays["id"] else None, app_))
        use(a["id"], app_, micro=micro)

    def note_send(a: dict, nbytes: int, app_: str = "send") -> None:
        use(a["id"], app_, nbytes=nbytes, sends=1)

    def label(aid: int | None) -> dict | None:
        """How a send's account is shown to its receiver: the name, and a tick for a company whose website is proven."""
        a = acct_row(aid) if aid else None
        if a is None or a["status"] not in ("active", "removed"):
            return None
        return {"name": shown(a), "display": a["display"], "verified": verified(company_of(a)) if a["kind"] != "person" else False,
                "company": company_of(a)["display"] if a["kind"] == "member" and company_of(a) else None}

    # ---- a company and its members -----------------------------------------------------------------

    def company_only(request: Request) -> dict:
        a = need(request)
        if a["kind"] != "company":
            raise HTTPException(403, "only the company account can do this")
        return a

    def member(company: dict, local: str) -> dict:
        m = by_name(f"{local}@{company['name']}")
        if m is None or m["company"] != company["id"] or m["status"] == "removed":
            raise HTTPException(404, "no such member")
        return m

    @app.get(api + "/company")
    def company_view(request: Request):
        c = company_only(request)
        mon = month()
        rows = []
        for m in store.q("SELECT * FROM acct WHERE company=? AND kind='member' AND status!='removed' ORDER BY name", (c["id"],)):
            m = dict(m)
            lim = limits_of(m)
            rows.append({"name": m["name"], "local": m["name"].split("@")[0], "display": m["display"], "created": m["created"],
                         "first_sign_in_done": not m["must_change"],
                         "usage": {k: {**v, "usdc": usdc(v["micro"])} for k, v in usage(m["id"], mon).items()},
                         "limits": {"usdc_month": usdc(lim["usdc_month"]) if lim["usdc_month"] is not None else None, "gb_month": lim["gb_month"],
                                    "apps": {k: usdc(v) for k, v in lim["apps"].items() if v is not None}}})
        return {"me": me(c), "members": rows, "month": mon, "apps": list(APPS)}

    @app.post(api + "/company/members")
    async def add_member(request: Request):
        """The company makes a member with a temporary password, chosen and turned into keys in the admin's browser.
        At their first sign-in the member chooses their own."""
        guard(request)
        c = company_only(request)
        if not verified(c):
            raise HTTPException(409, "the website's TXT record must be in place before members can be added")
        d = await body(request)
        local = str(d.get("local") or "").strip().lower()
        if not LOCAL.match(local):
            raise HTTPException(422, "a member name is 2 to 30 letters, digits or _")
        name = f"{local}@{c['name']}"
        old = by_name(name)
        if old is not None:
            if old["status"] != "removed" or old["removed_at"] > time.time() - 365 * DAY:
                raise HTTPException(409, "that member name is in use, or was removed less than a year ago")
            store.x("UPDATE acct SET name=? WHERE id=?", (f"{name}#{old['id']}", old["id"]))
        if store.one("SELECT COUNT(*) AS n FROM acct WHERE company=? AND status!='removed'", (c["id"],))["n"] >= 500:
            raise HTTPException(429, "a company has at most 500 members")
        k = keys_in(d, need_vault=False)
        store.x("INSERT INTO acct(name, kind, display, company, salt, auth_hash, created, must_change) VALUES (?,?,?,?,?,?,?,1)",
                (name, "member", display_in(d), c["id"], k["salt"], k["auth_hash"], int(time.time())))
        return {"ok": True, "name": name}

    @app.post(api + "/company/members/{local}/reset")
    async def reset_member(local: str, request: Request):
        """A new temporary password for a member who lost theirs. Their saved vault cannot be read with it: they start
        a new one at their next sign-in, unless they use their own recovery code instead."""
        guard(request)
        c = company_only(request)
        m = member(c, local)
        k = keys_in(await body(request), need_vault=False)
        store.x("UPDATE acct SET salt=?, auth_hash=?, must_change=1, fails=0, locked_until=0 WHERE id=?", (k["salt"], k["auth_hash"], m["id"]))
        end_sessions(m["id"])
        return {"ok": True}

    @app.post(api + "/company/members/{local}/limits")
    async def member_limits(local: str, request: Request):
        guard(request)
        c = company_only(request)
        m = member(c, local)
        d = await body(request)

        def amount(v):
            if v in (None, ""):
                return None
            try:
                x = int(round(float(str(v)) * 1_000_000))
            except ValueError:
                raise HTTPException(422, "a limit is an amount, or empty for none")
            if x < 0:
                raise HTTPException(422, "a limit cannot be negative")
            return x

        gb = d.get("gb_month")
        if gb not in (None, ""):
            try:
                gb = float(gb)
            except (TypeError, ValueError):
                raise HTTPException(422, "a GB limit is a number")
            if gb < 0:
                raise HTTPException(422, "a limit cannot be negative")
        else:
            gb = None
        apps = {k: amount(v) for k, v in (d.get("apps") or {}).items() if k in APPS}
        store.x("UPDATE acct SET limits=? WHERE id=?", (json.dumps({"usdc_month": amount(d.get("usdc_month")), "gb_month": gb, "apps": apps}), m["id"]))
        return {"ok": True}

    @app.post(api + "/company/members/{local}/remove")
    async def remove_member(local: str, request: Request):
        guard(request)
        c = company_only(request)
        m = member(c, local)
        store.x("UPDATE acct SET status='removed', removed_at=? WHERE id=?", (int(time.time()), m["id"]))
        store.x("DELETE FROM acct_items WHERE acct=?", (m["id"],))
        end_sessions(m["id"])
        return {"ok": True}

    # ---- the company space: people, drops, rules, log --------------------------------------------------

    def team_of(a: dict) -> dict:
        """The company an account belongs to (a member's, or the company itself), proven and active."""
        c = company_of(a)
        if c is None:
            raise HTTPException(403, "only a company and its members have a company space")
        if not verified(c):
            raise HTTPException(409, "the company's DNS record was not found at the last check, so its space is paused")
        return c

    def people_of(c: dict) -> list[dict]:
        rows = [c] + [dict(r) for r in store.q("SELECT * FROM acct WHERE company=? AND kind='member' AND status='active' ORDER BY display", (c["id"],))]
        return rows

    @app.post(api + "/recv")
    async def set_recv(request: Request):
        """This account's receiving key: made in the browser. The private half arrives sealed with the vault key."""
        guard(request)
        a = need(request)
        d = await body(request)
        pub = b64u(unb64u(d.get("pub"), 65))
        priv = b64u(unb64u(d.get("priv"), most=1024))
        store.x("UPDATE acct SET recv_pub=?, recv_priv=? WHERE id=?", (pub, priv, a["id"]))
        return {"ok": True}

    @app.get(api + "/people")
    def people(request: Request):
        a = need(request)
        c = team_of(a)
        out = []
        for p in people_of(c):
            if p["id"] == a["id"]:
                continue
            out.append({"name": p["name"], "shown": shown(p), "display": p["display"], "kind": p["kind"], "pub": p.get("recv_pub"),
                        "ready": bool(p.get("recv_pub")) and not p["must_change"]})
        return {"company": c["name"], "company_display": c["display"], "people": out, "rules": rules_of(c)}

    @app.post(api + "/drops")
    async def make_drops(request: Request):
        """After the sender's browser made a send, it leaves its link and PIN, sealed to each receiver's key, in their Received list."""
        guard(request)
        a = need(request)
        c = team_of(a)
        limiter.check("acct-drop", client_ip(request), 2000, 86400)
        d = await body(request, most=256 << 10)
        fid = str(d.get("file") or "")
        if not re.fullmatch(r"[0-9a-f]{32}", fid):
            raise HTTPException(422, "file is the id of a send")
        f = store.one("SELECT account, size, kind, state FROM send_files WHERE id=?", (fid,))
        if f is None or f["account"] != a["id"]:
            raise HTTPException(404, "that send is not yours")
        got = d.get("to")
        if not isinstance(got, list) or not 1 <= len(got) <= 50:
            raise HTTPException(422, "to is a list of 1 to 50 people")
        now, made = int(time.time()), []
        for t in got:
            name, env = str((t or {}).get("name") or "").lower(), str((t or {}).get("envelope") or "")
            p = by_name(name)
            if p is None or p["status"] != "active" or (p["id"] != c["id"] and p["company"] != c["id"]) or p["id"] == a["id"]:
                raise HTTPException(404, f"{name} is not in {c['display']}")
            if not p.get("recv_pub"):
                raise HTTPException(409, f"{name} has not signed in yet, so there is no key to seal to")
            if not env or len(env) > ENVELOPE_MOST:
                raise HTTPException(422, "each person needs a sealed envelope of at most 4 KB")
            unb64u(env, most=ENVELOPE_MOST)
            did = secrets.token_hex(16)
            store.x("INSERT INTO acct_drops(id, company, sender, to_acct, file, envelope, size, kind, created) VALUES (?,?,?,?,?,?,?,?,?)",
                    (did, c["id"], a["id"], p["id"], fid, env, int(f["size"]), str(f["kind"] or "file"), now))
            made.append({"id": did, "to": p["name"]})
        return {"drops": made}

    def drop_row(r: dict, mine_in: bool) -> dict:
        f = store.one("SELECT state, expires_at, reason FROM send_files WHERE id=?", (r["file"],))
        other = acct_row(r["sender"] if mine_in else r["to_acct"])
        return {"id": r["id"], "file": r["file"], "size": r["size"], "kind": r["kind"], "created": r["created"], "opened": r["opened"],
                "who": shown(other) if other else "?", "who_display": other["display"] if other else "",
                "envelope": r["envelope"] if mine_in else None, "pub": acct_row(r["to_acct"]).get("recv_pub") if mine_in else None,
                "state": f["state"] if f else "dead", "expires_at": f["expires_at"] if f else 0, "reason": f["reason"] if f else "ended"}

    @app.get(api + "/drops")
    def list_drops(request: Request):
        a = need(request)
        got = [drop_row(dict(r), True) for r in store.q("SELECT * FROM acct_drops WHERE to_acct=? AND hidden_to=0 ORDER BY created DESC LIMIT 300", (a["id"],))]
        sent = [drop_row(dict(r), False) for r in store.q("SELECT * FROM acct_drops WHERE sender=? AND hidden_from=0 ORDER BY created DESC LIMIT 300", (a["id"],))]
        return {"received": got, "sent": sent, "new": sum(1 for x in got if not x["opened"] and x["state"] in ("live", "uploading"))}

    def own_drop(a: dict, did: str) -> dict:
        r = store.one("SELECT * FROM acct_drops WHERE id=?", (did,))
        if r is None or a["id"] not in (r["to_acct"], r["sender"]):
            raise HTTPException(404, "no such drop")
        return dict(r)

    @app.post(api + "/drops/{did}/opened")
    async def drop_opened(did: str, request: Request):
        guard(request)
        a = need(request)
        r = own_drop(a, did)
        if r["to_acct"] == a["id"] and not r["opened"]:
            store.x("UPDATE acct_drops SET opened=? WHERE id=?", (int(time.time()), did))
        return {"ok": True}

    @app.post(api + "/drops/{did}/hide")
    async def drop_hide(did: str, request: Request):
        guard(request)
        a = need(request)
        r = own_drop(a, did)
        store.x(f"UPDATE acct_drops SET {'hidden_to' if r['to_acct'] == a['id'] else 'hidden_from'}=1 WHERE id=?", (did,))
        return {"ok": True}

    @app.post(api + "/company/rules")
    async def company_rules(request: Request):
        guard(request)
        c = company_only(request)
        d = await body(request)
        keep = d.get("keep_days_max")
        if keep in (None, "", 0, "0"):
            keep = None
        else:
            try:
                keep = int(keep)
            except (TypeError, ValueError):
                raise HTTPException(422, "the longest keep is a number of days")
            if keep not in RULE_KEEP:
                raise HTTPException(422, "the longest keep is 1, 3, 7, 30, 90 or 365 days, or none")
        try:
            v = json.loads(c.get("limits") or "{}")
        except ValueError:
            v = {}
        v["rules"] = {"keep_days_max": keep, "view_only": bool(d.get("view_only")), "outside": d.get("outside", True) is not False}
        store.x("UPDATE acct SET limits=? WHERE id=?", (json.dumps(v), c["id"]))
        return {"ok": True, "rules": rules_of(acct_row(c["id"]))}

    @app.get(api + "/company/log")
    def company_log(request: Request):
        """Who sent what to whom inside the company, and when it was opened. Names, sizes and times: never contents."""
        c = company_only(request)
        out = []
        for r in store.q("SELECT d.created, d.opened, d.size, d.kind, s.name AS sender, t.name AS receiver FROM acct_drops d "
                         "JOIN acct s ON s.id=d.sender JOIN acct t ON t.id=d.to_acct WHERE d.company=? ORDER BY d.created DESC LIMIT 500", (c["id"],)):
            out.append(dict(r))
        return {"log": out}

    def send_rules(a: dict, keep: int, extras: dict, outside: bool) -> None:
        """A company's rules for its members' sends. Raises when a send breaks one."""
        if a["kind"] != "member":
            return
        c = company_of(a)
        if c is None:
            return
        r = rules_of(c)
        if r["keep_days_max"] and keep > int(r["keep_days_max"]) * DAY:
            raise HTTPException(422, f"{c['display']} keeps sends at most {r['keep_days_max']} days")
        if r["view_only"] and not extras.get("view_only"):
            raise HTTPException(422, f"{c['display']} asks for every send to be shown on screen only, with no download")
        if outside and not r["outside"]:
            raise HTTPException(403, f"{c['display']} allows sends only to people in the company")

    # ---- for the operator --------------------------------------------------------------------------

    def overview() -> dict:
        kinds = {r["kind"]: r["n"] for r in store.q("SELECT kind, COUNT(*) AS n FROM acct WHERE status='active' GROUP BY kind")}
        held = store.one("SELECT COALESCE(SUM(micro),0) AS n FROM acct_ledger")["n"]
        topped = store.one("SELECT COALESCE(SUM(micro),0) AS n FROM acct_ledger WHERE kind='topup'")["n"]
        spent = -store.one("SELECT COALESCE(SUM(micro),0) AS n FROM acct_ledger WHERE micro<0 AND kind!='refund'")["n"]
        rows = []
        for r in store.q("SELECT id, name, kind, display, created, status, verified FROM acct WHERE kind!='member' ORDER BY id DESC LIMIT 300"):
            rows.append({**dict(r), "shown": shown(dict(r)), "balance": usdc(balance(r["id"])),
                         "members": store.one("SELECT COUNT(*) AS n FROM acct WHERE company=? AND status!='removed'", (r["id"],))["n"]})
        refunds = [dict(r) | {"usdc": usdc(r["micro"]), "balance": usdc(balance(r["acct"]))} for r in
                   store.q("SELECT f.id, f.acct, f.ts, f.micro, f.note, f.state, f.done_ts, f.tx, a.name, a.kind FROM acct_refunds f "
                           "JOIN acct a ON a.id=f.acct ORDER BY f.state='asked' DESC, f.id DESC LIMIT 100")]
        return {"kinds": kinds, "held": usdc(held), "topped_up": usdc(topped), "spent": usdc(spent), "accounts": rows, "refunds": refunds}

    def refund_done(rid: int, action: str, tx: str = "") -> None:
        r = store.one("SELECT * FROM acct_refunds WHERE id=? AND state='asked'", (rid,))
        if r is None or action not in ("paid", "refuse"):
            raise HTTPException(422, "id of an open refund request, and action paid or refuse")
        if action == "paid":
            if tx and not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx):
                raise HTTPException(422, "tx must be a transaction hash")
            with lock:
                store.x("INSERT INTO acct_ledger(acct, ts, micro, kind, ref, note) VALUES (?,?,?,?,?,?)",
                        (r["acct"], int(time.time()), -r["micro"], "refund", tx or None, "refunded by the operator"))
        store.x("UPDATE acct_refunds SET state=?, done_ts=?, tx=? WHERE id=?", ("paid" if action == "paid" else "refused", int(time.time()), tx or None, rid))

    api_obj = type("Accounts", (), {})()
    api_obj.session = session
    api_obj.charge = charge
    api_obj.quota_check = quota_check
    api_obj.note_send = note_send
    api_obj.label = label
    api_obj.balance = balance
    api_obj.payer_of = payer_of
    api_obj.company_of = company_of
    api_obj.acct_row = acct_row
    api_obj.sweep = sweep_topups
    api_obj.recheck = recheck
    api_obj.overview = overview
    api_obj.refund_done = refund_done
    api_obj.usdc = usdc
    api_obj.send_rules = send_rules
    app.state.accounts = api_obj
    return api_obj
