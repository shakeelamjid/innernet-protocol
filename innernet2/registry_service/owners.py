"""Owner accounts: one person, many machines.

An owner is identified by the id of the first machine they set up (its provider id), so existing
data needs no migration: passkeys and web sessions already belong to that id. A machine joins an
owner when the signed-in owner enters its machine code (`machine_owner`). Machines of one owner may
share a payout contract; every machine still checks the owner's passkey itself before signing.
"""
from __future__ import annotations

import time

from .store import Store

SCHEMA = """
CREATE TABLE IF NOT EXISTS machine_checks (
  provider TEXT PRIMARY KEY,        -- asked to check now: "update", "payout" or "update,payout"
  what TEXT NOT NULL,
  asked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS machine_owner (
  provider TEXT PRIMARY KEY, owner TEXT NOT NULL, linked_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS machine_owner_by_owner ON machine_owner(owner);
CREATE TABLE IF NOT EXISTS key_backups (     -- encrypted with the owner's passphrase, the registry cannot open them
  provider TEXT PRIMARY KEY, blob TEXT NOT NULL, stored_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS machine_links (   -- a machine asking to join an INNERNET account, from the app
  code_hash TEXT PRIMARY KEY, poll_hash TEXT NOT NULL UNIQUE, provider TEXT NOT NULL, detected TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'waiting', acct INTEGER
);
CREATE TABLE IF NOT EXISTS machine_nonces (nonce TEXT PRIMARY KEY, seen_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tx_claims (
  network TEXT NOT NULL, tx TEXT NOT NULL, provider TEXT NOT NULL, claimed_at INTEGER NOT NULL,
  PRIMARY KEY (network, tx)
);
"""


def migrate(store: Store) -> None:
    for stmt in SCHEMA.strip().split(";"):
        if stmt.strip():
            store.x(stmt)


def owner_of(store: Store, pid: str) -> str:
    row = store.one("SELECT owner FROM machine_owner WHERE provider=?", (pid,))
    return row["owner"] if row else pid


def machines_of(store: Store, owner: str) -> list[str]:
    """Machines of an owner, oldest link first; the owner's own first machine leads."""
    linked = [r["provider"] for r in store.q("SELECT provider FROM machine_owner WHERE owner=? ORDER BY linked_at", (owner,))]
    own = [] if store.one("SELECT 1 FROM machine_owner WHERE provider=?", (owner,)) else [owner]
    known = {r["id"] for r in store.q("SELECT id FROM providers")} | {r["provider"] for r in store.q(
        "SELECT DISTINCT provider FROM claims")}
    return [m for m in own + linked if m in known or m in linked]


ACCT = "acct:"


def acct_owner(aid: int) -> str:
    """The owner id of an INNERNET account (ACCT-1): its machines sit under it in machine_owner."""
    return f"{ACCT}{int(aid)}"


def acct_of(owner: str) -> int | None:
    return int(owner[len(ACCT):]) if owner.startswith(ACCT) else None


def unlink(store: Store, machine: str) -> None:
    """The machine leaves its account and is its own owner again (its passkeys, if any, still work)."""
    store.x("DELETE FROM machine_owner WHERE provider=?", (machine,))


def link(store: Store, machine: str, owner: str, follow: bool = True) -> None:
    """Put a machine under an owner. follow: machines that had joined this machine's own account come too."""
    if machine == owner:
        store.x("DELETE FROM machine_owner WHERE provider=?", (machine,))
        return
    store.x("INSERT INTO machine_owner(provider, owner, linked_at) VALUES (?,?,?) "
            "ON CONFLICT(provider) DO UPDATE SET owner=excluded.owner, linked_at=excluded.linked_at",
            (machine, owner, int(time.time())))
    # Machines that had joined this machine's own account follow it.
    if follow:
        store.x("UPDATE machine_owner SET owner=? WHERE owner=?", (owner, machine))


def ask_check(store, pid: str, what: str) -> None:
    """Ask a machine to check now; it is told with its next presence (within about a minute)."""
    row = store.one("SELECT what FROM machine_checks WHERE provider=?", (pid,))
    parts = set(row["what"].split(",")) if row else set()
    parts.update(w for w in what.split(",") if w in ("update", "payout"))
    store.x("INSERT INTO machine_checks(provider, what, asked_at) VALUES (?,?,?) ON CONFLICT(provider) DO UPDATE SET "
            "what=excluded.what, asked_at=excluded.asked_at", (pid, ",".join(sorted(parts)), int(time.time())))


def take_check(store, pid: str) -> str:
    row = store.one("SELECT what FROM machine_checks WHERE provider=?", (pid,))
    if not row:
        return ""
    store.x("DELETE FROM machine_checks WHERE provider=?", (pid,))
    return row["what"]
