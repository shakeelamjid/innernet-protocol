# ACCT-1: accounts for INNERNET apps (draft)

Accounts are optional. Anyone can still send without one, free or paid by QR. An account adds four things:

- a record of your sends on every device you sign in on,
- a balance to pay from,
- a username the receiver sees,
- for companies, members with limits.

## Kinds

| Kind | Username | How it is claimed |
| --- | --- | --- |
| Person | `@name` (3 to 24 characters: a–z, 0–9, `_`) | First come. A reserved list (INNERNET, admin, support…) cannot be taken. |
| Company | its website, e.g. `acme.com` | A TXT record at `_innernet.acme.com` (or at the root) with the value `innernet-verify=<token>`. It is checked when claimed, then monthly, and daily once it goes missing. |
| Member | `name@acme.com` | Created by the company with a temporary password. The member must change it on first sign-in. |

No two accounts can have the same name. A removed member's name can be reused after one year. A company has at most 500 members.

## What the keeper holds, and what it never holds

The browser stretches the password with PBKDF2-SHA256 (600,000 rounds, salt = the account's random salt) into 64 bytes:

- **auth** (32 bytes): sent at sign-in. The keeper stores only `sha256(auth)`.
- **wrap key** (32 bytes): never leaves the browser. It wraps (AES-GCM) a random 32-byte **vault key**.

The vault key encrypts every saved item (AES-GCM, AAD `item:<id>`): sender keys, links, PINs. The keeper stores the wrapped vault key and the encrypted items, so it cannot open them.

The **recovery code** is 32 Crockford base32 characters in groups of 4, shown once at sign-up. It is stretched (PBKDF2, 100,000 rounds, salt `innernet-recovery:<name>`) into a second auth and a second wrap of the same vault key. With it you can set a new password and keep everything. **If you lose both the password and the recovery code, the account is lost for good.**

Sessions use the cookie `__Host-innernet_acct`: HttpOnly, SameSite=Strict, 30 days. A temporary password gives a one-hour session that can only set a new password. Ten wrong passwords lock the name for 15 minutes.

## Balance

- The balance is a number in the keeper's books (micro-USDC ledger: top-up, send, renewal, refund, correction). It is not a coin.
- **Top-up:** a unique amount, paid by QR or wallet to the operator's address, found on Base by the keeper.
- **Spending:** paid sends and renewals take from it; automatic renewal, if on, renews a day before the end.
- **Refunds:** asked for in the account and paid by the operator by hand. Marking one paid in admin → Accounts takes it off the balance.

## Company limits

Per member, all optional:

- USDC per month,
- which apps,
- GB per month.

A member's paid sends are charged to the company. The keeper checks the limits before it charges.

## API (`/registry/send/acct/api`)

| Group | Routes |
| --- | --- |
| Names and sign-in | `GET /name`, `POST /signup`, `POST /login`, `POST /logout`, `GET /me`, `POST /first`, `POST /password`, `POST /recovery`, `POST /recover`, `POST /reset` |
| Company | `POST /company/claim`, `POST /company/verify`, `POST /company/recheck`, `GET /company`, `POST /company/members`, `POST /company/members/{local}/reset`, `POST /company/limits`, `POST /company/remove` |
| Saved items | `GET /items`, `POST /items`, `DELETE /items/{id}` |
| Balance | `GET /balance`, `POST /topup`, `POST /topup/check`, `POST /refund` |
| Sends | `GET /sends`, `POST /sends/{id}/end`, `POST /sends/{id}/renew`, `POST /sends/{id}/auto` |

Every POST needs the header `X-Innernet: 1` and a same-origin `Origin`.

Admin: `GET /api/admin/accounts` and `POST /api/admin/refunds`.
