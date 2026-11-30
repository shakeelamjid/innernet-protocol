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

## Company space

A company and its members share a page in Send: their people as tiles. A file dropped on a person is sent only to them.

- **Receiving key.** Every account gets an ECDH P-256 key pair, made in the browser at first sign-in. The public half is stored with the name. The private half is sealed with the vault key (AES-GCM, AAD `recv`), so the keeper holds it and cannot use it. After a member's password is reset by the company, the vault is new, so a new key pair is made, and drops sealed to the old key can no longer be opened.
- **A drop.** The sender's browser makes an ordinary send (one person: link and PIN, opens once by default; several people: one sealed copy and a PIN for each). It then seals the link and PIN, with the file name and size, to each receiver's key: a fresh key pair per envelope, ECDH, HKDF-SHA256 (salt: the fresh public key; info: `INNERNET/DROP-1:<receiver name>`), AES-256-GCM (AAD `drop:<receiver name>`). The keeper stores the envelope and cannot open it. The receiver's Received list opens it with their private key; the PIN is filled in.
- **Who can send to whom.** Only people of the same proven company: the company account and its active members. A member who has not signed in yet has no key and cannot receive.
- **Price and limits.** A drop is a send: priced as any other, paid from the company balance, counted against the member's monthly limits.
- **Rules**, set by the company, for every send its members make: the longest keep (1, 3, 7, 30, 90 or 365 days), screen only, and sends only inside the company. The keeper refuses a member's send that breaks one. "Only inside the company" stops the app from making links for outsiders; it cannot stop a member showing a screen.
- **Log.** The company sees who sent to whom and when it was opened: names, sizes and times, never contents.
- **Key check.** A person can compare a key's fingerprint (`fingerprint()` in `acct.js`: the first 10 bytes of SHA-256 of the public key, in Crockford base 32) in person. The keeper serves the keys; a keeper that swapped one could read what is sealed to it, which this check catches.

## API (`/registry/send/acct/api`)

| Group | Routes |
| --- | --- |
| Names and sign-in | `GET /name`, `POST /signup`, `POST /login`, `POST /logout`, `GET /me`, `POST /first`, `POST /password`, `POST /recovery`, `POST /recover`, `POST /reset` |
| Company | `POST /company/claim`, `POST /company/verify`, `POST /company/recheck`, `GET /company`, `POST /company/members`, `POST /company/members/{local}/reset`, `POST /company/limits`, `POST /company/remove` |
| Saved items | `GET /items`, `POST /items`, `DELETE /items/{id}` |
| Balance | `GET /balance`, `POST /topup`, `POST /topup/check`, `POST /refund` |
| Sends | `GET /sends`, `POST /sends/{id}/end`, `POST /sends/{id}/renew`, `POST /sends/{id}/auto` |
| Company space | `POST /recv`, `GET /people`, `POST /drops`, `GET /drops`, `POST /drops/{id}/opened`, `POST /drops/{id}/hide`, `POST /company/rules`, `GET /company/log` |

Every POST needs the header `X-Innernet: 1` and a same-origin `Origin`.

Admin: `GET /api/admin/accounts` and `POST /api/admin/refunds`.
