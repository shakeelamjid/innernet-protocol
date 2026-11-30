# SEND-1: sealed file send (draft)

Status: draft, first implementation. Not independently audited; use test data until it is.

INNERNET Send hands one sealed file to one person under rules the sender sets. It is the first application built on the protocol's idea: the data is sealed where it is made, and the network only ever holds what it cannot read.

## What each party holds

| Party | Holds | Never holds |
|---|---|---|
| Sender's browser | the file, the link secret, the PIN, a device key | |
| Keeper (today: the registry) | sealed bytes, the keeper share, the rules, a check value for the PIN | the link secret, the PIN, the file key |
| Receiver's browser | the link (with the link secret), the PIN, a device key | |

The file key is made from three parts, and all three are needed:

```
file key = HKDF-SHA-256( link secret || keeper share || PBKDF2-SHA-256(PIN, 200 000 rounds) )
```

- **Link secret**: 32 random bytes in the link's `#fragment`. Browsers do not send the fragment to a server.
- **Keeper share**: 32 random bytes the sender deposits with the keeper. The keeper releases it only while the rules allow, and deletes it when they end.
- **PIN**: 6 random digits the sender tells the receiver by another channel.

The file is cut into 4 MiB parts, each sealed with AES-256-GCM. The part number and a last-part flag are bound into each part, so parts cannot be reordered, dropped or cut short unnoticed. The file's name, type and size are sealed with the file key; the sender's name and note are sealed with a key from the link secret alone, so a receiver can see who a file is from before entering the PIN.

## Free, the storage plan, and add-ons

- **Free:** one file up to 50 MB, or one note up to 500 words (shown on screen, not downloaded). Link and PIN, one opening on the first device that proves both, then destroyed; destroyed after 7 days if unopened. The sender sees that it was opened, not when. A fair-use allowance limits free sends per day, per address and for the whole keeper.
- **Levels**, paid before the upload (USDC): **Standard 1** (up to 1 GB, 30 days, the sender's own rules for who opens it and when) and **Advanced 5** (several people, approvals, collecting, proof). No add-on has a price of its own; each one only says which level a send needs.
- **Keeping longer than 30 days:** 0.02 per GB per month, least 0.10 a month. Renewal costs this rate on the day of renewal and is added to the end date. A paid send whose time ends is locked (nobody can open it) for 3 days, during which it can still be renewed, then destroyed.
- **Selling:** nothing is charged upfront. A sale up to the free size is kept 30 days for free, paid for by the share of each sale; keeping it longer, or a bigger file, is priced as usual. Each buyer pays the seller's own split contract; its share goes to INNERNET on the chain. With `INNERnetTermFactory` as the sales factory (`INNERNET_SALE_FACTORY_BASE`) the owner wallet can set the share at any time: it applies to sales created from then on, and a running sale keeps the share it began with.
- **Who is paid:** every fee above is split half to the machines that served the send and half to INNERNET. Until sealed parts are placed on machines there is nobody to pay the machine half to, and INNERNET keeps it.
- **Key lock (a key per person):** the link secret is split with Shamir's scheme (GF(2^8)) in the sender's browser into N keys (2 to 20), K of which rebuild it; the sender chooses K (all by default). There is one link; its fragment carries the holders' names, K and a room secret. No PIN in this mode: the PIN the key schedule needs is derived from the secret.
- **Opening with keys:** each holder opens the link (at most N places at once) and adds their own key, or several keys are added on one screen. A key leaves the device sealed under the room secret; the keeper holds the hash of each sealed key from the start, so it can check a key is the right person's without reading it. A key counts only while its place stays open. When K keys are in within one 10-minute window, the keeper hands the sealed keys to every place that added one (for 2 minutes); each place unseals them, rebuilds the link secret and opens. One opening is the holders together: each of their places releases once.
- **Check-in release:** the keeper refuses to release its part while the sender checks in (signed with the device key) within each period. After a missed check-in the sender has 24 more hours; then the send is released to whoever holds the link and PIN (or the keys) and cannot be held again.
- **Payment:** USDC on Base to the operator's public receiving address (`INNERNET_SEND_PAYTO`, default the registry's fee wallet on Base). The price carries a few random last digits (under 0.001 USDC); the service reads USDC Transfer events and accepts exactly that amount once. It holds no wallet and no key. A price is held 30 minutes.
- **Changing prices:** the admin dashboard (`/registry/admin`, tab "Send prices") lists every price with its default; a saved price is kept in the database (`send_prices`), applies to new quotes at once and is recorded in the audit log. A send already paid keeps what it paid. Prices are 0 to 10,000 USDC. One list for everyone.
- `INNERNET_SEND_ALL_RULES=1` allows every rule without payment, for tests.

## General blocks

A send answers five questions; a use case is a combination of answers. The page offers 18 ready-made combinations; none is separate code.

| Question | Blocks |
|---|---|
| Who puts content in | the sender; **others can add** (and replace until it opens) |
| Who can open it | PIN; **a PIN per named person** (with succession); keys, all or K of N; anyone with the link (PIN inside the link); **approvers** who release without reading; **payment** |
| When | not before; not after; check-in release; when N have added; when a payment target is reached |
| How long | storage plan; openings; **view timer**; **shown on screen only**; **visible only while the holders are present**; **new versions on the same link** |
| What comes back | receipt; reply; take back; **signed record**; **witness link**; **alarm**; **recovery code**; **signed origin**; **link name**; **hand-on chain**; **printed seal** |

- **A PIN per named person (0.05 each; succession 0.50):** the content is sealed once with a random content key; each person's PIN opens a wrapped copy of that key. The keeper stores a PIN proof and a wrapped key per person, binds each PIN to its first device, and reports who opened. With succession each person has a time window and the next can open only if nobody before them did.
- **Approvers (0.25 each):** each approver has a link carrying a random token (the keeper holds its hash). Until K have approved, the keeper refuses to release its part. An approver's link contains no part of any key. This is enforced by the keeper, not by cryptography.
- **Payment lock (no fee upfront; 2.5% of each payment, on the chain):** the seller gives a wallet; the keeper asks the payout factory (`INNERNET_SPLIT_FACTORY_BASE`, the same one machine owners use) for that wallet's `INNERnetSplit` address (`predict`, CREATE2), and readers pay that address in USDC on Base, by QR, wallet or a pasted transaction hash. The keeper counts only payments that land there, so the share cannot be skipped. Anyone can call `release(USDC)`: 97.5% to the seller, 2.5% to the fee wallet; storage machines get none of it. The split need not exist before a sale; the seller's "Collect sales" button creates it if needed and releases. INNERNET's own addresses are refused as a seller wallet. Without a factory, selling is off (503). Modes: each reader once; a crowd target that opens it for everyone; per period. The seller still pays upfront for storage beyond the free tier and for any paid add-ons. No money passes through the registry.
- **Short links and sharing:** a new send gets an 8-character short code (letters and digits, made in the browser, unique on the keeper) and a 128-bit link secret, so its link is `https://innernetcorp.com/s/<code>#<secret>` (the website redirects `/s/<code>` to `/registry/send/s/<code>`; the browser keeps the part after `#`, which reaches no server). Set `INNERNET_SEND_SHORT_BASE=https://innernetcorp.com/s/` on the registry once the website serves `/s/`; without it links use `/registry/send/s/<code>`. Older links (`/send/o/<id>`, 256-bit secrets) keep working. The done screen offers Copy, the device's share sheet, WhatsApp, Telegram and Email for the link, and Copy, share and text message for the PIN, separately. The sender key is folded away and marked private; opened on a device that does not already hold that send, it asks first and explains that it cannot open a file.
- **HTML notes and .html files:** a note can be plain text, formatted, or HTML (up to 16 KB and 500 visible words). HTML is shown in a closed shadow root inside a clipped box: parsed inert, rebuilt from an allowlist; scripts, forms, frames, embeds and outside pictures are removed; links only https or mailto, opened in a new tab without referrer; pictures only embedded `data:image` (png, jpeg, gif, webp); styles kept but scoped, with `@import` and outside `url()` removed, applied through the CSS object model so the page policy stays strict. An `.html` file can be saved, or shown in the page the same way.
- **Protection included free, shown to sender and receiver:** AES-256 end to end; quantum-safe content sealing (AES-256 and SHA-256 only; the page says plainly when a send collects contributions sealed to a P-256 key, which is not); the three-part key; every part checked; the keeper part deleted at the end. Free choices: a stronger PIN (10 signs from 32 that do not look alike, about 50 bits, shown XXXXX-XXXXX) and 1 to 10 wrong PINs before the send is destroyed (`extras.pin_tries`, default 5).
- **Others can add (0.50 per place):** the sender writes a form (sealed under the link, with the sender's public key inside it). A contribution is the answers and at most one file, up to 4 MB, sealed in the contributor's browser: to the sender's key (ECDH P-256, AES-256-GCM) when only the sender reads, or under a key from the link when everyone reads. The same device may replace its contribution until closing; each submission returns a receipt signed by the registry. If a "not before" time is set, nothing is handed out before it, to the sender either, and nothing is accepted after it. "Open when N have added" gives an exchange. Before the opening time, secrecy rests on the keeper not handing out sealed contributions; a keeper colluding with the sender could read them early.
- **Forms and signing (inside "others can add"):** the sealed form lists questions with a kind (text, long, number, date, choice, yes/no), a required flag, and how many files may be attached (0 to 3, 4 MB together). With `sign` set, a contribution also carries `{name, doc, ts, sig, pub}`: an ECDSA P-256 signature by the signer's device key over `INNERNET/SEND-1/sign:<SHA-256 of the opened document>:<name>`, the send id and the time. Any page can check it and compare `doc` with the document it opened. It proves that the holder of that device key signed that exact document at that time (the registry's signed receipt gives the time); it does not prove who the person is beyond having had the link, and it is not a qualified electronic signature.
- **Formatted notes:** headings, lists, bold, italic and https links, written as plain marks and built into page elements one by one; no HTML from a sender is ever interpreted.
- **Sender key (every send, free):** a random 32-byte code in a second link (`/send?m=<id>#<code>`); the keeper holds its hash. Any sender action is accepted with either the sender key or a signature by the device that made the send. Actions: status, check in, renew, pause and resume, delete, and `edit` while the send is waiting (dates can move or be dropped, openings lowered, check-in period and preview line changed; a rule that was not part of the send cannot be added). The sender's record is stored with the keeper sealed under a key derived from the sender key, so the link works on any device.
- **Spread across machines (0.05 per machine per 30 days):** after the upload the keeper codes each sealed part with the protocol's erasure code (`innernet2.codec`, K = 4, N = 6 to 32): shard i of the send is piece i of every part, stored on one machine as STO-1 chunks (lease = send id, object = first 32 hex of SHA-256("<id>/<i>"), chunk = part number), signed with the registry key. A worker places missing shards every minute on machines that are listed, online and offer STO-1, one shard per machine, different regions first, then the longest 7-day uptime, then the fewest shards already held. Until every shard is on its own machine the keeper keeps the sealed file; then it deletes its copy and rebuilds a requested part from any 4 machines that answer (`X-Send-From: machines:<shard numbers>`). A new version or the end of the send deletes the shards from the machines. Machines are not yet paid for shards, and nothing yet checks them with storage proofs or replaces a lost shard.
- **Approved device (0.25):** a device with the link asks (`/claim`); the code is the last four digits of a hash of its key and the send id, shown on both sides; the sender approves or refuses (`/claims`); the keeper releases only to an approved device.
- **Duress PIN (0.50):** a second PIN with its own keeper part and a decoy sealed by the sender. Using it returns the decoy in exactly the shape of a real opening, records "duress PIN used" and fires the alarm.
- **Signed record (0.10):** the registry signs (Ed25519, its registry key) a JSON statement: sealed time, SHA-256 of the sealed bytes, every event, state and reason. It serves as an opening record, a never-opened proof, and proof the sealed bytes existed at that time. The sender can always fetch it; a witness and (if bought) link holders too.
- **Witness link (0.10), alarm (0.10):** a witness token shows status and the record, never content. The alarm posts `{send, event, at}` to an https address the sender names (public hosts only, no redirects) when it is opened, approved, released, or a duress PIN is used; email too if `INNERNET_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_FROM` are set.
- **Recovery code (0.05):** a random code whose hash the keeper holds; presenting it moves the sender's control to another device key. The backup file exports the sender's list with these codes.
- **Signed origin (0.50):** the sender names a domain; the keeper fetches `https://<domain>/.well-known/innernet-send.txt` and shows the origin only if it contains the sender's device key.
- **Link name (0.25), printed seal (0.10), card (0.05), summary (0.05):** a readable link (`/send/n/<name>`); a QR code of the link for printing; a card design for notes; a short summary sealed under the link that anyone with the link reads before opening.
- **View rules (0.10 each; presence 0.25):** shown on screen only (pictures and text; the sender's name is laid over it), a view timer, and with a key lock, visible only while enough holders still have the link open. These are applied by the page: a reader can still photograph the screen or use a modified page.
- **New versions (0.10 each, bought upfront):** the sender uploads new sealed bytes with a new keeper part behind the same link and PIN.
- **Hand-on chain (0.10):** whoever opened it can seal it on as a new send that names its parent; each send in the chain shows how many hands came before and when it was first sealed.

- **Not built:** several keeper machines each holding a share of the keeper part; storage on N machines with a half-life (any 4 shards restore the file; lifetime = half-life x log2(N / 4)); a time lock that holds even against the keeper; a blind match of two sealed numbers; a proof written on chain by the registry (it has no wallet); SMS; re-issuing keys without a new upload. These need more machines on the network or computing on sealed data.

## Rules (the engine)

| Rule | Values | How the keeper enforces it |
|---|---|---|
| Keep | 1 day, 7 days (30 days later, paid) | At the end the keeper share and the sealed bytes are deleted |
| Fade | half-life 1 day, hard end as Keep | The share is destroyed at a random moment, so the chance the file still opens halves each half-life. Nobody is told the moment |
| Opens | once, 3 times, any number | The share is released that many times; after the last, it is deleted at once and the sealed bytes within 2 hours |
| Passing on | not allowed / allowed | Not allowed: bound to the first device that opens it (a device key signs each request) |
| PIN tries | 5 wrong in a row | The file is destroyed |
| Take back | any time | The sender's device key signs the request; the file is destroyed |

**What the rules cannot do.** They control what the keeper releases. A person who has opened a file can keep what they saw; no rule can undo that. The pages say so.

## Requests (under `/registry/send/api`)

Browser requests carry the header `X-Innernet: 1`. Signed requests are ECDSA P-256 / SHA-256 over `INNERNET/SEND-1/<action>\n<file id>\n<unix time>`, fresh within 300 s.

| Request | Who | What |
|---|---|---|
| `GET /limits` | anyone | largest file, lifetimes offered, part size |
| `POST /files` | sender | deposit the rules, the keeper share, the PIN check value and the sender's device key; returns an upload token |
| `PUT /files/{id}/parts/{n}` | sender (upload token) | one sealed part, in order |
| `POST /files/{id}/info` | holder of the link | the rules, the state and the sealed sender note |
| `POST /files/{id}/open` | holder of link + PIN, signed by the device key | releases the keeper share and a download token, if the rules allow |
| `GET /files/{id}/parts/{n}` | download token | one sealed part |
| `POST /files/{id}/status` | sender's device key | state, openings with times, wrong PIN count |
| `POST /files/{id}/revoke` | sender's device key | take the file back |

## Today and next

- **Today (free burner):** the registry is the one keeper and stores the sealed bytes: up to 50 MB, up to 7 days (`INNERNET_SEND_MAX_MB`, `INNERNET_SEND_MAX_DAYS`, `INNERNET_SEND_TOTAL_GB`, `INNERNET_SEND_PER_IP_DAY`, `INNERNET_SEND=0` switches it off). One keeper means the registry is trusted to follow the rules; it still cannot open a file.
- **Next:** the keeper share is split over several independent keeper machines and the sealed pieces go to storage providers (STO-1), paid in USDC, so no single operator can break a rule. The client and the link format do not change.
- **Later:** sealing to a known receiver's key (contacts), and passing a file on with the sender's permission.

## Resuming an upload or a download

- **Upload.** Until every part is stored, the browser keeps the send's upload token and content key (a key object it will not export), and the content itself up to 200 MB. A bigger file is chosen again on resume and must have the same size and date. Resume asks the keeper how many parts it has (`status` returns `got`) and goes on from there. A part sent again is accepted without being written twice, and a write cut short is overwritten by the next try. A free send has 24 hours to finish uploading; a paid one 3 days.
- **Download.** A file of more than one part, not screen-only, is kept in the receiver's browser while it downloads: the download token, the content key as a key object, and the sealed parts fetched so far. A dropped connection pauses it (each part is first tried again), and it goes on when the browser is back online or Resume is pressed. If the page is closed, opening the link again on that device offers to finish it, without using another opening, until the download token ends (2 hours after opening). Everything kept is deleted when the file is complete or discarded.

## Accounts and tailored wizards

Accounts are optional and are described in `ACCT1_ACCOUNTS.md`. With an account, a send can be paid from the balance (`from_balance: true` on create), and the sender can choose to show their username to the receiver (`show_account`).

Each use has its own short form in the app, which sets the same rules the full wizard sets, so the keeper sees no difference.

## Operator

The operator cannot read files. `python -m innernet2.registry_service.admin send-list` shows ids, sizes and states; `send-remove <id> <reason>` destroys a file (abuse report, legal request).
