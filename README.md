# o9mail: Native Zero-Knowledge Email System for 9front

`o9mail` is a complete, sovereign, zero-knowledge email transfer agent (MTA), mailbox filesystem, and cryptographic security stack written in **Objective-9c (`o9`)** for **Plan 9 / 9front**.

It enables standalone 9front nodes to participate directly in the modern federated email internet—communicating securely with providers like Gmail, Yahoo, Apple, and Outlook—**without** intermediary Linux relays, OpenSSL, Python, or Milter dependencies.

---

## Status

The SMTP MTA, DKIM/SPF/DMARC evaluation, zero-knowledge ingress, and the 9P
mailbox service are implemented and tested on 9front. The `o9mail` client
reads the inbox a page at a time, marks messages read, unlocks and locks the
vault, shows the RFC 8601 verdicts, and
saves and updates drafts, moves messages to Trash, permanently deletes from
Trash, and sends through `mailfs` when `O9MAIL_VIEW` points at a mounted
session view; without a view it uses sample data. `o9admin` starts and stops services,
manages `trusted_keys.tab`, generates DKIM keys and DNS records, and shows
real audit and vault statistics; its remaining cards are display-only.
`mailfs` remains an encrypted mailbox prototype: reading sealed mail requires
the recipient's private key in the factotum that `mailfs` runs under
(normally the user's own). The supported multiuser layout is one factotum and
one `mailfs` per user; a shared process is an escrow deployment. Per-user
quotas, idle session locking, persistent Trash/Drafts, real deletion, Archive,
age-based Trash retention (`O9MAIL_TRASH_DAYS`, plus `inbox/purge`),
atomic new-message writes, and interrupted-write recovery are enforced; a crash
before `inbox/commit` loses only uncommitted staged bytes, which the client can
send again. See `docs/DESIGN.md`.

---

## Architectural Highlights

```text
       [ Modern Internet / External MTAs ]
                        │
                        ▼ (SMTP Port 2525)
              ┌───────────────────┐
              │     smtpd.o9      │  ◄── Remote IP from /net/tcp/<conv>/remote
              └─────────┬─────────┘
                        │
  ┌─────────────────────┼─────────────────────┐
  ▼                     ▼                     ▼
[ SPF RFC 7208 ]   [ DKIM RFC 6376 ]   [ DMARC RFC 7489 ]
  via /net/dns       RSA-SHA256          Identifier Alignment
  mechanisms:        simple or relaxed   Enforcement:
  ip4, ip6, a, mx,   header + body       p=reject (550 5.7.1)
  exists, ptr,       b=, bh= tags        p=quarantine, none
  include, redirect,                     sp=, pct=, adkim=, aspf=
  all
  └─────────────────────┬─────────────────────┘
                        │
                        ▼
         [ Prepend RFC 8601 Authentication-Results ]
                        │
                        ▼
       [ Zero-Knowledge Vault Hybrid Sealing ]
         Ephemeral Message Key (Monocypher XChaCha20-Poly1305)
         Sealed with Recipient RSA-2048 Public Key (libsec PKCS #1 v1.5)
         Container: O9SEAL3 binary chunk records (1 MiB plaintext blocks)
                        │
                        ▼
      [ Stored on Disk: /usr/scott/mail/o9mail/<user>/<mid>.enc ]
      (Server CANNOT read plaintext after writing; 0600 mode)

──────────────────────────────────────────────────────────────────

       [ Plan 9 User / Rio / Acme Session ]
                        │
                        ▼ 9P mount /srv/mailfs /tmp/mailmnt
              ┌───────────────────┐
              │     mailfs.o9     │  ◄── Factotum Auth (/mnt/factotum/rpc)
              └─────────┬─────────┘
                        │
  ┌─────────────────────┴─────────────────────┐
  ▼ (Reading Mail)                            ▼ (Sending Mail)
[ Unseal O9SEAL3 chunks via Factotum ]             [ Stage outbox/{to,subject,body} ]
  Recipient RSA private key                   Write 'send' to outbox/send
  decrypts ephemeral message key              Auto-discover domain DKIM key
  Decodes O9MAIL2 envelope                    Sign with relaxed/relaxed RSA-SHA256
  Auto-reseals to user symmetric Vault        Dispatch to smtpout / remote MX
  On failure: queue for mailq retry/bounce
                                              Archive sealed copy to Sent vault
```

---

## Core Components

### 1. `smtpd.o9` (Inbound SMTP Daemon)
* **RFC 5321 Engine**: Clean state transitions (`HELO`/`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`, `RSET`) in two deployment modes: a built-in single-process listener, or one process per connection under `aux/listen1` for true concurrency.
* **STARTTLS (RFC 3207)**: When started with a certificate path, `EHLO` advertises `STARTTLS`; a successful upgrade resets the session and requires a fresh `EHLO`. The matching RSA private key is read from the user's factotum (`service=tls`).
* **Connection Introspection**: Queries `/net/tcp/<conv>/remote` to determine the remote client IP address dynamically.
* **Security Evaluation**:
  * Evaluates **SPF (RFC 7208)** upon `MAIL FROM:`.
  * Verifies **DKIM (RFC 6376)** signatures upon message completion in `DATA`.
  * Evaluates **DMARC (RFC 7489)** policy against the `From:` header domain.
  * Enforces `p=reject` policies immediately at the SMTP wire level (`550 5.7.1 DMARC policy violation for <domain>`), stopping spoofed emails before they reach storage.
* **RFC 8601 Stamping**: Prepends an authenticated provenance header recording DKIM, SPF, and DMARC results to all accepted mail.
* **Size handling**: `MAIL FROM ... SIZE=` above the advertised limit (250 MiB default) is rejected immediately with `552`, and DATA is streamed with the same bound.
* **Mailbox quota**: `O9MAIL_QUOTA` (bytes, default 1 GiB, `0` disables) caps each recipient's stored message bytes. Before delivering a transaction, `smtpd` checks every vault recipient and returns `552 5.2.2 Mailbox full` if any would exceed it, auditing `quota-reject`.
* **Admission rate limits**: `O9MAIL_RATE_IP` and `O9MAIL_RATE_RCPT` set per-minute token buckets per client and per local recipient, `O9MAIL_RATE_BURST` the bucket size, and `O9MAIL_RATE_DIR` the shared on-disk state; over-limit transactions get `452 4.7.0`.
* **Submission AUTH**: with `O9MAIL_AUTH=1`, `EHLO` advertises `AUTH PLAIN LOGIN`. The verifier is set by `o9passwd o9passwd <mailRoot> <local>` (password on stdin) and checked with a salted, iterated HMAC-SHA256; an authenticated session's `MAIL FROM` must be `<principal>@<domain>`.
* **Streaming pipeline**: DKIM body hashing, message sealing, and spool copies read the spool file in bounded chunks, so accepting a large message does not require holding it as one string.
* **Zero-Knowledge Ingress (`O9SEAL3`)**: Generates an ephemeral 256-bit symmetric key, encrypts each 1 MiB plaintext chunk with **Monocypher XChaCha20-Poly1305**, seals the ephemeral key with the recipient's enrolled RSA-2048 public key via **`libsec` PKCS #1 v1.5**, and persists to disk. Once sealed, the server process cannot read the plaintext back.

### 2. `security.o9` (Cryptographic Security Suite)
* **DKIM (RFC 6376)**:
  * Simple and relaxed header and body canonicalization in every combination
    (`simple/simple`, `relaxed/relaxed`, and both mixed modes). An absent
    `c=` tag defaults to `simple/simple` as the RFC requires.
  * Computes body hash `bh=` with SHA-256.
  * Signs with RSA-2048 (`rsasign` using `sha256_prefix` digest info).
    `DkimSignEx` and `DkimSignFileExRaw` accept an explicit header list and
    select duplicate header instances bottom-up (RFC 6376 section 5.4.2).
    The signer verifies its own signature before returning it and refuses a
    key whose CRT parameters are inconsistent (for example an OpenSSL `iqmp`
    stored in `!c2`).
  * Inbound signature verification parses `v=`, `a=`, `d=`, `s=`, `c=`,
    `h=`, `bh=`, `b=` against `/net/dns` public keys. Verification preserves
    the original signature header (so `t=`, `x=`, and arbitrary tag order are
    accepted), blanks `b=` for both canonicalizations, takes duplicate signed
    headers bottom-up, and rejects a signature whose `h=` does not cover
    `From`. Up to eight signatures are tried and any pass wins, so a
    tampered top signature cannot hide a valid lower one. An `i=` identity
    must be `d=` or a subdomain of it. An `x=` expiration in the past fails
    as expired and a malformed `x=` fails as invalid. Folded header values are unfolded for relaxed
    hashing and kept verbatim for simple hashing; folding inside `h=`, `bh=`,
    and `b=` values is accepted.
* **SPF (RFC 7208)**:
  * Queries `/net/dns` for `<domain> txt` records.
  * Evaluates `ip4:`, `ip6:`, `a`, `mx`, `exists:`, `all`, `include:`, and
    `redirect=`. IPv6 clients are evaluated (AAAA for `a`/`mx`), and an
    IPv4-mapped IPv6 client is evaluated as IPv4 as RFC 7208 requires.
  * SPF macros `%{s}`, `%{l}`, `%{o}`, `%{d}`, `%{i}`, `%{v}`, `%{p}`, and
    `%{h}` are expanded, including digit/`r` transformations and uppercase
    URL encoding. `%{p}` and `%{h}` expand to `unknown` because the macro
    forms do not perform PTR or HELO validation. The `ptr` mechanism
    performs a bounded reverse lookup with forward confirmation; RFC 7208
    discourages it. An unknown mechanism or malformed macro is a
    `permerror`. Each record is limited to 10 address lookups and 10 MX
    hosts, and include/redirect depth and hop count are bounded.
  * No loopback bypass: local submission must authenticate or carry a valid DKIM signature.
* **DMARC (RFC 7489)**:
  * Queries `/net/dns` for `_dmarc.<fromDomain> txt` records, then falls back
    to the organizational domain when the exact domain publishes none.
  * Organizational domains come from the Public Suffix List at
    `$O9MAIL_PSL`, defaulting to `/lib/ndb/public_suffix_list.dat`. Copy
    `data/public_suffix_list.dat` there (or point `O9MAIL_PSL` at it).
    Without a readable list the exact domain is used, so sibling
    subdomains are never treated as aligned.
  * Checks identifier alignment with exact or dot-boundary subdomain
    matching (not a loose string suffix) and organizational-domain
    equality. `adkim=` and `aspf=` select strict exact-domain alignment.
  * Enforces `p=` and, for subdomains of the policy domain, `sp=`; either
    may be `reject`, `quarantine`, or `none`.
  * `pct=0` does not enforce, `pct=100` (the default) always does, and an
    intermediate value samples per message. A malformed `pct=` keeps the
    strict 100 default. Multiple or malformed `v=DMARC1` records yield
    `none`.
  * Aggregate reporting: `o9report` groups the audit events by policy domain
    and `rua=`, then writes RFC 7489 XML, a stored-block gzip file, a base64
    MIME message, and a `.rcpt` sidecar for `smtpout`. Forensic (`ruf=`)
    reports are deliberately not generated because they export message
    content.
* **Authentication-Results (RFC 8601)**:
  * Produces standardized authentication headers recording all provenance verdicts.
* **Dynamic Local Domain (`SmtpLocalDomainRaw`)**:
  * Dynamically inspects `/net/ndb` for `dom=` or falls back to `/dev/sysname`, completely avoiding hardcoded domain strings.

### 3. `mailfs.o9` (9P Mailbox Filesystem)
* **AppUser RSA Authentication**: Validates sessions via challenge-response using Plan 9's native `factotum` (`proto=rsa service=appuser app=o9mail role=sign`).
* **Sealing Ingress**: `smtpd` seals each message with the recipient's public key and cannot read it after writing.
* **Unsealing (user factotum)**: `trusted_keys.tab` stores only the public modulus/exponent used to authenticate AppUsers; `mailfs` never stores private keys. Unsealing uses the factotum of the process running `mailfs`; run it in the user's session (the quickstart does) so the key stays in the user's factotum. When several keys share one factotum, tag each with `appuser=<principal>` so signing and unsealing select the right one; a single-key factotum works untagged. `user=` is the factotum OS user, not an application selector: factotum restricts `role=client` decryption to keys owned by its own OS user, so the neutral `appuser=` attribute is used instead. A shared multi-user `mailfs` process therefore holds all users' keys in one factotum (escrow) and can read all mail; the per-user deployment keeps the zero-knowledge property. Stock factotum also ties its RSA client role to the factotum's OS user, so the supported multiuser layout is one factotum and one `mailfs` per user; a single shared factotum is not a decryption deployment even with `appuser=` tags.
* **Synthetic 9P Tree**:
  ```text
  /<session>/view/inbox/index.tab    opaque message identifiers
  /<session>/view/inbox/select       select message by identifier
  /<session>/view/inbox/message      selected raw RFC 5322 message
  /<session>/view/inbox/origin       selected message's origin key
  /<session>/view/inbox/folder       selected message's folder
  /<session>/view/inbox/move         write Inbox, Sent, Drafts, Trash, or Archive
  /<session>/view/inbox/delete       permanently delete a Trash message
  /<session>/view/drafts/to          staged draft recipient
  /<session>/view/drafts/subject     staged draft subject
  /<session>/view/drafts/body        staged draft body
  /<session>/view/drafts/new         save a new encrypted draft
  /<session>/view/drafts/update      update the selected draft
  /<session>/view/outbox/to          staged recipient address
  /<session>/view/outbox/subject     staged subject
  /<session>/view/outbox/body        staged body text
  /<session>/view/outbox/send        write 'send' to sign and dispatch
  /<session>/view/outbox/status      status of last send ('sent <mid>' or error)
  ```
* **Per-User Quota**: `O9MAIL_QUOTA` (bytes, default one GiB, `0` disables) caps the sum of the user's 32-hex `.enc` message files; `view/quota` reports the used and limit values. Imports, new and updated drafts, and the Sent archive are charged before storage, so a full mailbox refuses the operation instead of overcommitting. Moving a message between folders is not charged again.
* **Interrupted-Write Recovery**: New messages are written as `.tmp`, marked complete with a zero-byte `.done`, then renamed into place. On unlock, `mailfs` promotes a completed `.tmp` when the final name is missing, restores an `.old` copy when only that remains, removes stale `.old`/`.tmp`/`.done` files when the final file exists, and leaves a lone `.tmp` with no completion marker for inspection.
* **Idle Session Lock**: `O9MAIL_IDLE` (seconds, default `0` for never) locks a view after that much inactivity. Reads and writes refresh the timer, while `unlock` always remains available and starts a new interval after a successful unlock.
* **Outbox DKIM Auto-Signing**: Automatically detects domain DKIM keys in `/mail/o9mail/` or `/tmp/`, signs queued mail before transmission, and saves a sealed copy into the sender's encrypted Sent vault.
* **Shared SMTP Client**: Outbox dispatch uses the same `smtpclient.o9` as `smtpout` and `mailq`, including multi-recipient transactions, opportunistic STARTTLS, and optional certificate pinning.

### 4. `smtpout.o9` (Outbound Delivery Agent)
* **RFC 5321 Client**: Direct delivery to remote destination MX records or smarthosts.
* **Multiple recipients**: `TO` may be a comma-separated list. With `-s smarthost`, all recipients go in one SMTP transaction; without a smarthost each recipient gets its own MX transaction so different domains work.
* **Header completion**: adds `Date:` and `Message-ID:` when missing, before DKIM signing, so the signature covers them.
* **DNS MX Resolution**: Resolves MX records via native `/net/dns` lookups.
* **Opportunistic STARTTLS**: upgrades to TLS when the remote server advertises it (including a fresh `EHLO` after the handshake).
* **Certificate pinning**: `-pin <file>` requires the peer certificate to match an `x509 sha256=…` entry; a mismatch returns `451` and the message stays queued.
* **Outbound DKIM Signing**: Signs outbound mail using specified `-k <keyfile>` or auto-discovered domain keys with `-sel <selector>`.
* **Streaming sign and delivery**: `smtpout` computes the DKIM body hash and
  writes the signed message to a temporary file in bounded chunks, then sends
  that file over SMTP line by line. The whole message is never held in memory;
  a failed delivery queues the signed file directly.

### 5. `mailq.o9` (Durable Outbound Queue)
* **Retry with backoff**: scans a queue directory, retries transient failures (4xx or connection errors) at 60s, 2m, 4m, ... capped at 24h.
* **Durable state**: each message has a `<id>.state` file with attempt count, next attempt time, and last error, so a restart resumes the schedule.
* **Bounce**: after a permanent 5xx error or the attempt limit, a bounce is queued to the envelope sender with the original message attached.
* **One queue, many senders**: `smtpout -q <dir>` writes failed deliveries to the queue in the same envelope format `smtpd` uses for its local spool.
* **Encrypted at rest**: with `O9MAIL_QUEUE_KEY` (64 hex) or `<queue>/.key`,
  `smtpout` seals each entry as `O9QUEUE2`: a header plus 1 MiB XChaCha20-
  Poly1305 chunks with `flag | len | mac | ciphertext`, counter-derived
  nonces, and an authenticated final flag. `mailq` decrypts to a private
  `.plain` temporary for one attempt and removes it; truncation, reordering,
  appending, and a wrong key all fail.
* **Streaming delivery**: `mailq` reads only the bounded envelope prelude to
  find the payload offset, then sends the rest from the decrypted temporary
  (or the clear queue file when no key is set). A queued message larger than
  memory is neither truncated nor loaded whole.
* **Per-recipient failure isolation**: after a permanent multi-recipient rejection, `mailq` retries each recipient separately, keeps only the transient failures queued, and bounces only the rejected addresses.
* **Run it**: `mailq mailq -s smarthost -p 25 -o /tmp/o9queue` runs forever; add `-1` to make one pass (useful from `cron` or a test).

### 6. `o9dkim.o9` (DKIM Keypair Generator)
* Generates 2048-bit RSA keypairs using `rsagen(2048, 18, 0)` ($e=65537$).
* Writes factotum-compatible private key files.
* Outputs ready-to-publish DNS TXT records for DKIM (`<selector>._domainkey.<domain>`), SPF, and DMARC.

### 7. `enroll.o9` (Recipient Enrollment)
* Enrolls trusted recipient AppUser RSA public keys into the Tabula schema (`trusted_keys.tab`).
* Appends to an existing table with the canonical multi-row layout, so several recipients can share one `trusted_keys.tab`; a missing path starts a new table.

### 8. `upas-sync.o9` (UPAS IMAPS Mailbox Importer)
* Imports existing mailboxes from remote IMAPS servers using 9front's `upas/fs`.
* Credentials are read directly from the user's Factotum (`proto=pass service=imap server=<host> user=<login>`).
* Validates TLS certificate pins against `/sys/lib/tls/mail`.
* Performs encrypted deduplication using message digests, packaging imported mail directly into the user's zero-knowledge vault.
* A sixth user argument, `WATCH_SECONDS`, runs continuously: a locked view, missing pins, or an unavailable/locked mailbox is reported and retried with exponential backoff from the base interval up to 24 hours; a reachable mailbox resets the interval. Without it, the one-shot behavior is unchanged.

### 9. `o9admin.o9` (Native GUI Server Administration Console)
> The recipient table, enrollment, and revoke read and atomically update
> `trusted_keys.tab`; service start/stop, key generation, and the audit
> stream act on the real system. The remaining cards show status and
> configuration, not editable daemon policy.
* **Zero Command-Line Dependency**: Full graphical administration panel built natively in `o9` using Plan 9 `/dev/draw` and `libdraw`. No web servers, Python, or REST sidecars.
* **Designing Interfaces (O'Reilly) Architecture**:
  * **Card Stack Navigation (`DrawTabBar`)**: 4 primary workspaces (`Services & Engine`, `DKIM & DNS Setup`, `AppUsers & Vaults`, `Ingress Audit Log`).
  * **Status Annunciators (`DrawBadge` & `DrawCard`)**: Color-coded real-time service indicators (`RUNNING`, `STOPPED`, `MOUNTED`, `ENFORCING`).
  * **Master-Detail View (`DrawSplitPane` & `DrawTable`)**: Dual-pane directory inspector for enrolled recipients and vault properties.
  * **Vault Usage**: The storage card counts `<mailRoot>/<user>/*.enc` message files and their bytes, shows the real message count/size, and fills the progress bar against `O9MAIL_QUOTA`; `salt`, `check`, account, and vault files are not counted. The same variable is enforced by `mailfs` and `smtpd`.
  * **Property Sheet Inspector (`DrawPropertySheet`)**: After generating a key, displays the actual DKIM public-key record and SPF/DMARC directives returned by the generator, ready to copy to nameservers.
  * **Ingress Audit Stream**: Prefers the newest event files in `<mailRoot>/audit/` written by `smtpd`; otherwise shows the tail of the configured log (default `/tmp/smtpd.log`, overridden by the second argument after the app name). It never fabricates verdicts.
  * **Direct Action Controls (`DrawButton`, `DrawTextInput`)**: One-click keypair generation, service start/stop, and recipient enrollment.
  * **Modal Safety Gate (`DrawDialog`)**: Confirms dangerous operations (e.g. stopping `smtpd`, revoking keys) before execution.
  * **Global Status Anchor (`DrawStatusBar`)**: Bottom status footer displaying active host node, port state, and zero-knowledge integrity notices.

### 10. `o9mail.o9` (Native Graphical Email Client Frontend)
> Without a mounted view the client uses four built-in sample messages and a
> simulated send. With `O9MAIL_VIEW` (or the second argument) pointing at an
> unlocked mailfs view, the inbox, reader, unlock/lock, and outbox send use
> the real 9P files. The list is loaded 50 rows at a time through
> `inbox/page.ctl`, `inbox/page.tab`, and `inbox/page.next`; Prev/Next move
> through the keyset pages. The list reads from encrypted per-message metadata
> sidecars, so no body is unsealed until a row is opened; only rows from SMTP
> delivery or pre-sidecar mail are opened once to fill their metadata. Opening
> a row records it as read through `inbox/read`, and the list marks unread
> subjects with a leading `*`. Verdicts are read from the `Authentication-Results`
> header that `smtpd` prepends; imported mail may not carry one. Headless
> verification never dispatches mail: real sending is enabled only by the
> interactive `-i` window (or the explicit `viewtest` fixture mode). Delete
> moves the selected message to Trash; deleting again from Trash removes the
> sealed file permanently. Archive moves a message to the Archive folder and
> restores it to Inbox from there. Save Draft writes an encrypted draft, and
> selecting a saved draft and pressing Reply edits it in place. The status bar
> shows the mailbox quota reported by `view/quota`. Sealed
> messages that cannot be opened with the current key appear as
> "(unreadable message)" instead of being dropped.
> The compose DKIM fields show that mailfs holds the signing key.
* **Sovereign Desktop Email Experience**: Full-featured graphical email client built natively in `o9` using Plan 9 `/dev/draw` and `libdraw`. Completely eliminates command-line mail reading while preserving zero-knowledge cryptographic guarantees.
* **Designing Interfaces (O'Reilly) Architecture**:
  * **Three-Pane Email Reader**:
    * **Left Pane (Mailboxes / Folders)**: `DrawTable` displaying `Inbox`, `Sent`, `Drafts`, `Trash`, `Archive` with per-folder total/unread counts from `view/inbox/counts.tab` and a leading `*` on unread rows.
    * **Middle Pane (Message Index)**: `DrawTable` with multi-column header (`From` / `To`, `Subject`, `Date`), instantaneous row selection, and keyboard navigation (`j`/`k`).
    * **Right Pane (Message Viewer & Provenance Inspector)**:
      * `DrawPropertySheet`: Formatted header inspection displaying `From`, `To`, `Date`, `Subject`, and RFC 8601 verdicts (`DKIM: pass`, `SPF: pass`, `DMARC: pass`, `O9SEAL3 Zero-Knowledge Guard`).
      * Direct Action Toolbar: `[ Reply ]`, `[ Forward ]`, `[ Archive ]`, `[ Delete ]`.
      * Message Body: High-performance `DrawScrollText` displaying decrypted RFC 5322 email bodies.
  * **Card Stack Navigation (`DrawTabBar`)**: 3 dedicated workspaces:
    * `[ 1. Mailbox & Reader ]`: Complete 3-pane email browsing and reading experience.
    * **Folder classification**: when loading a view, the client reads `inbox/folder`; explicit Archive, Trash, Drafts, and Sent folders are honored, and older envelopes fall back to `inbox/origin` (`smtp:sent:` is Sent, everything else Inbox).
    * `[ 2. Compose New ]`: Rich email composition form with recipient, subject, selector, and body inputs. In view mode Save Draft stages `drafts/to|subject|body` and writes `drafts/new` (or `drafts/update` when editing); Send stages the outbox files and `mailfs` performs DKIM signing and dispatch. Without a view it simulates both.
    * `[ 3. Vault & Factotum ]`: AppUser identity inspection, Factotum `/mnt/factotum/rpc` status, and symmetric vault unsealing/locking with `DrawPasswordInput`.
  * **Modal Safety Gate (`DrawDialog`)**: Confirms destructive actions (discarding composition, moving messages to Trash, permanently deleting from Trash, locking vault).
  * **Global Status Anchor (`DrawStatusBar`)**: Real-time annunciator displaying host node (`dev9p`), AppUser principal, vault unsealed state, and message counts.
  * **Responsive Dynamic Layout**: Introspective `resize(w, h)` supporting seamless Rio window adjustments (`eresized(1)` / `getwindow`) without layout drift.

### 11. `o9report.o9` (DMARC Aggregate Reporter)
* Reads the per-message files under `<mailRoot>/audit/` and aggregates by
  policy domain, `rua=`, source IP, disposition, and aligned DKIM/SPF result.
* **Audit Rotation**: `o9report o9report rotate <auditDir> <days>` (the second
  `o9report` is the 9P attach name) copies event files older than the cutoff
  into `<auditDir>/archive/YYYY-MM/`, renames the completed copy into place,
  and removes the live copy. The event survives in the archive, and report
  mode reads the live directory plus the two-level `<auditDir>/archive/YYYY-MM/`
  tree, so an archived event still contributes to a later report window. `O9REPORT_NOW` pins the clock
  for reproducible reports and rotation tests.
* Emits RFC 7489 Appendix C XML, a gzip file written with stored DEFLATE
  blocks (no external compressor), a base64 MIME message, and a `.rcpt`
  sidecar.
* The MIME message is ready for `smtpout`/`mailq`, which can DKIM-sign it with
  the reporting domain's key.
* Forensic reports (`ruf=`) are intentionally not generated.

---

## 9P View and Factotum Protocol Specification

When a client attaches to `/srv/<service>` (e.g. `/srv/mailfs`), the connection enters an unauthenticated session gate.

### 1. Challenge-Response Handshake
```rc
mount /srv/mailfs /mail
sid=`{cat /mail/clone}
echo auth <principal> > /mail/$sid/ctl
```
The server emits `challenge.tab` containing an ephemeral nonce tied to this session. The user proves ownership of the matching RSA private key via `factotum` (`/mnt/factotum/rpc` with `service=appuser app=o9mail role=sign`):
```rc
respond respond <principal> $n $ek /mail/$sid/challenge.tab /tmp/response.tab
cat /tmp/response.tab > /mail/$sid/response.tab
```
Upon successful verification, the session's private view tree is unlocked.

### 2. Private 9P Session Tree (`/<session>/view/`)
```text
/<session>/view/principal          verified AppUser principal name
/<session>/view/status             mailbox state ('locked' or 'unlocked')
/<session>/view/quota              used and limit bytes for this mailbox
/<session>/view/unlock             write passphrase to unlock symmetric Vault
/<session>/view/lock               write any text to clear key and lock
/<session>/view/inbox/index.tab    opaque message identifiers
/<session>/view/inbox/select       write identifier from index.tab to select
/<session>/view/inbox/message      selected raw RFC 5322 message
/<session>/view/inbox/origin       selected message's origin key (e.g. smtp:sender:mid)
/<session>/view/inbox/folder       selected message's folder
/<session>/view/inbox/move         write Inbox, Sent, Drafts, Trash, or Archive
/<session>/view/inbox/delete       permanently delete a Trash message
/<session>/view/drafts/to          staged draft recipient
/<session>/view/drafts/subject     staged draft subject
/<session>/view/drafts/body        staged draft body
/<session>/view/drafts/new         save a new encrypted draft
/<session>/view/drafts/update      update the selected draft
/<session>/view/inbox/append       staged raw message bytes for local injection
/<session>/view/inbox/source       optional stable import source key
/<session>/view/inbox/commit       write any text to encrypt and store staged bytes
/<session>/view/inbox/last         status of last committed message
/<session>/view/outbox/to          staged recipient address
/<session>/view/outbox/subject     staged message subject
/<session>/view/outbox/body        staged message body
/<session>/view/outbox/send        write 'send' to DKIM-sign, dispatch, and archive
/<session>/view/outbox/status      status of last send ('sent <mid>' or 'error: ...')
/<session>/view/account/current.tab  configured remote IMAPS account
/<session>/view/account/{protocol,host,user,folder}  staged IMAPS settings
/<session>/view/account/save       save and encrypt staged account settings
```

With `O9MAIL_IDLE=<seconds>` set for `mailfs`, a locked view is reported by
`status` after that much inactivity, and message reads/writes fail until the
client unlocks again. Without it (the default) the view stays unlocked until
`lock` is written.

---

## Security Boundary and Threat Model

* **Transport Layer**: AppUser authenticates the client principal to the server; it does not encrypt the 9P wire transport. For a remote mount, run `9pmux proxy <srvName> <listenAddr> <certPath>` next to `mailfs` and `9pmux forward <proxyAddr> <pinnedCertPath> <listenAddr>` on the client: the proxy offers the session over TLS and the forward pins the proxy certificate and republishes the tunnel as a plain listener for `srv(1)`/`mount(1)`. A bare `mount` of `/srv/mailfs` is local-only, or must ride a secured network channel.
* **Zero-Knowledge Ingress**: `smtpd` uses public-key hybrid encryption (`O9SEAL3`, 1 MiB binary chunks). When an inbound email arrives, it is sealed using the recipient's RSA public key. The daemon has no access to recipient private keys and **cannot read** stored messages after writing them to disk.
* **At-Rest Vault Encryption**: Mailboxes and account records on disk are encrypted using Monocypher XChaCha20-Poly1305 and Argon2id key derivation. Each user directory (`0700`) contains random opaque `.enc` files (`0600`).
* **Daemon Restart State**: After a daemon restart, all mailboxes remain locked. Unsealing uses the factotum in `mailfs`'s namespace; in the per-user deployment that is the user's own factotum, so `mailfs` stores no private key. A shared multi-user process would require the users' keys in its factotum (escrow).
* **Enrollment Gate**: The operator controls `trusted_keys.tab`. Arbitrary self-enrollment is rejected to prevent mailbox impersonation.
* **Multiuser Factotum Selection**: Keys carry `appuser=<principal>` so signing and unsealing select the right key inside that user's factotum. AppUser signing prefers the tagged key and falls back to the untagged selector when a single-key factotum has no tag. Per-user `0700` vault directories and per-session unlock state keep message indexes and plaintext separate, and cross-user index/read/unlock attempts are denied. Run one factotum and one `mailfs` per user: a shared factotum is an escrow deployment, and stock factotum's RSA client role is tied to its OS user rather than multiple application principals. The disposable test `test/test_multiuser_qemu.py` verifies this layout.
* **Outbox Sender Binding**: `outbox/send` requires the message's `From:` address to be the authenticated principal's `<principal>@<domain>`. It adds `From:` when absent, recognizes `From :`, rejects multiple `From:` headers, rejects CR/LF in the subject and recipient fields, and validates every envelope address before signing. A user cannot send DKIM-signed mail as another mailbox.
* **Inbound From Validation**: `smtpd` requires exactly one real `From:` header in the header block. Missing, duplicate, multi-address, folded-unparseable, or body-only `From:` lines are rejected with `550 5.6.0`; there is no envelope-domain fallback for DMARC.
* **DKIM Key Custody**: Signing and inbound verification read `<mailRoot>/dkim_<domain>.key` (mode `0600`) and the selector from that file. `/tmp` is never consulted, so a shared temporary directory cannot choose the signing key.
* **Session Isolation**: The built-in listener forks one process per connection; a stalled client cannot block inbound delivery.

### Key inventory

| Key | Location | Held by the service? | Purpose |
|---|---|---|---|
| AppUser public key (per user) | `trusted_keys.tab` (`modulus`, `exponent`) | **Yes — public only (`mailfs` and `smtpd`)** | Verifies the client's challenge signature and selects the mailbox |
| AppUser private key (per user) | User's factotum (`/mnt/factotum`), tagged `appuser=<principal>` when several keys share it | **No** | Signs AppUser challenges and unseals `O9SEAL3` message keys; used only through the factotum `mailfs` runs under |
| DKIM domain private key | `<mailRoot>/dkim_<domain>.key` (mode `0600`) | **Yes — private service key (`mailfs`/`smtpout` sign; `smtpd` reads its modulus)** | Signs outbound mail; `smtpd` reads its public modulus for verification |
| Vault symmetric key | RAM only, derived from the passphrase and `<user>/salt` | **In memory while unlocked** | Re-seals and opens `O9VAULT3` mail |
| Sealed message key | Inside each `.enc` file, RSA-sealed | **No — ciphertext only** | Per-message symmetric key |
| STARTTLS private key | User's factotum (`service=tls`) | **No** | TLS server certificate |

`trusted_keys.tab` is a public enrollment table; no user private key is written
there. The DKIM key is a domain service key, not a user key: losing it lets an
attacker sign as the domain, but does not let them read user mail. In the
per-user deployment `mailfs` uses the user's own factotum; a shared multi-user
`mailfs` would need each user's private key in its factotum (escrow), which the
design avoids.

---

## Building and Compiling

Requires `o9c` (Objective-9c compiler) on Linux or Plan 9.

> **Toolchain note:** the AppUser facade (`serveAppUsers`) and the
> `Task.take` / `intstr` builtins must both be present. Use the
> `feature/latest-appuser` branch of `objective-9c`; older or
> non-AppUser branches reject one or the other. The `stdlib` symlink in
> this repository must point at the matching `o9-appuser-rsa/stdlib`.
>
> Every generated binary takes the 9P attach name as its **first**
> argument (`smtpd smtpd …`, `mailfs mailfs …`, `test_sec test_sec`).
> The runtime shifts argv so user code still sees its first option at
> `arg(1)`.

### Step 1: Compile `.o9` to C
```bash
/path/to/o9c -I/path/to/o9mail smtpd.o9 > smtpd.c
/path/to/o9c -I/path/to/o9mail smtpout.o9 > smtpout.c
/path/to/o9c -I/path/to/o9mail mailq.o9 > mailq.c
/path/to/o9c -I/path/to/o9mail mailfs.o9 > mailfs.c
/path/to/o9c -I/path/to/o9mail o9dkim.o9 > o9dkim.c
/path/to/o9c -I/path/to/o9mail o9admin.o9 > o9admin.c
/path/to/o9c -I/path/to/o9mail o9mail.o9 > o9mail.c
/path/to/o9c -I/path/to/o9mail enroll.o9 > enroll.c
/path/to/o9c -I/path/to/o9mail respond.o9 > respond.c
/path/to/o9c -I/path/to/o9mail upas-sync.o9 > upas-sync.c
/path/to/o9c -I/path/to/o9mail o9report.o9 > o9report.c
```

### Step 2: Build on 9front
On 9front (with native Plan 9 libraries), using a `libo9.a` built from the
same `feature/latest-appuser` tree:
```rc
6c -FV -I/usr/scott/include -o smtpd.6 smtpd.c
6l -o smtpd smtpd.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o smtpout.6 smtpout.c
6l -o smtpout smtpout.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o mailq.6 mailq.c
6l -o mailq mailq.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o mailfs.6 mailfs.c
6l -o mailfs mailfs.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o o9dkim.6 o9dkim.c
6l -o o9dkim o9dkim.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o o9admin.6 o9admin.c
6l -o o9admin o9admin.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libdraw.a /amd64/lib/libmemdraw.a /amd64/lib/libmemlayer.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o o9mail.6 o9mail.c
6l -o o9mail o9mail.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libdraw.a /amd64/lib/libmemdraw.a /amd64/lib/libmemlayer.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o enroll.6 enroll.c
6l -o enroll enroll.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o respond.6 respond.c
6l -o respond respond.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o upas-sync.6 upas-sync.c
6l -o upas-sync upas-sync.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a

6c -FV -I/usr/scott/include -o o9report.6 o9report.c
6l -o o9report o9report.6 /usr/scott/lib/o9/libo9.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a
```
`mk all` builds the same set; `mk install` copies it to `$BIN`.
DMARC organizational-domain lookup reads the Public Suffix List from
`$O9MAIL_PSL` or `/lib/ndb/public_suffix_list.dat`; install the shipped
`data/public_suffix_list.dat` there (the file is MPL 2.0).

---

## Quickstart & Operational Guide

### 0. Graphical Administration (No Command-Line Required)
Launch the graphical console inside Rio or drawterm:
```rc
# optional: use a mounted, unlocked mailfs session view
o9mail o9mail -i /mail/0/view
# or without a view (sample data):
o9mail o9mail -i
# or:
o9admin o9admin -i
```
Or run the built-in self-verification test suite headlessly:
```rc
o9mail o9mail
```
The administration panel provides:
1. Real start/stop of `smtpd` and `mailfs`, with live status from `/proc`
   and `/srv`; `mailfs` posts `/srv/mailfs` for clients to mount.
2. Real 2048-bit RSA DKIM key generation and the actual DNS TXT directives
   returned by the generator.
3. Real AppUser enrollment and revoke. The table is loaded from
   `trusted_keys.tab`; enrollments are validated (1-64 safe id characters,
   512-8192-bit hex modulus), written through a temporary file, and renamed
   into place so a crash cannot truncate the table. Revoking the last key is
   allowed and leaves a schema-only table; the detail pane then reports no
   enrolled users.
4. The tail of a real `smtpd` log. Redirect the daemon's stderr to the file
   the console should read, then pass it as the second argument:

```rc
smtpd smtpd tcp!*!25 example.org /mail/o9mail/trusted_keys.tab /mail/o9mail /mail/o9mail/spool >[2] /tmp/smtpd.log &
o9admin o9admin -i /tmp/smtpd.log
```

The admin controls use these values (defaults in parentheses):
`O9MAIL_ROOT` (`/mail/o9mail`), `O9MAIL_ADDRESS` (`tcp!*!25`),
`O9MAIL_SMTP_PORT` (`25`), `O9MAIL_SMARTHOST` (empty, direct MX delivery),
`O9MAIL_TLS_PIN` (empty), `O9MAIL_TLS_CERT` (empty, no STARTTLS),
`O9MAIL_QUOTA` (`1073741824`, one GiB, enforced by `mailfs`/`smtpd` and used by the vault progress bar; `0` disables enforcement), and
the binaries `O9MAIL_SMTPD` (`smtpd`) and `O9MAIL_MAILFS` (`mailfs`). Binaries
must be on `$path` or given as absolute paths. Commands are built from
validated tokens and quoted for `rc`.

### 1. Generate DKIM Keypair and DNS Records
```rc
o9dkim o9dkim genkey mydomain.org 2026 /usr/scott/mail/o9mail/dkim_mydomain.org.key
```
The key must live in the mail root as `<mailRoot>/dkim_<domain>.key` with
mode `0600`. `smtpd` uses it for inbound verification and `mailfs` uses it for
outbox signing. The selector is read from the key file's `selector=` field;
`-sel` overrides it when given. `/tmp` is never consulted for a DKIM key.
This generates the private key and displays the exact DNS records to publish:
* **DKIM**: `2026._domainkey.mydomain.org IN TXT "v=DKIM1; k=rsa; p=..."`
* **SPF**: `mydomain.org IN TXT "v=spf1 mx a -all"`
* **DMARC**: `_dmarc.mydomain.org IN TXT "v=DMARC1; p=reject; rua=mailto:postmaster@mydomain.org"`

### 2. Enroll Recipients
Create the public enrollment table and enroll authorized mailbox recipients
(only the public modulus and exponent are stored):
```rc
cat <<! > /mail/o9mail/trusted_keys.tab
schema=o9mail_keys_v1
	col=id
	col=modulus
	col=exponent

id=alice
	modulus=FFD5E35075...
	exponent=10001
!
```

### 3. Start the Inbound SMTP Daemon
```rc
smtpd smtpd tcp!*!25 mydomain.org /mail/o9mail/trusted_keys.tab /usr/scott/mail/o9mail /tmp/o9spool &
```

The first `smtpd` is the required o9c app name (the 9P attach name), the
second is the SMTP listen address. `smtpd` accepts multiple `RCPT TO`
recipients per transaction, rejects recipient domains other than its configured
domain, and adds `Received:`, `Date:`, and `Message-ID:` headers when the
sender omitted them. Unenrolled recipients get one durable spool file each.

> **Dual-stack note:** on 9front, `tcp!*!port` resolves to the IPv6
> wildcard. `smtpd` forks a child listener bound to the host's IPv4 address
> (`ip=` in `/net/ndb`), using the app name `<app>-v4`, and waits until a
> probe connect to that child succeeds before announcing the wildcard. The
> child therefore owns IPv4 first, which removes the startup race; if the
> child cannot start, the wildcard still serves IPv4 where the stack
> supports it. Passing a specific address (`tcp!192.0.2.10!25`) starts only
> that one listener.

Each DATA transaction writes one event file under `<mailRoot>/audit/` (0600 in
a 0700 directory): time, client, envelope sender, `From` domain, DKIM/SPF/DMARC
verdicts, action (`accept`, `dmarc-reject`, `from-reject`, `data-reject`,
`quota-reject`), mid, bytes, delivered/spooled counts, and the DMARC report
fields (`dkimdom`, `dkimsel`, `spfdom`, `rua`, `adkim`, `aspf`, `p`, `sp`,
`pct`, `spfaligned`, `dkimaligned`, `fo`, `dmarcdisp`). Separate files avoid
append races between forked sessions; the operator removes old events.

The DATA payload is streamed to a temporary spool file (250 MiB default, the
limit advertised in `EHLO`), so large messages are not copied line by line;
connections idle for five minutes are dropped. Deployments that advertise a
different limit can pass it as the optional eighth user argument (bytes,
default 250 MiB, hard cap 4 GiB):

```rc
smtpd smtpd tcp!*!25 mydomain.org /mail/o9mail/trusted_keys.tab \
	/usr/scott/mail/o9mail /tmp/o9spool /sys/lib/tls/mail.pem 536870912 &
```

New mail is stored as `O9SEAL3`: a short header followed by 1 MiB plaintext
blocks, each independently encrypted and length- and byte-prefixed. Mailfs
re-seals the message as `O9VAULT3` with the user's vault key using the same
block shape. Records are binary, so disk use is roughly the message size plus
a few hundred bytes of overhead, not a doubled hex copy. Sealing and unsealing
need roughly the message plus one chunk of scratch memory.
Legacy `O9SEAL1`, `O9SEAL2`, and `O9VAULT2` files are still read. Message
envelopes are `O9MAIL2` (source key plus raw message) or `O9MAIL3` (adds an
encrypted folder field); moves rewrite the envelope in place and keep the
source key for import dedup. DKIM verification and the sealing loop
both stream from the spool file, so the cap is bounded by disk and the read
path rather than by a second in-memory copy. `inbox/message` is a live file
with a ranged `readTextAt` hook: each 9P read decrypts only the chunk covering
the requested offset, so reading does not hold or re-decrypt the whole message.
`inbox/origin` and `inbox/folder` are TEXT entries refreshed on `inbox/select`.

To enable STARTTLS, append the path of a PEM server certificate as the sixth
user argument:

```rc
smtpd smtpd tcp!*!25 mydomain.org /mail/o9mail/trusted_keys.tab \
	/usr/scott/mail/o9mail /tmp/o9spool /sys/lib/tls/mail.pem &
```

The certificate's RSA private key must already be in the session's factotum
with `service=tls`. A certificate generated with the standard tools works:

```rc
auth/rsagen -b 2048 -t 'service=tls role=client' > /tmp/tlskey
auth/rsa2x509 'C=US O=example CN=mydomain.org' /tmp/tlskey |
	auth/pemencode CERTIFICATE > /sys/lib/tls/mail.pem
cat /tmp/tlskey > /mnt/factotum/ctl
```

Without the certificate argument, `smtpd` does not advertise or accept
STARTTLS. Client certificates are not requested.

The built-in listener forks a `smtpd -session` process for each accepted
connection, so an idle client cannot block new mail. The five-minute idle
timeout still releases stuck sessions. Each listener caps concurrent session processes at 64 by default and rejects
further connections with `421 4.7.0 too many concurrent sessions`; set the
cap with the optional final argument (9th word including the app name).
Dual-stack service has one cap per listener.
An external listener remains supported with `aux/listen1` and `-session`:

```rc
aux/listen1 -t tcp!*!25 /usr/scott/bin/amd64/smtpd smtpd -session \
	mydomain.org /mail/o9mail/trusted_keys.tab \
	/usr/scott/mail/o9mail /tmp/o9spool /sys/lib/tls/mail.pem &
```

`-t` keeps the listener running as the invoking user so it can read the
factotum key and write the spool; start it as a dedicated mail user. In this
mode `aux/listen1` supplies the connection on fd 0, logs go to the listener's
stderr, and each connection gets its own `smtpd` process. Session mode does not
fork the IPv4 child; `tcp!*!25` there binds the IPv6 wildcard only, so start a
second `aux/listen1` with the IPv4 address for dual-stack service.

### 4. Start the 9P Mailbox Service
```rc
mailfs mailfs /usr/scott/mail/o9mail /mail/o9mail/trusted_keys.tab 127.0.0.1 25 mydomain.org [/path/to/pins] &
```

The optional seventh argument is a TLS pin file used by outbox dispatch. With
it, `mailfs` requires the smarthost certificate to match a pin and refuses a
plaintext downgrade; without it, outbound TLS is opportunistic.

### 5. Start the Outbound Queue Runner
`smtpout` writes a failed delivery into the queue (`/tmp/o9queue` by default,
override with `-q`). `mailq` retries it. Its directory is separate from the
inbound spool; `smtpd`'s spool holds locally delivered mail, while the queue
holds outbound mail that still needs a remote server.

```rc
mailq mailq -s smtp.mydomain.org -p 25 -o /tmp/o9queue &
```

Add `-1` for a single pass, `-n <attempts>` to change the retry limit, and
`-i <seconds>` to change the poll interval. `/tmp` does not survive a reboot,
so point `-o` (and `smtpout -q`) at persistent storage for a real mail host.

A running queue can be inspected and changed without stopping it:

```rc
mailq mailq -o /tmp/o9queue -l             # id, attempts, next attempt, size, last error
mailq mailq -o /tmp/o9queue -f <id>        # try this entry now
mailq mailq -o /tmp/o9queue -drop <id>     # delete this entry
```

`-d` is already the local domain option, so deleting an entry is `-drop <id>`
rather than the `-d <id>` the roadmap first sketched.

A permanent failure (a 5xx answer, or the retry limit) queues a delivery
status notification to the envelope sender. It is an RFC 3464
`multipart/report; report-type=delivery-status`: a human-readable part, a
`message/delivery-status` part with `Reporting-MTA`, `Final-Recipient`,
`Action: failed`, `Status: 5.x.x` and `Diagnostic-Code`, and the original
message as `message/rfc822`. The null-sender loop guard is unchanged: a bounce
that cannot be delivered is dropped rather than bounced again.

Both `smtpout` and `mailq` accept `-pin <file>` to require a pinned peer
certificate. The file uses the standard TLS pin format:

```text
x509 sha256=<hex-or-base64> smtp.example.com
```

Do not guess the value. Run one delivery without `-pin` against a server that
offers STARTTLS; a mismatch reports the observed value, which can be copied
into the pin file:

```text
smtpout: delivery failed: 451 4.7.0 no pinned certificate for smtp.example.com (sha256=...)
```

With `-pin`, a missing or mismatched entry leaves the message in the queue with
a `451`, so fixing the pin file lets the retry succeed. A server that does not
offer STARTTLS at all is refused as well, so a pin file also prevents a
downgrade to plaintext.

### 6. Read and Send Email via 9P
Mount the mailbox filesystem inside your authenticated session:
```rc
# Load private key into factotum
cat /usr/scott/keyring/alice.key > /mnt/factotum/ctl

# A single-key factotum works untagged. If it holds keys for several users,
# tag this key with appuser=alice (and service=appuser app=o9mail) so mailfs
# selects the right one.

# Mount synthetic filesystem
mount /srv/mailfs /mail

# Unlock your private symmetric vault
sid=`{cat /mail/clone}
# ... perform challenge-response authentication with /mail/$sid/ctl ...
echo 'my-passphrase' > /mail/$sid/view/unlock

# Read inbound mail
cat /mail/$sid/view/inbox/index.tab
echo '<mid>' > /mail/$sid/view/inbox/select
cat /mail/$sid/view/inbox/message

# Send signed mail
echo -n 'recipient@remote.com' > /mail/$sid/view/outbox/to
echo -n 'Subject line' > /mail/$sid/view/outbox/subject
echo 'Hello from 9front!' > /mail/$sid/view/outbox/body
echo send > /mail/$sid/view/outbox/send
cat /mail/$sid/view/outbox/status
```

#### Remote mount over TLS

`mailfs` exports a single 9P connection, and nothing on the wire encrypts it,
so a remote mount goes through `9pmux`. On the server, generate the proxy's
TLS key and certificate and start the proxy; the certificate is what clients
pin:

```rc
auth/rsagen -t 'service=tls role=client owner=*' >/tmp/9pmux.key
auth/rsa2x509 'C=US CN=mail.mydomain.org' /tmp/9pmux.key |
	auth/pemencode CERTIFICATE >/lib/tls/9pmux.pem
cat /tmp/9pmux.key >/mnt/factotum/ctl
9pmux proxy mailfs tcp!*!564 /lib/tls/9pmux.pem &
```

9front's `tlsServer` asks factotum for a `proto=rsa service=tls role=client`
key, so the key is generated with that role even though the proxy is the
server side.

On the client, copy `/lib/tls/9pmux.pem` over an authenticated channel, post
the pinned tunnel as a local service, and mount it. `srv` checks the peer
certificate against that file and refuses anything else, so a wrong file fails
the mount instead of quietly downgrading:

```rc
9pmux srv tcp!mail.mydomain.org!564 /lib/tls/9pmux.pem mailtls
mount /srv/mailtls /mail
```

`9pmux srv` cannot mount for its caller: every o9 binary runs in its own
namespace, so the mount would vanish with the process. `/srv` is shared, which
is why the connection is posted there and mounted by the caller.

For several local clients, `9pmux forward` does the same job and keeps a
listener instead; every mount through it shares the one session:

```rc
9pmux forward tcp!mail.mydomain.org!564 /lib/tls/9pmux.pem tcp!127.0.0.1!5649 &
srv tcp!127.0.0.1!5649 mailtls
mount /srv/mailtls /mail
```

From there the session protocol above is unchanged. Both halves serve each
client in its own process, and clients take turns on the one 9P session: a
client killed with a request outstanding gives the turn back to the next one.
`test/test_p9tls_qemu.py` exercises this path end to end, including a
certificate mismatch and a plaintext client.

#### Back up and restore

`o9backup` copies the ciphertext tree without opening a message and writes a
SHA-256 manifest:

```rc
o9backup o9backup /usr/scott/mail/o9mail /backup/o9mail-2026-12-01
o9backup o9backup -verify /backup/o9mail-2026-12-01
```

`-verify` re-hashes every file the manifest lists and names each one that is
missing or changed, then reports `verify checked=<n> bad=<m>`. A copy of the
same generation is a store, so restoring it is a copy back:

```rc
mkdir /var/mail/o9mail-restored; chmod 700 /var/mail/o9mail-restored
dircp /backup/o9mail-2026-12-01 /var/mail/o9mail-restored
mailfs mailfs /var/mail/o9mail-restored /mail/o9mail/trusted_keys.tab &
```

The restored root must be mode 0700 and owned by the mailbox user, or
`mailfs` refuses it as a private root.

Restoring an *older* backup over a store that has seen newer mail takes more
than a copy, because `dircp` adds and never deletes, and the counts cache and
the dedup index in the destination describe mail the backup does not contain.
Stop `mailfs` and use `-restore`, which does the three steps in the order that
matters:

```rc
o9backup o9backup -restore /backup/o9mail-2026-12-01 /var/mail/o9mail
```

1. It clears `counts.tab`, `dedup/ready`, `dedup/clean` and the dedup bucket
   tables **before** it copies anything, so a restore that stops part way
   leaves no `ready` marker certifying an index the messages do not match.
2. It removes every file under the destination that the backup's MANIFEST does
   not list: the newer messages, their flags and sidecars, a stale MANIFEST.
3. It copies each MANIFEST entry except that reconcile state, re-hashing every
   copy against the manifest digest, then writes `RESTORE` into the root as a
   record of what it did.

The next unlock rebuilds the folder counts and the dedup index from disk
(`mailfs: dedup rebuild messages=<n> ... ready=1`). The vault material is
restored from the backup, so the passphrase that was in force **when the
backup was taken** is the one that opens the store again; if the live store
had been re-keyed, `-restore` names each affected user on stdout and in
`RESTORE` instead of leaving unreadable mail behind quietly. A passphrase from
after the rotation is refused as a bad check value, not accepted. `-restore`
refuses a backup that does not verify and touches nothing.

`-restore-clear <dest>` runs only step 1. It is the recovery step for a
restore that was interrupted after the copy started (for example a `dircp`
that died): with `ready` and the counts cache gone, the next unlock reconciles
instead of trusting them.

`test/test_backup_qemu.py` covers the same-generation copy and `-verify`;
`test/test_backup_restore_qemu.py` restores an older backup over a newer store
with a vault rotation in between and checks the dropped messages, the rebuilt
counts and dedup index, the readable message and the refused passphrase, with
the plain `dircp` restore as the negative control.

### 7. Launch the Native Graphical Email Client
Run the dedicated desktop mail client with three-pane browsing and direct DKIM composing:
```rc
# Launch interactive Rio GUI window
o9mail o9mail -i

# Run automated headless verification suite
o9mail o9mail
```

### 8. Launch the Server Administration Console
Administrate daemons, generate DKIM keys, enroll AppUser recipients, and monitor logs:
```rc
# Launch interactive Rio GUI window
o9admin o9admin -i

# Run automated headless verification suite
o9admin o9admin
```

### 9. Generate DMARC Aggregate Reports
`smtpd` records the evaluated DMARC policy and aligned results in each audit
event. `o9report` turns the previous 24 hours into per-domain reports:
```rc
# auditDir outDir [start end org email]
o9report o9report /mail/o9mail/audit /mail/o9mail/reports \
    1700000000 1700086400 example.com dmarc@example.com
```
Omit the range to use the previous 24 hours. Each domain produces
`<domain>-<start>-<end>.xml`, `.xml.gz`, `.eml`, and `.rcpt`. The XML follows
RFC 7489 Appendix C, and the gzip writer uses stored DEFLATE blocks, so no
external compressor is needed. Send the prepared message through the existing
outbound path:
```rc
for(f in reports/*.eml) {
    base=`{echo $f | sed 's/\.eml$//'}
    to=`{cat $base.rcpt}
    smtpout smtpout -s smtp.example.com -p 25 -d example.com \
        -k /mail/o9mail/dkim_example.com.key -sel 2026 \
        dmarc@example.com $to $f
}
```
Run it from the site's scheduler. Audit files stay available to the admin
console. Forensic (`ruf=`) reports are not generated because they export
message headers and content; aggregate reports carry only metadata.

---

## Verification & Testing

The core suites are standalone binaries (run them with the app name as the
first argument):

* **`test_sec.o9`**: DKIM RSA signing and verification (RFC 6376), relaxed
  canonicalization, streaming verification from a spool file, SPF, and DMARC
  alignment. It also includes a large-body regression: a body with bare LF line
  endings and a 12 KiB header must verify, printing `BIG_DKIM_PASS`.
* **`test_vault_chunk.o9`**: seals and reopens a multi-megabyte plaintext with
  the chunked `O9VAULT3` format and prints `MATCH`.
* **`test_seal2.o9`**: unseals an O9SEAL3 file through factotum and checks
  ranged reads across a 1 MiB chunk boundary.
* **`test_from.o9`**: checks outbox sender binding (`From:` must be the
  principal), mixed-address rejection, `X-Foo-From:` handling, and CR/LF
  validation for subjects and recipients.
* **`test_dkim_canon.o9`**: interop check against an independent RFC 6376
  implementation. It verifies all four canonicalization combinations, an
  absent `c=` tag, a single `c=` value, duplicate `Received:` headers, a
  tampered body, a non-standard top-down duplicate signature, expired,
  future, and malformed `x=` lifetimes, `i=` identity alignment, and two
  signatures with a tampered top one, then signs with both the in-memory and
  streaming signers.

```rc
# after building the tests beside the daemons
./test_sec test_sec
./test_vault_chunk test_vault_chunk
./test_seal2 test_seal2 alice /path/to/<mid>.enc
./test_from test_from
./test_dkim_canon test_dkim_canon
```

**`test_spf.o9`** is the live SPF check. It covers `ip4`, `ip6` (including
IPv4-mapped clients), `a`, `mx`, `exists:`, `ptr`, `include:`, `redirect=`, macro expansion and
transformations, an unknown mechanism, and real `gmail.com`/`google.com`
records over IPv4 and IPv6. It needs working DNS and is not part of the offline self-tests.

**`test_dkim_canon.o9`** needs fixtures from `test/dkim_oracle.py`, an
independent Python implementation that shares no code with o9mail:

```rc
# on the host, in the build tree
python3 test/dkim_oracle.py /home/scott/Repo/o9mail-build/oracle
# on 9front, with that tree mounted at /n/repo
./test_dkim_canon test_dkim_canon
# back on the host, verify o9mail's own signatures
python3 test/dkim_oracle.py /home/scott/Repo/o9mail-build/oracle --verify-only
```

The oracle produces a Plan 9 factotum key, the signed fixtures, and a second
key with an OpenSSL-style `!c2` that the signer must refuse.

Live integration helpers live in `test/`: `live_imaps.py`,
`live_starttls.py`, `live_smtp_queue.rc`, and `test_mailfs_qemu.py`. They need
an external IMAPS/SMTP peer or a disposable 9front VM; they are not part of the
offline self-tests.

`test/test_mailfs_qemu.py <9front.img>` builds `mailfs`, `enroll`, `respond`,
`upas-sync`, `o9report`, and `o9admin` with `O9_ROOT` (default
`../o9c-build-latest`), boots a disposable amd64 image (the image must provide
`9pc64`), and exercises the AppUser handshake, vault reads, view reads, and a
UPAS import. It needs `mtools` and `qemu-system-x86_64`. On an amd64 image it
completes the AppUser handshake, the vault binary roundtrip, the encrypted
account, the offline and live IMAPS imports, digest dedup, the
interrupted-write recovery cases, the quota and Archive view moves, audit
rotation with archived-event report replay, the o9admin audit view with an
archive directory present, and both headless client modes (sample data and a
live mounted view).

---

## License

BSD 3-Clause. Designed and built for Plan 9 and 9front.
