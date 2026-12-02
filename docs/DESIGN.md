# Mail service design

The service is an application server mounted through 9P. AppUser's verified
principal chooses the mailbox; client path names, Plan 9 usernames, display
names, and email addresses never choose one. The service's local enrollment
table holds only public keys and is the authorization source until an operator
adds a managed enrollment flow. The private key stays in the user's factotum.
`mailfs` unseals with the factotum of the process running it; run it in the
user's session so that is the user's own factotum. A shared multi-user process
would need each user's private key in its factotum (escrow) and should be
avoided; client-side unsealing is future work.

Key custody is explicit: `trusted_keys.tab` holds only per-user public
modulus/exponent values for authentication; the user private key remains in the
factotum. The DKIM file `<mailRoot>/dkim_<domain>.key` is a domain service
private key used for outbound signing (and its public modulus is read for
inbound verification); it is not a user key. The vault key exists only in
memory while a session is unlocked, and the per-message keys exist only sealed
inside the `.enc` files.

```text
9front factotum ──sign challenge──> AppUser gate
                                     │ verified principal
                                     v
                               private 9P view
                                     │
                             unlocked Vault in RAM
                                     │
                         ciphertext mailbox on disk
```

An unlock passphrase derives a symmetric per-user Vault key from a stored
random salt. The first unlock writes an encrypted check value. A later unlock
must open that check value. The service only stores opaque, authenticated
ciphertext. This suits user-controlled storage but means unattended fetching
cannot resume after a daemon restart. The delivery worker must queue securely
or return a temporary failure until unlock; an eventual device-held recipient
key or public-key envelope could remove that availability limit.

A factotum may hold keys for several principals. Enrollment writes each public
key into the canonical multi-row `trusted_keys.tab`, and private keys carry a
`appuser=<principal>` selector. AppUser challenge signing prefers the tagged
key and falls back to the untagged selector when a single-key factotum has no
tag, so the same binary works in both deployments. `MailRsaUnsealKeyRaw`
selects the same attribute when unsealing `O9SEAL3` keys. The neutral name is
deliberate: factotum treats `user=` as its OS user and restricts `role=client`
decryption to keys owned by that user, which would defeat a shared factotum. The disposable VM test
`test/test_multiuser_qemu.py` starts one factotum and one `mailfs` per user
and verifies single-recipient and shared-recipient delivery, both sealed sets
unsealing, separate indexes, cross-service authentication denial, and refusal
of the other user's password. A single shared factotum is not a decryption
deployment: stock factotum's RSA client role is tied to the factotum's OS
user, so it cannot serve several application principals even when the keys
carry distinct selectors.

For inbound IMAPS mail, `upas-sync` uses a configured account from the
authenticated view, asks an already-running `upas/fs` to open that account,
and imports raw messages. UPAS uses the caller's factotum for the IMAP
credential. The helper requires a mail certificate pin set before it opens a
network connection. Only an `imaps` account is accepted. The configured
hostname must match a separate command-line expected hostname. The account
record is encrypted at rest and does not carry the password.
The helper leaves a named UPAS mailbox open for reuse; reading its directory
refreshes it. The current design supports one configured account per user and
expects a dedicated `upas/fs` instance for that account. With
`WATCH_SECONDS` as the sixth user argument, the worker loops: a locked view,
missing pins, or an unavailable mailbox backs off from the base interval to
24 hours, and a reachable mailbox resets the interval. One-shot mode remains
the default.

Each import source key lives inside the authenticated ciphertext along with
the raw message. This makes a message and its dedup identity one durable
unit. The `O9MAIL3` envelope adds an encrypted folder field: moving a message
to Trash, Drafts, or Archive rewrites the envelope in place and preserves the
source key and raw bytes, so moving mail does not defeat import dedup. Permanent
deletion is accepted only for a message whose folder is Trash, making the
two-step delete server-enforced rather than a client convention. Duplicate
lookup uses the per-user sharded HMAC index described below; the lookup itself
opens and unseals no message. The client lists from the paged metadata and
loads a body only when a row is selected; search over that metadata remains
future work. A digest collision or two identical
deliveries in the same account can coalesce, so a later version should use
IMAP UID and UIDVALIDITY as the primary source key.

Inbound `smtpd` owns its listener by default and forks one `-session` process
per accepted connection, so a stalled client cannot block new mail; the
five-minute idle timeout releases stuck sessions. Each listener caps concurrent
session processes (default 64, configurable) and returns `421 4.7.0` when full.
`O9MAIL_RATE_IP` and `O9MAIL_RATE_RCPT` enable token buckets per client IP at
`MAIL FROM` and per local recipient at `RCPT TO`; `O9MAIL_RATE_BURST` sets the
bucket size (default the per-minute rate) and `O9MAIL_RATE_DIR` the shared
state directory. Exceeding a bucket returns `452 4.7.0` and logs
`rate reject`. The bucket lives on disk under an exclusive per-key lock
because the listener forks one process per connection; an unavailable lock
fails open rather than blocking mail.
DATA framing is strict:
only CRLF line endings are accepted, and a bare LF or CR is rejected with
`550 5.6.0` and the connection is closed, so buffered commands after the bad
line cannot be interpreted as a second transaction. This prevents SMTP
smuggling through a relay that would otherwise accept `\n.\n`. An external `aux/listen1` with `-session` remains supported and
gives the connection on fd 0. Session mode sends logs to the listener's stderr
so they never enter the SMTP stream.

For SMTP delivery, `smtpout` talks RFC 5321 directly and `mailq` owns the
outbound retry queue. The two directories are deliberately separate:
`smtpd`'s spool is the local inbound drop for recipients with no unlocked
vault, while `/tmp/o9queue` (or the `-o` path) holds outbound messages that
have not yet reached their destination. A queue entry is `<id>.eml` with a
`Return-Path:`/`X-Envelope-To:` prelude and a `<id>.state` next to it holding
attempt count, next attempt time, and last error. Transient failures back off
from 60 seconds to 24 hours; permanent 5xx errors or the attempt limit queue a
bounce to the envelope sender and set the original aside as `<id>.failed`.
When a multi-recipient transaction fails permanently, `mailq` retries each
recipient alone so only the rejected addresses are bounced and the delivered
ones are not repeated.
State files are 0600 and the queue directory is 0700. Queue payloads are
sealed at rest when `O9MAIL_QUEUE_KEY` (64 hex) or `<queue>/.key` is set:
`O9QUEUE2\n`, a random 16-byte prefix, a header MAC, then 1 MiB chunks of
`flag | len | mac | ciphertext`. Each chunk uses XChaCha20-Poly1305 with
nonce `prefix || counter` and AAD `flag || counter`; the authenticated final
flag means truncation, reordering, or appending a chunk fails. `smtpout`
seals each entry after writing it, and `mailq` decrypts to a private
`.plain` temporary for the duration of one attempt, removing it after.
State files stay clear because they hold only attempts and errors. A
chunked format is used so a large message is never buffered whole.

Outgoing mail should use UPAS `marshal`/`send` and factotum-managed server
credentials where the deployment already runs UPAS. Mail submission and mail
reading remain distinct rights. `smtpout` computes the DKIM body hash while
reading the message file incrementally and writes the signed message to a
temporary file; delivery streams that file. `mailq` finds the payload offset
from the queue envelope and streams the rest of the file, so neither path holds
a large message in memory or truncates it.

DKIM verification follows RFC 6376 rather than only this implementation's own
output: simple and relaxed canonicalization are accepted in all four
combinations, an absent `c=` tag means `simple/simple`, duplicate signed
headers are consumed bottom-up (section 5.4.2), and a signature whose `h=`
does not cover `From` fails even when the RSA check would pass. The signer
selects duplicates the same way and verifies its own signature against the
public key before releasing it, so a key file whose CRT parameters use a
foreign convention fails closed instead of producing mail every verifier
rejects.

Each ingress verdict is also written as a separate one-line file under
`<mailRoot>/audit/`, so concurrent session processes never append to the same
file and a crash cannot truncate earlier events. The admin console reads the
newest files; old ones are removed by the operator.

DMARC aggregate reporting reads the same audit events that the admin console
displays. Each event carries the evaluated policy (`p`, `sp`, `adkim`, `aspf`,
`pct`, `fo`), the `rua` request, the aligned SPF/DKIM results and their
domains/selectors, the source IP, both From identities, and the applied
disposition. `o9report` groups them by policy domain and `rua`, emits RFC 7489
Appendix C XML, and compresses it with a stored-block gzip writer so the
system needs no zlib or external compressor. It also writes a base64
`application/gzip` MIME message and a `.rcpt` sidecar, leaving DKIM signing
and delivery to the existing `smtpout`/`mailq` path. Forensic (`ruf=`)
reports are deliberately omitted because they would export message content;
only aggregate metadata leaves the node. Event files are named by epoch
seconds; `o9report o9report rotate <auditDir> <days>` copies files older than
the cutoff into `audit/archive/YYYY-MM/`, renames the completed copy into
place, and removes the live source. 9P has no cross-directory rename, so the
copy is completed before the source is removed; if an interrupted removal
leaves both copies, the report dedupes events by `time` and `mid`.
Report mode lists the live directory and the two-level
`audit/archive/YYYY-MM/` tree, so a rotated event still contributes to its
reporting window. Files without a leading epoch
timestamp are left in place.

Inbound mail must carry exactly one parseable `From:` header in the header
block; missing, duplicate, multi-address, folded-unparseable, or body-only
`From:` lines are rejected with `550 5.6.0`, and DMARC never falls back to the
envelope domain.  DMARC discovery falls back from the exact `From` domain to
its organizational domain as defined by the Public Suffix List
(`$O9MAIL_PSL`, default `/lib/ndb/public_suffix_list.dat`); if no list is
readable the exact domain is used, so the fallback fails closed. Outbound
submission is bound to the authenticated AppUser: the outbox rejects a
raw message whose `From:` is not `<principal>@<domain>` (and adds one when it is
missing), rejects CR/LF in the subject and recipient fields, and validates every
envelope address before it reaches an SMTP command. The DKIM key and selector
come from `<mailRoot>/dkim_<domain>.key`; `/tmp` is never consulted. The IMAPS
worker's watch mode supplies per-account polling, exponential backoff, and
locked-mailbox retry; the site's process supervisor supplies the per-user
scheduling.

Each view records the last activity time. With `O9MAIL_IDLE` set to a positive
number of seconds, a read or write after that interval closes the vault and
clears staged state before the operation runs; `status` reports `locked`.
`unlock` is exempt from the idle check and starts a new interval, so a client
can recover without restarting mailfs. `O9MAIL_IDLE` defaults to `0`, which
keeps the explicit `lock` behavior.

The GUI will follow the Evolution pattern: account list, folder tree, message
list, message view, composer, and a setup dialog. It will consume only the
mounted service files. The wire data is `.tab` where structured data fits;
raw RFC 5322 bytes remain raw. A future index can expose subject, sender,
date, flags, and threading after unlock, generated from encrypted metadata.

Inbound submission can be upgraded with STARTTLS when `smtpd` is given a PEM
certificate path. The private key stays in factotum, so the daemon never reads
a key file. STARTTLS only protects the hop from client to this server; it does
not authenticate the client or replace submission authorization. `smtpout`
upgrades to TLS when the remote side advertises STARTTLS. With `-pin <file>`
it also requires the peer certificate to match an `x509 sha256=…` entry; a
mismatch is a transient failure, so `mailq` keeps the message queued until an
operator fixes the pin. Without `-pin`, outbound TLS is opportunistic and
does not authenticate the peer.

Inbound mail is stored as `O9SEAL3`: a header with the plaintext length and
RSA-sealed message key, followed by 1 MiB plaintext blocks, each a
length-prefixed binary AEAD record. Mailfs reads one block at a time into a
preallocated buffer and re-seals the message as `O9VAULT3` under the user's
vault key using the same chunk shape. New messages are written under the
sharded path as `<ab>/<cd>/<mid>.enc.tmp`, marked complete with
`<mid>.enc.done`, then renamed to `<mid>.enc`; an unlock promotes a completed
`.tmp` only when its `.done` marker exists, so an interrupted write is never
mistaken for mail. A legacy flat `<userDir>/<mid>.enc` is migrated to its
shard on access or recovery, with the copy verified before the flat source is
removed (see below). The ranged read path understands both
`O9MAIL2` and `O9MAIL3` raw offsets and decodes binary `O9VAULT3` chunks. Because `dirwstat` will not replace an
existing name, the reseal first moves the readable copy to `path.old`, renames
the completed `path.tmp` into place, and then removes `path.old`; a crash
leaves either the old copy or the completed temporary copy recoverable rather
than truncating the message. On the next unlock, mailfs promotes the
completed temporary copy when the final name is missing, restores the old copy
when only that remains, and discards stale artifacts when the final file is
present; a lone temporary file without either final or old copy is left for
inspection rather than deleted.

## Million-Message Mailbox: Sharded Storage and Index

The target is at least 1,000,000 messages per user with no fixed cap. Deliver,
duplicate lookup, select, and read must cost O(1) at 10 or 1,000,000 messages.
A flat directory and a flat index fail because Plan 9 directory reads and
whole-index rewrites grow with the mailbox. The mailbox is sharded by the
message id and the duplicate index by a keyed tag. There is no message-count
refusal; `O9MAIL_QUOTA` is the only storage bound.

**Sharded storage.** Each 32-hex `.enc` message lives at
`<userDir>/<ab>/<cd>/<mid>.enc`, where `ab` is `mid[0..1]` and `cd` is
`mid[2..3]`. The 65,536 leaf shard directories are created lazily with mode
`0700`. At 1,000,000 messages a leaf holds about 15 files, so lookup, select,
read, and delivery touch one leaf and cost O(1). `smtpd`, `mailfs`, and
`o9admin` use this layout; `o9admin` walks it for vault counts and reads
`quota.used` for the quota card. `smtpd` computes
`<userDir>/<ab>/<cd>/<mid>.enc` from the random `mid` before sealing, and
`mailfs` resolves a `mid` by checking `<userDir>/<ab>/<cd>/<mid>.enc` first
and falling back to the legacy flat `<userDir>/<mid>.enc`.

**Safe migration.** 9P has no cross-directory rename, so a legacy flat file is
never removed or moved until the copy is verified:

1. Copy `<userDir>/<mid>.enc` to `<ab>/<cd>/<mid>.enc.tmp` (mode `0600`)
   while computing SHA-256.
2. Re-read the `.tmp`, verify its exact length and SHA-256 against the flat
   source.
3. Write a zero-byte `.done` marker, rename `.tmp` to `<mid>.enc` with
   `dirwstat`, and remove `.done`.
4. Stat the final sharded file to confirm the expected length.
5. Only then remove the flat source.

If the sharded target already exists, remove the flat source only when its
length and SHA-256 match the target; otherwise leave both files and log an
error for the operator. Migration runs on access and during recovery.

**O(1) quota.** `<userDir>/quota.used` (mode `0600`) holds the current byte
total for the user's 32-hex `.enc` files. It is not a 32-hex `.enc` itself, so
it is excluded from the listing and quota. `mailfs` keeps the same value in
memory and updates it by `+new - old` on commit, draft save/update, folder
move, and delete. `smtpd` takes the per-user quota lock around the quota
check, delivery, and update. `mailfs` takes the same lock when it updates the
file and refreshes its in-memory copy. `quotaAllows` reads the cache plus the
size of the candidate file instead of walking the shards. Recovery and rebuild
reconcile the cache by walking the shards once; `O9MAIL_QUOTA=0` disables the
cap, and moving between folders applies only the small envelope-size delta.

**HMAC key and sharded index.** `<userDir>/dedup.key.enc` (mode `0600`) holds
a random 256-bit key generated with `keygen()` on first unlock or when the file
is missing. The key is sealed under the user's symmetric `Vault`, kept only in
session RAM while unlocked, and cleared on lock. It is not a 32-hex `.enc`, so
it is excluded from the message listing and quota.

For each tagged source, `mailfs` computes

```text
tag = HMAC-SHA256(dedup_key, source)
```

with Plan 9 `libsec`'s `hmac_sha2_256`. The index is sharded by the first four
hex characters of `tag`: `<userDir>/dedup/<t0t1>/<t2t3>.idx`, with 65,536
buckets created lazily at mode `0600` in shard directories at mode `0700`.
Each bucket starts with `O9DEDUP1\n`
and holds `<64-hex-tag> <32-hex-mid>\n` lines; at 1,000,000 messages a bucket
has about 15 lines (~1.5 KB). The tags are keyed PRFs, so the on-disk index
leaks no source metadata. `<userDir>/dedup/ready` (mode `0600`) containing
`O9DEDUP1\n` marks the index as initialized. `<userDir>/dedup/clean` holds the
same word and certifies that every bucket was verified and no bucket write was
in flight when it was written.

**Zero-unseal duplicate detection.** On a normal unlock with `dedup.key.enc`,
`dedup/ready`, and `dedup/clean`, `mailfs` does not scan the mailbox, scan the
buckets, or unseal any message. Without `dedup/clean` it verifies every bucket
in one C pass (`MailDedupVerifyAllRaw`) and writes the marker if the set is
intact. On `inbox/commit` with a non-empty `source`, it computes the tag, reads only
`<userDir>/dedup/<t0t1>/<t2t3>.idx`, and checks the tag. If the tag maps to a
`mid` and `msgPath(principal, mid)` still exists, it returns `duplicate <mid>`
with zero `openEnvelope` calls and zero factotum RSA unseals. A stale entry
whose `.enc` is gone is removed. `inbox/commit` never scans or unseals
`smtpd`-delivered `O9SEAL3` files: their origins are `smtp:<sender>:<mid>`
with fresh random `mid`s, so they cannot match an imported source.

**Atomic commit and delete.** A tagged commit stages
`<ab>/<cd>/<mid>.enc.tmp` and `.done` and
`dedup/<t0t1>/<t2t3>.idx.tmp` and `.done`; it renames the message into place,
removes the message `.done`, and atomically replaces the single bucket through
the `.old`/`.tmp`/`.done` sequence. Permanent deletion from Trash removes the
entry from that one bucket and rewrites the bucket atomically.

**Paged listing.** `/<session>/view/inbox/index.tab` remains the full stable
lexicographic listing for small mailboxes and existing clients: it walks every
existing shard in `ab`/`cd` order (placing legacy flat files by their `mid`'s
shard position), skips `DMDIR` entries, has no 128-message cap, and slices
fixed 33-byte records. It is O(N), which is acceptable for compatibility.

New live files under `/<session>/view/inbox/` provide paging:

- `page.ctl` (writable) accepts `after <32-hex-mid> <limit>` for a keyset
  cursor, `after - <limit>` for the start, or `<offset> <limit>`. The default
  is `0 100`; `limit` is clamped to `1..1000`.
- `page.tab` (readable) is an `o9mail_page_v3` page containing at most `limit`
  rows. Each row carries `id`, `kind`, `from`, `to`, `subject`, `date`,
  `size`, `folder`, `flags`, and `meta`. Metadata comes from the sidecar
  described below, so the service does not unseal a message to list it.
- `page.next` (readable) is the last `mid` on the page, or empty at the end.
- `inbox/read` (writable) takes a `mid` and records it as read.
- `inbox/flag` (readable) reports `read` or `unread` for the selected message.

Read state is one small file at `<userDir>/flags/<ab>/<cd>/<mid>.flag`; it
never stores message content. Deleting a message removes its flag. A missing
flag means unread, so existing mailboxes need no migration.

**Folder counts.** `<userDir>/counts.tab` holds five fixed lines,
`<folder> <total> <unread>`. `inbox/counts.tab` serves them. `mailfs` adjusts
them on commit, draft save, Sent archive, move, and delete, and `smtpd`
increments Inbox on delivery. Every update takes the same `quota.lock` that
guards `quota.used`, and rewrites the small file, so a delivery and a mailbox
mutation cannot lose each other's increment. `markRead` decrements unread
once, using the message's folder from its sidecar (or a read-only open when
the sidecar is absent). If `counts.tab` is missing at unlock, one C pass walks
the shards, reads the sidecars, and writes exact counts; a message without a
sidecar counts as unread Inbox, which is where SMTP and pre-sidecar mail
start. A rebuild also recomputes the file after it fills the sidecars.

**Metadata sidecar.** Each message has a small
`<userDir>/<ab>/<cd>/<mid>.meta` file holding one tab-separated line:
`From`, `To`, `Subject`, `Date`, plaintext size, and folder. The line is
sealed with XChaCha20-Poly1305 under a key derived as
`HMAC-SHA256(dedup_key, "o9meta")`, with a fresh 24-byte nonce per write and
the `O9META1` header, so the sidecar leaks no header data. It is written
when the plaintext is available: `inbox/commit`, draft save, the Sent
archive, and a rebuild. `inbox/move` re-seals it with the new folder and
permanent delete removes it. SMTP-delivered mail and mail from before this
format has no sidecar; the first `inbox/message` read writes one, and the
client opens only those `meta=0` rows once. A missing or damaged sidecar is
not an error: the row still lists with empty fields and `meta=0`.

**Submission AUTH.** `o9passwd` writes
`<mailRoot>/<local>/submission.pass`, a `0600` verifier of salt, iterated
HMAC-SHA256, and the round count; the password itself is never stored. With
`O9MAIL_AUTH=1`, `smtpd` advertises `AUTH PLAIN LOGIN`, verifies the presented
password against that file, and binds `MAIL FROM` to
`<authenticated-local>@<domain>`. Authentication does not enable relaying:
`RCPT TO` still accepts only the local domain and enrolled local parts.

**Backup.** `o9backup` copies a mailbox tree without opening a message,
skips live `.tmp`/`.done`/`.old` artifacts and lock files, preserves modes,
and writes `MANIFEST` with a SHA-256 and mode for every file. The result is
the same ciphertext a running `mailfs` uses, so a same-generation restore is
a copy back into place while `mailfs` is stopped. An older backup restored
over a store that has seen newer mail goes through `o9backup -restore`,
because a copy adds and never deletes: it clears `counts.tab`, `dedup/ready`
and the dedup bucket tables before it moves anything, drops every file the
`MANIFEST` does not list, copies the rest re-hashing each file against the
manifest, and records the run in `<root>/RESTORE`. The next unlock rebuilds
the counts and the vault-keyed dedup index from the restored files. The
backup's `salt` and `check.enc` are restored as well, so the passphrase in
force when the backup was taken is what opens the store again; a rotation
after the backup makes the tool name the affected user instead of leaving
unreadable mail behind quietly.

**Trash retention.** Moving a message to Trash writes
`<userDir>/trash/<ab>/<cd>/<mid>` with the entry epoch; moving it out or
deleting it removes that marker. With `O9MAIL_TRASH_DAYS` positive, unlock
purges markers older than the cutoff, and `inbox/purge` (writable) runs the
same purge on demand. `O9MAIL_TRASH_NOW` pins the clock for tests. A purge
removes the message, flag, sidecar, and trash marker, drops its dedup entry,
and adjusts quota and counts; walking the trash tree costs the number of
Trash messages, not the mailbox size.

Because shard names order lexicographically by `ab`/`cd` matching `mid[0..3]`,
`after <mid> <limit>` skips directly to the shard for that `mid`, reads only
existing sorted two-hex subdirectories, never probes empty shards, and reads
only enough leaves to emit `limit` sorted rows. The keyset page is O(limit),
independent of N. The numeric `<offset> <limit>` form is retained for
compatibility and costs O(offset).

**Recovery and rebuild.** `MailRecoverDirRaw` walks the user metadata
(`dedup.key.enc`, `quota.used`, `dedup/ready`), any legacy flat `.enc`
artifacts, every existing message shard `<userDir>/<ab>/<cd>/`, and every
existing dedup shard `<userDir>/dedup/<t0t1>/`. It applies the
`.tmp`/`.done`/`.old` promotion, restore, and cleanup rules to message files
and buckets, and runs the copy-verified flat-to-shard migration for every
legacy flat `.enc`. The walk is artifact-driven: only directory entries whose
name carries one of those three suffixes are examined, so a mailbox with no
interrupted write costs one directory read per shard and no per-file stats.

On unlock, if `dedup.key.enc` was newly created, `dedup/ready` is missing, or a
bucket is corrupt, `mailfs` rebuilds the sharded index across all shards,
skipping unreadable envelopes rather than failing the unlock, reconciles
`quota.used`, and writes `dedup/ready` atomically. Rebuild extracts each
source tag with a read-only unseal and does not rewrite an `O9SEAL3` file, so
untouched messages keep their format. If `ready` is intact and recovery
promoted specific `.enc` files, `mailfs` indexes only those promoted files and
leaves the rest of the mailbox alone.

`dedup/clean` is the fast-unlock mark. A session that verified the index
removes it before each bucket mutation and writes it again on `lock` when
every write completed; a rebuild writes it after publishing `ready`.
Because every bucket replacement goes through `MailAtomicWriteRaw`, a
completed write leaves the bucket structurally valid. Losing the process
before `lock` therefore leaves no mark and the next unlock scans; losing it
after `lock` skips the scan. The mark never replaces `ready`: deleting
`ready` still forces a rebuild, and damage from outside the service is found
by the one-pass scan while the mark is absent.

**Verification and scale plan.** `mailfs` logs envelope-open and RSA-unseal
counts for duplicate hits, promoted files, and rebuilds; a hit logs
`dedup hit mid=... opens=0 unseals=0`.

The 300-message VM test (`test/test_mailbox_cap_qemu.py`) delivers 300 messages
through both `inbox/commit` and untouched `smtpd` `O9SEAL3` delivery. It checks
the full `index.tab` and the `page.ctl`/`page.tab`/`page.next` cursor, confirms
the untouched `smtpd` files are still `O9SEAL3`, and checks duplicate 1 with
zero opens and zero unseals. It then deletes `dedup/ready` and simulates an
interrupted `<mid>.enc.tmp`/`.done` write before a restart; the unlock rebuilds
the index read-only without rewriting the `O9SEAL3` files, recovers the
interrupted message, and checks duplicate 300 with zero opens and zero unseals.
It checks a flat-to-shard copy-verified migration, then reads all 300 messages
to prove every one is readable.

A scale test at 1,000, 10,000, and 50,000 messages exercises sharded storage,
the sharded HMAC index, the cached quota, select+read, and cursor paging, and
reports per-operation latency to show flat O(1) cost as the mailbox grows.

The SMTP cap defaults to 250 MiB and can be raised to 4 GiB per daemon. It is
bounded by the spool and the 9P read path, not by DKIM: verification
canonicalizes and hashes the body incrementally from the spool file, and
delivery reads that file in 1 MiB chunks. `inbox/message` is a live file whose
controller implements an optional ranged `readTextAt` hook; the view runtime
passes the 9P read offset and count, and mailfs decrypts only the chunk that
covers that range. Reading a large message therefore costs one chunk of
plaintext plus the record headers, not the whole message.

Before production, add a cached chunk index so a ranged read does not walk
every preceding record header, a search index over the metadata sidecars,
per-user rate limits, and cleanup of old Trash. The sharded
mailbox and per-user bucket index above replace the 128-message cap, the flat
directory, and the full-mailbox dedup scan. Audit rotation archives old events
by month; an operator retention policy for that archive remains. Multiuser
isolation and interrupted-write recovery are tested on 9front by the
disposable VM harnesses. Today `mailfs` is an authenticated encrypted mailbox
prototype, not a general-purpose mail server.

Quota accounting uses the cached `<userDir>/quota.used` byte count described
above; it counts only 32-hex `.enc` message files. `mailfs` updates it by
`+new - old` on imports, draft saves and updates, moves, and deletes; `smtpd`
updates it on delivery. Both take the per-user quota lock, and `mailfs`
refreshes its in-memory copy under that lock. `quotaAllows` reads the cache
plus the candidate size instead of walking the shards, and recovery/rebuild
reconciles the cache by walking them once. `O9MAIL_QUOTA=0` disables the cap;
`smtpd` still returns `552 5.2.2` and audits `quota-reject` when the cache says
the transaction would exceed it. Moving mail between folders applies only the
small envelope size delta.
