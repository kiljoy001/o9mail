#!/usr/bin/env python3
"""Independent RFC 6376 DKIM signer/verifier used to test o9mail.

This does not share code with o9mail: it implements simple/relaxed header and
body canonicalization, bottom-up selection of duplicate signed headers, and
PKCS#1 v1.5 RSA-SHA256 signing with the `cryptography` package.
"""

import base64
import hashlib
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DOMAIN = "test.local"
SELECTOR = "sel1"
H = "received:received:received:from:to:subject:date:message-id"

MESSAGE = (
    b"Received: from mx1.test.local ([10.0.0.1]) by mx2.test.local; Wed, 25 Nov 2026 10:00:00 +0000\r\n"
    b"Received: from mx0.test.local ([10.0.0.2]) by mx1.test.local; Wed, 25 Nov 2026 09:59:00 +0000\r\n"
    b"Received: from origin.test.local ([10.0.0.3]) by mx0.test.local; Wed, 25 Nov 2026 09:58:00 +0000\r\n"
    b"From: Alice <alice@Test.LOCAL>\r\n"
    b"To: bob@test.local\r\n"
    b"Subject: Simple\r\n"
    b"\tcanonicalization probe\r\n"
    b"Date: Wed, 25 Nov 2026 10:00:00 +0000\r\n"
    b"Message-ID: <dup-1@test.local>\r\n"
    b"\r\n"
    b"body line one\r\n"
    b"body  line  two\r\n"
    b"\r\n"
    b"body after empty line\r\n"
    b"\r\n"
    b"\r\n"
)


def split_message(msg):
    i = msg.index(b"\r\n\r\n")
    return msg[:i], msg[i + 4:]


def fields(head):
    out = []
    pos = 0
    n = len(head)
    while pos < n:
        if head[pos:pos + 2] == b"\r\n":
            pos += 2
            continue
        start = pos
        while pos < n and head[pos:pos + 2] != b"\r\n":
            pos += 1
        end = pos
        # continuation lines start with SP or HTAB
        while pos + 2 < n and head[pos:pos + 2] == b"\r\n" and head[pos + 2:pos + 3] in (b" ", b"\t"):
            pos += 2
            while pos < n and head[pos:pos + 2] != b"\r\n":
                pos += 1
            end = pos
        out.append(head[start:end])
    return out


def canon_header_simple(field):
    return field + b"\r\n"


def canon_header_relaxed(field):
    name, _, value = field.partition(b":")
    name = name.strip().lower()
    value = value.replace(b"\r\n", b"")
    value = re.sub(rb"[ \t]+", b" ", value).strip()
    return name + b":" + value + b"\r\n"


# ---- ARC (RFC 8617) ------------------------------------------------------
#
# The o9mail side is expected to match this: ARC-Message-Signature is a
# relaxed/relaxed signature over the message with i=<instance>; ARC-Seal signs
# the ARC set of every instance up to and including this one, in increasing
# instance order (AAR, AMS, AS), each relaxed, with this seal's own b= value
# emptied; instance 1 carries cv=none and later instances cv=pass when the
# chain below them validated.

ARC_AUTH = "mx.example"
ARC_H = "from:to:subject:date:message-id"
ARC_NAMES = (b"arc-authentication-results:", b"arc-message-signature:",
             b"arc-seal:")


def arc_tags(field):
    text = field.decode().replace("\r\n", " ")
    tags = {}
    for part in text.split(":", 1)[1].split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def arc_fields(msg):
    """[{aar, ams, as}] in increasing instance order."""
    head, _ = split_message(msg)
    by = {}
    for raw in fields(head):
        low = raw.lower()
        for kind, tag in zip(ARC_NAMES, ("aar", "ams", "as")):
            if low.startswith(kind):
                m = re.search(rb"(?:^|[;\s])i=(\d+)", raw)
                if m:
                    by.setdefault(int(m.group(1)), {})[tag] = raw
    return [by[i] for i in sorted(by)]


def arc_sign(key, data):
    return base64.b64encode(
        key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()


def arc_without_b(field):
    """The field with its b= value emptied, as bytes."""
    i = field.index(b"b=")
    end = field.find(b";", i)
    if end < 0:
        return field[:i] + b"b="
    return field[:i] + b"b=" + field[end:]


def arc_ams(msg, key, instance):
    head, body = split_message(msg)
    bh = base64.b64encode(
        hashlib.sha256(canon_body(body, "relaxed")).digest()).decode()
    prefix = (f"ARC-Message-Signature: i={instance}; a=rsa-sha256; "
              f"c=relaxed/relaxed; d={DOMAIN}; s={SELECTOR}; h={ARC_H};\r\n"
              f" bh={bh};\r\n b=")
    hb = header_block(head, ARC_H, "relaxed")
    sig = arc_sign(key, hb + canon_header_relaxed(prefix.encode()))
    return (prefix + sig + "\r\n").encode()


SEAL_T = 1700000000   # injected so the vectors do not change with the clock


def arc_seal_header(chain, key, instance, cv, t=SEAL_T):
    prefix = (f"ARC-Seal: i={instance}; a=rsa-sha256; d={DOMAIN}; "
              f"s={SELECTOR}; t={t}; cv={cv}; b=")
    block = b"".join(canon_header_relaxed(f) for f in chain)
    block += canon_header_relaxed(prefix.encode())
    return (prefix + arc_sign(key, block) + "\r\n").encode()


def arc_seal(msg, key, authserv=ARC_AUTH, results="dkim=pass",
             force_cv=None, t=SEAL_T):
    inst = arc_fields(msg)
    instance = len(inst) + 1
    cv = force_cv or ("none" if instance == 1 else "pass")
    aar = (f"ARC-Authentication-Results: i={instance}; {authserv}; "
           f"{results}\r\n").encode()
    ams = arc_ams(msg, key, instance)
    chain = [f for one in inst for f in (one["aar"], one["ams"], one["as"])]
    chain += [aar, ams]
    seal = arc_seal_header(chain, key, instance, cv, t)
    return seal + ams + aar + msg


def arc_verify(msg, pub):
    inst = arc_fields(msg)
    if not inst:
        return False, "no ARC fields"
    head, _ = split_message(msg)
    for n, one in enumerate(inst, start=1):
        for tag in ("aar", "ams", "as"):
            if tag not in one:
                return False, f"instance {n}: no {tag}"
        ams = one["ams"]
        tags = arc_tags(ams)
        if not tags.get("i", "").isdigit() or int(tags["i"]) != n:
            return False, f"instance {n}: i= mismatch"
        if tags.get("c", "simple/simple") != "relaxed/relaxed":
            return False, f"instance {n}: AMS c= is not relaxed/relaxed"
        bh = base64.b64encode(hashlib.sha256(
            canon_body(split_message(msg)[1], "relaxed")).digest()).decode()
        if bh != tags.get("bh"):
            return False, f"instance {n}: body hash mismatch"
        hb = header_block(head, tags.get("h", ""), "relaxed")
        prefix = arc_without_b(ams)
        try:
            pub.verify(base64.b64decode(tags["b"]),
                       hb + canon_header_relaxed(prefix),
                       padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:  # noqa: BLE001
            return False, f"instance {n}: AMS {exc}"
        # Chain: every instance up to this one, this seal's b= emptied.
        chain = []
        for j, one_j in enumerate(inst[:n], start=1):
            chain += [one_j["aar"], one_j["ams"]]
            chain.append(arc_without_b(one_j["as"]) if j == n else one_j["as"])
        cv = arc_tags(one["as"]).get("cv", "")
        if (n == 1 and cv != "none") or (n > 1 and cv != "pass"):
            return False, f"instance {n}: cv={cv}"
        block = b"".join(canon_header_relaxed(f) for f in chain)
        try:
            pub.verify(base64.b64decode(arc_tags(one["as"])["b"]), block,
                       padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:  # noqa: BLE001
            return False, f"instance {n}: AS {exc}"
    return True, f"ok {len(inst)}"


def arc_selftest(out, key):
    """Write ARC vectors and print this implementation's own verdicts."""
    sealed1 = arc_seal(MESSAGE, key)
    (out / "arc_1.eml").write_bytes(sealed1)
    ok, why = arc_verify(sealed1, key.public_key())
    print(f"arc_1.eml: oracle-verify={'PASS' if ok else 'FAIL'} {why}")

    sealed2 = arc_seal(sealed1, key)
    (out / "arc_2.eml").write_bytes(sealed2)
    ok, why = arc_verify(sealed2, key.public_key())
    print(f"arc_2.eml: oracle-verify={'PASS' if ok else 'FAIL'} {why}")

    # A wrong cv= (none on instance 2) must fail.
    badcv = arc_seal(sealed1, key, force_cv="none")
    (out / "arc_badcv.eml").write_bytes(badcv)
    ok, why = arc_verify(badcv, key.public_key())
    print(f"arc_badcv.eml: oracle-verify={'PASS' if ok else 'FAIL'} "
          f"{why} (expected FAIL)")

    # Tampering one byte of the instance-1 seal breaks the chain.
    tampered = bytearray(sealed2)
    pos = tampered.index(b"ARC-Seal: i=1")
    bpos = tampered.index(b"b=", pos) + 2
    tampered[bpos] = ord("A") if tampered[bpos] != ord("A") else ord("B")
    (out / "arc_tampered.eml").write_bytes(bytes(tampered))
    ok, why = arc_verify(bytes(tampered), key.public_key())
    print(f"arc_tampered.eml: oracle-verify={'PASS' if ok else 'FAIL'} "
          f"{why} (expected FAIL)")



def select(head, names, reverse=True):
    fs = fields(head)
    used = [False] * len(fs)
    picked = []
    order = range(len(fs) - 1, -1, -1) if reverse else range(len(fs))
    for name in names.split(":"):
        nb = name.strip().lower().encode()
        hit = None
        for i in order:
            if used[i]:
                continue
            fn = fs[i].split(b":", 1)[0].strip().lower()
            if fn == nb:
                hit = i
                break
        if hit is None:
            picked.append(None)
        else:
            used[hit] = True
            picked.append(fs[hit])
    return picked


def canon_body(body, style):
    if style == "simple":
        stripped = body.rstrip(b"\r\n")
        return stripped + b"\r\n" if stripped else b""
    lines = body.split(b"\r\n")
    canon = []
    for line in lines:
        line = re.sub(rb"[ \t]+", b" ", line).strip()
        canon.append(line)
    while canon and canon[-1] == b"":
        canon.pop()
    return b"\r\n".join(canon) + (b"\r\n" if canon else b"")


def header_block(head, names, style, reverse=True):
    picked = select(head, names, reverse)
    out = b""
    for name, field in zip(names.split(":"), picked):
        if field is None:
            out += name.strip().lower().encode() + b":\r\n"
        elif style == "simple":
            out += canon_header_simple(field)
        else:
            out += canon_header_relaxed(field)
    return out


def sign(msg, canon, key, hnames=H, d=DOMAIN, s=SELECTOR, omit_c=False, reverse=True, c_value=None, fold_b=False, extra=""):
    head, body = split_message(msg)
    hstyle, bstyle = canon.split("/")
    bh = base64.b64encode(hashlib.sha256(canon_body(body, bstyle)).digest()).decode()
    ctag = "" if omit_c else f" c={c_value or canon};"

    prefix = (
        f"DKIM-Signature: v=1; a=rsa-sha256;{ctag} d={d}; s={s};{extra}\r\n"
        f" h={hnames};\r\n"
        f" bh={bh};\r\n"
        f" b="
    )
    hb = header_block(head, hnames, hstyle, reverse)
    if hstyle == "simple":
        to_hash = hb + prefix.encode() + b"\r\n"
    else:
        relaxed_sig = (
            f"dkim-signature:v=1; a=rsa-sha256;{ctag} d={d}; s={s};{extra} "
            f"h={hnames}; bh={bh}; b=\r\n"
        )
        to_hash = hb + relaxed_sig.encode()

    # cryptography hashes the input itself, so pass the canonical bytes.
    sig = key.sign(to_hash, padding.PKCS1v15(), hashes.SHA256())
    b64 = base64.b64encode(sig).decode()
    if fold_b:
        b64 = b64[:40] + "\r\n\t" + b64[40:]
    return (prefix + b64 + "\r\n").encode() + msg


def verify(msg, pub, keydir_fallback=None):
    head, body = split_message(msg)
    fs = fields(head)
    raw = fs[0]
    if not raw.lower().startswith(b"dkim-signature:"):
        return False, "first field is not DKIM-Signature"
    text = raw.decode()
    tags = {}
    for part in text.replace("\r\n", "").split(":", 1)[1].split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip()] = v.strip()
    hnames = tags.get("h", "")
    canon = tags.get("c", "simple/simple")
    if "/" not in canon:
        canon = canon + "/" + canon
    hstyle, bstyle = canon.split("/")
    bh = base64.b64encode(hashlib.sha256(canon_body(body, bstyle)).digest()).decode()
    if bh != tags.get("bh"):
        return False, "body hash mismatch"

    sig_field = raw
    # blank the b= value exactly as the signer hashed it
    m = re.search(rb"(?:^|;)\s*b=", sig_field)
    if m is None:
        return False, "no b= tag"
    bpos = m.end() - 2
    vstart = bpos + 2
    vend = sig_field.find(b";", vstart)
    if vend < 0:
        vend = sig_field.rindex(b"\r\n") if sig_field.endswith(b"\r\n") else len(sig_field)
    sig_blank = sig_field[:vstart] + sig_field[vend:]

    hb = header_block(head[raw.__len__():] if False else head, hnames, hstyle)
    # Exclude the DKIM-Signature field itself from the indexed headers used
    # for h= selection. Rebuild fields without it.
    rest = b"\r\n".join(fs[1:])
    hb = header_block(rest, hnames, hstyle)
    if hstyle == "simple":
        to_hash = hb + sig_blank + b"\r\n"
    else:
        v = sig_blank.split(b":", 1)[1].replace(b"\r\n", b"")
        v = re.sub(rb"[ \t]+", b" ", v).strip()
        to_hash = hb + b"dkim-signature:" + v + b"\r\n"

    sig = base64.b64decode(tags["b"])
    try:
        pub.verify(sig, to_hash, padding.PKCS1v15(), hashes.SHA256())
        return True, "ok"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out = Path(args[0] if args else "/home/scott/Repo/o9mail-build/oracle")
    out.mkdir(parents=True, exist_ok=True)
    if "--verify-only" in sys.argv:
        key = serialization.load_pem_private_key((out / "testkey.pem").read_bytes(), password=None)
        for name in ("out-simple.eml", "out-relaxed.eml"):
            p = out / name
            if p.exists():
                ok, why = verify(p.read_bytes(), key.public_key())
                print(f"{name}: oracle-verify={'PASS' if ok else 'FAIL'} {why}")
            else:
                print(f"{name}: missing")
        return

    pem = out / "testkey.pem"
    if pem.exists():
        key = serialization.load_pem_private_key(pem.read_bytes(), password=None)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    pn = key.private_numbers()
    pub = pn.public_numbers
    Path(out / f"dkim_{DOMAIN}.key").write_text(
        f"ek={pub.e:x} !dk={pn.d:x} n={pub.n:x} "
        f"!p={pn.p:x} !q={pn.q:x} !kp={pn.dmp1:x} !kq={pn.dmq1:x} "
        f"!c2={pow(pn.p, -1, pn.q):x}\n"
    )
    # OpenSSL/iqmp convention for !c2: a signer must refuse this rather than
    # emit a signature that does not verify.
    Path(out / "dkim_badc2.local.key").write_text(
        f"ek={pub.e:x} !dk={pn.d:x} n={pub.n:x} "
        f"!p={pn.p:x} !q={pn.q:x} !kp={pn.dmp1:x} !kq={pn.dmq1:x} "
        f"!c2={pn.iqmp:x}\n"
    )

    (out / "plain.eml").write_bytes(MESSAGE)
    arc_selftest(out, key)

    for canon in ("simple/simple", "relaxed/relaxed", "simple/relaxed", "relaxed/simple"):
        name = canon.replace("/", "_") + ".eml"
        signed = sign(MESSAGE, canon, key)
        (out / name).write_bytes(signed)
        ok, why = verify(signed, key.public_key())
        print(f"{name}: oracle-verify={'PASS' if ok else 'FAIL'} {why}")

    # Folded tag values are legal FWS; b= is the common real-world case.
    (out / "folded_b_relaxed.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, fold_b=True))
    (out / "folded_b_simple.eml").write_bytes(
        sign(MESSAGE, "simple/simple", key, fold_b=True))

    # Two signatures: tamper the top b=; a verifier that tries all
    # signatures must still pass on the intact lower one.
    valid = sign(MESSAGE, "relaxed/relaxed", key)
    two = bytearray(sign(valid, "relaxed/relaxed", key))
    pos = two.index(b"b=") + 2
    two[pos] = ord("A") if two[pos] != ord("A") else ord("B")
    (out / "two_sigs.eml").write_bytes(bytes(two))
    ok, why = verify(bytes(two), key.public_key())
    print(f"two_sigs.eml: first-only-verify={'PASS' if ok else 'FAIL'} (expected FAIL)")

    # i= identity alignment: same domain or subdomain of d= is valid.
    (out / "i_good.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=" i=alice@test.local;"))
    (out / "i_sub.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=" i=alice@sub.test.local;"))
    (out / "i_bad.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=" i=alice@evil.test;"))
    (out / "i_noat.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=" i=alice;"))

    # x= lifetime: expired must fail verification, future must pass.
    import time
    now = int(time.time())
    (out / "expired.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=f" x={now - 3600};"))
    # Long enough that a checked-in fixture does not expire while the suite
    # is in use; the "expired" case above still exercises the past.
    (out / "future.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=f" x={now + 10 * 365 * 86400};"))
    (out / "badx.eml").write_bytes(
        sign(MESSAGE, "relaxed/relaxed", key, extra=" x=notanumber;"))

    # Default canonicalization when c= is absent is simple/simple.
    (out / "notag.eml").write_bytes(sign(MESSAGE, "simple/simple", key, omit_c=True))

    # A single c= value applies to both header and body.
    (out / "single_c.eml").write_bytes(sign(MESSAGE, "simple/simple", key, c_value="simple"))

    # Non-standard top-down duplicate selection: a compliant verifier must not
    # accept this, because RFC 6376 selects duplicate headers bottom-up.
    top = sign(MESSAGE, "simple/simple", key, reverse=False)
    (out / "topdown.eml").write_bytes(top)

    # Tamper with a signed header: must fail.
    bad = bytearray(sign(MESSAGE, "simple/simple", key))
    bad[bad.index(b"body line one")] = ord("B")
    (out / "tampered.eml").write_bytes(bytes(bad))
    ok, _ = verify(bytes(bad), key.public_key())
    print(f"tampered.eml: oracle-verify={'PASS' if ok else 'FAIL'} (expected FAIL)")

    for name in ("folded_b_relaxed.eml", "folded_b_simple.eml", "notag.eml", "single_c.eml"):
        ok, why = verify((out / name).read_bytes(), key.public_key())
        print(f"{name}: oracle-verify={'PASS' if ok else 'FAIL'} {why}")

    ok, _ = verify((out / "topdown.eml").read_bytes(), key.public_key())
    print(f"topdown.eml: oracle-verify={'PASS' if ok else 'FAIL'} (expected FAIL)")

    # Verify o9mail-generated messages if present.
    for name in ("out-simple.eml", "out-relaxed.eml"):
        p = out / name
        if p.exists():
            ok, why = verify(p.read_bytes(), key.public_key())
            print(f"{name}: oracle-verify={'PASS' if ok else 'FAIL'} {why}")


if __name__ == "__main__":
    main()
