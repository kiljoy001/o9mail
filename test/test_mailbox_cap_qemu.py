#!/usr/bin/env python3
"""Mailbox scale test: 300 messages, paged listing, dedup, restart recovery.

Boots a disposable 9front image.  Alice commits 290 messages with sources,
receives five untouched O9SEAL3 messages through real smtpd/smtpout, then
commits the last five with sources.  The test checks the full index, walks
the keyset pages, confirms the smtpd files remain O9SEAL3, dedups message 1
and 300, restarts after deleting dedup/ready, recovers an interrupted
<mid>.enc.tmp/.done write, migrates a legacy flat file, and reads all 300.
"""

import base64
import importlib.util
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import smtp_stub

PROJECT = Path(__file__).resolve().parents[1]
KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"


class Smtp:
    """Line-oriented SMTP client over a plain or TLS socket."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=15)
        self.f = self.sock.makefile("rb")

    def send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def resp(self):
        lines = []
        while True:
            raw = self.f.readline()
            if not raw:
                raise AssertionError("AUTH WIRE FAIL connection closed")
            text = raw.decode("utf-8", "replace").rstrip("\r\n")
            lines.append(text)
            if len(text) >= 4 and text[:3].isdigit() and text[3] == " ":
                return lines
            if len(text) < 4:
                return lines

    def code(self):
        return self.resp()[0][:3]

    def starttls(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.sock = ctx.wrap_socket(self.sock)
        self.f = self.sock.makefile("rb")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def auth_plain(user, password):
    return base64.b64encode(
        b"\0" + user.encode() + b"\0" + password.encode()).decode()


def auth_wire(port, user, password):
    """Exercise AUTH the way finding 7 requires.  Raises on the first fault."""

    def fail(message):
        print("AUTH WIRE FAIL", message)
        raise AssertionError("wire AUTH checks failed: " + message)

    def tls_session(p):
        t = Smtp(p)
        t.code()
        t.send("EHLO wire")
        t.resp()
        t.send("STARTTLS")
        if t.code() != "220":
            fail("STARTTLS refused")
        t.starttls()
        t.send("EHLO wire")
        if not any("AUTH" in line for line in t.resp()):
            fail("AUTH not advertised after TLS")
        return t

    c = Smtp(port)
    c.code()
    c.send("EHLO wire")
    if any("AUTH" in line for line in c.resp()):
        fail("AUTH advertised before TLS")

    good = auth_plain(user, password)
    c.send("AUTH PLAIN " + good)
    if c.code() != "530":
        fail("AUTH accepted before TLS")

    c.send("STARTTLS")
    if c.code() != "220":
        fail("STARTTLS refused")
    c.starttls()
    c.send("EHLO wire")
    if not any("AUTH" in line for line in c.resp()):
        fail("AUTH not advertised after TLS")

    c.send("AUTH PLAIN " + good)
    if c.code() != "235":
        fail("valid credentials rejected")
    c.send("MAIL FROM:<bob@cirno>")
    if c.code() != "553":
        fail("authenticated session sent as another user")
    c.send("MAIL FROM:<" + user + "@cirno>")
    if c.code() != "250":
        fail("authenticated sender rejected")
    c.send("RSET")
    c.code()

    c.send("AUTH PLAIN")
    if c.code() != "334":
        fail("bare AUTH PLAIN did not request a continuation")
    c.send(good)
    if c.code() != "235":
        fail("AUTH PLAIN continuation rejected")

    c.send("AUTH PLAIN " + auth_plain("nobody", "x"))
    unknown = c.resp()
    c.send("AUTH PLAIN " + auth_plain(user, "wrong"))
    wrong = c.resp()
    if unknown != wrong or not unknown[0].startswith("535"):
        fail("unknown user and bad password answer differently")
    c.send("AUTH PLAIN " + auth_plain("../x", password))
    if c.code() != "535":
        fail("local part with a path traversal was not rejected")
    c.close()

    # Per-connection limit: 10 failures, then even a valid login is refused.
    l = tls_session(port)
    for _ in range(12):
        l.send("AUTH PLAIN " + auth_plain(user, "wrong"))
        l.resp()
    l.send("AUTH PLAIN " + good)
    if l.code() != "454":
        fail("per-connection failure limit not enforced")
    l.close()

    # Per-user backoff survives the closed connection.
    b = tls_session(port)
    b.send("AUTH PLAIN " + good)
    if b.code() != "454":
        fail("per-user backoff not enforced")
    b.close()

    # Many failures for names that do not exist must record nothing on disk.
    for round_ in range(3):
        g = tls_session(port)
        for n in range(8):
            g.send("AUTH PLAIN " + auth_plain("ghost%d%d" % (round_, n), "x"))
            g.resp()
        g.close()

    print("AUTH WIRE PASS")


def tls_stage(guest, cert_a, key_a, cert_b, key_b, eml):
    """P0.1: a queued message must only reach a peer over a TLS it can trust.

    Four cases against a host-side SMTP stub (the guest dials 10.0.2.2):
      a  STARTTLS with the pinned certificate        -> delivered over TLS
      b  STARTTLS with another certificate           -> refused, kept queued
      c  no STARTTLS with O9MAIL_TLS_POLICY=require  -> refused, kept queued
      d  no STARTTLS, opportunistic (the default)    -> delivered in clear
    """

    def fail(message):
        print("TLS STAGE FAIL", message)
        raise AssertionError("outbound TLS policy checks failed: " + message)

    def queue(name):
        guest("rm -rf /tmp/o9tls-%s; mkdir /tmp/o9tls-%s" % (name, name))
        guest("O9MAIL_QUEUE_KEY=%s /tmp/mail-smtpout smtpout -q "
              "/tmp/o9tls-%s -s 10.0.2.15 -p 9999 -d cirno sender@cirno "
              "alice@cirno %s" % (KEY, name, eml))

    def deliver(name, port, pin="", policy="", trust=""):
        prefix = ""
        if policy:
            prefix = "O9MAIL_TLS_POLICY=%s " % policy
        if trust:
            prefix = prefix + "O9MAIL_TLS_TRUST=%s " % trust
        pinarg = ""
        if pin:
            pinarg = "-pin %s " % pin
        guest("O9MAIL_QUEUE_KEY=%s %s/tmp/mailq mailq -o /tmp/o9tls-%s "
              "-s 10.0.2.2 -p %d -d cirno %s-1 >>/tmp/o9tls-%s.log >[2=1]"
              % (KEY, prefix, name, port, pinarg, name))
        guest("echo cap-tls-%s-left `{ls /tmp/o9tls-%s/*.eml "
              ">[2]/dev/null | wc -l}" % (name, name))

    # a: pinned certificate, delivered over TLS
    stub = smtp_stub.SmtpStub(0, cert_a, key_a, offer_starttls=True).start()
    queue("a")
    deliver("a", stub.port, pin="/tmp/o9mail/trust-a.pin")
    stub.stop()
    if len(stub.messages) != 1:
        fail("a: stub received %d messages, want 1" % len(stub.messages))
    if not stub.messages[0]["tls"]:
        fail("a: message arrived without TLS")
    guest("echo cap-tls-a-verified `{grep -c 'tls verified' /tmp/o9tls-a.log}")

    # b: another certificate than the pinned one, refused and queued
    stub = smtp_stub.SmtpStub(0, cert_b, key_b, offer_starttls=True).start()
    queue("b")
    deliver("b", stub.port, pin="/tmp/o9mail/trust-a.pin")
    stub.stop()
    if stub.messages:
        fail("b: a mismatched certificate still delivered the message")
    guest("echo cap-tls-b-trust `{grep -c 'no trusted certificate' "
          "/tmp/o9tls-b.log}")

    # c: no STARTTLS under a require policy, refused and queued
    stub = smtp_stub.SmtpStub(0, offer_starttls=False).start()
    queue("c")
    deliver("c", stub.port, policy="require")
    stub.stop()
    if stub.messages:
        fail("c: a peer without STARTTLS delivered under a require policy")
    guest("echo cap-tls-c-required `{grep -c 'STARTTLS required' /tmp/o9tls-c.log}")

    # d: no STARTTLS under the default policy, delivered in clear
    stub = smtp_stub.SmtpStub(0, offer_starttls=False).start()
    queue("d")
    deliver("d", stub.port)
    stub.stop()
    if len(stub.messages) != 1:
        fail("d: stub received %d messages, want 1" % len(stub.messages))
    if stub.messages[0]["tls"]:
        fail("d: opportunistic delivery used TLS unexpectedly")

    # e: a trust store verifies the peer without a per-run pin
    guest("mkdir /tmp/trust.d")
    guest("cp /tmp/o9mail/trust-a.pin /tmp/trust.d/a.pin")
    stub = smtp_stub.SmtpStub(0, cert_a, key_a, offer_starttls=True).start()
    queue("e")
    deliver("e", stub.port, trust="/tmp/trust.d")
    stub.stop()
    if len(stub.messages) != 1:
        fail("e: the trust store delivered %d messages, want 1"
             % len(stub.messages))
    guest("echo cap-tls-e-verified `{grep -c 'tls verified' /tmp/o9tls-e.log}")

    # f: a certificate outside the trust store is refused
    stub = smtp_stub.SmtpStub(0, cert_b, key_b, offer_starttls=True).start()
    queue("f")
    deliver("f", stub.port, trust="/tmp/trust.d")
    stub.stop()
    if stub.messages:
        fail("f: a certificate outside the trust store still delivered")
    guest("echo cap-tls-f-log `{grep -c 'no trusted certificate' "
          "/tmp/o9tls-f.log}")

    print("TLS STAGE PASS")


def free_port():
    """A port nothing is listening on, for the "first host is down" case."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def mx_stage(guest, eml):
    """P0.2: a relay list is tried in order; a permanent answer stops it."""

    def fail(message):
        print("MX STAGE FAIL", message)
        raise AssertionError("relay failover checks failed: " + message)

    def queue(name):
        guest("rm -rf /tmp/o9mx-%s; mkdir /tmp/o9mx-%s" % (name, name))
        guest("O9MAIL_QUEUE_KEY=%s /tmp/mail-smtpout smtpout -q "
              "/tmp/o9mx-%s -s 10.0.2.15 -p 9999 -d cirno sender@cirno "
              "alice@cirno %s" % (KEY, name, eml))

    def deliver(name, relays):
        guest("O9MAIL_QUEUE_KEY=%s /tmp/mailq mailq -o /tmp/o9mx-%s "
              "-s '%s' -p 25 -d cirno -1 >>/tmp/o9mx-%s.log >[2=1]"
              % (KEY, name, relays, name))
        guest("echo cap-mx-%s-left `{ls /tmp/o9mx-%s/*.eml >[2]/dev/null "
              "| wc -l}" % (name, name))

    # 1. the first host is down: the message moves to the second
    down = free_port()
    ok = smtp_stub.SmtpStub(0, offer_starttls=False).start()
    queue("a")
    deliver("a", "10.0.2.2:%d,10.0.2.2:%d" % (down, ok.port))
    ok.stop()
    if len(ok.messages) != 1:
        fail("a: the second relay received %d messages, want 1"
             % len(ok.messages))

    # 2. the first host defers at the greeting: try the second
    defer = smtp_stub.SmtpStub(0, offer_starttls=False,
                               greeting="450 4.3.0 try later").start()
    ok2 = smtp_stub.SmtpStub(0, offer_starttls=False).start()
    queue("b")
    deliver("b", "10.0.2.2:%d,10.0.2.2:%d" % (defer.port, ok2.port))
    defer.stop()
    ok2.stop()
    if len(ok2.messages) != 1:
        fail("b: a 4xx greeting did not move to the second relay")

    # 3. the first host refuses permanently: do not try the second
    gone = smtp_stub.SmtpStub(0, offer_starttls=False,
                              greeting="550 5.7.1 go away").start()
    ok3 = smtp_stub.SmtpStub(0, offer_starttls=False).start()
    queue("c")
    deliver("c", "10.0.2.2:%d,10.0.2.2:%d" % (gone.port, ok3.port))
    gone.stop()
    ok3.stop()
    if ok3.messages:
        fail("c: a 5xx greeting still delivered to the second relay")
    guest("echo cap-mx-c-failed `{ls /tmp/o9mx-c/*.failed >[2]/dev/null "
          "| wc -l}")

    print("MX STAGE PASS")


def relay_auth_stage(guest, cert, key, eml):
    """P0.3: authenticate to a relay, and require it on a submission listener."""

    def fail(message):
        print("RELAY AUTH STAGE FAIL", message)
        raise AssertionError("relay authentication checks failed: " + message)

    def drop_key(server):
        guest("echo 'delkey proto=pass service=smtp server=%s' "
              ">/mnt/factotum/ctl" % server)

    def add_key(server, user, password):
        guest("echo 'key proto=pass service=smtp server=%s user=%s "
              "!password=%s' >/mnt/factotum/ctl" % (server, user, password))

    def queue(name, sender="sender@cirno"):
        guest("rm -rf /tmp/o9ra-%s; mkdir /tmp/o9ra-%s" % (name, name))
        guest("O9MAIL_QUEUE_KEY=%s /tmp/mail-smtpout smtpout -q /tmp/o9ra-%s "
              "-s 10.0.2.15 -p 9999 -d cirno %s alice@cirno %s"
              % (KEY, name, sender, eml))

    def deliver(name, target):
        guest("O9MAIL_QUEUE_KEY=%s /tmp/mailq mailq -o /tmp/o9ra-%s -s '%s' "
              "-p 25 -d cirno -1 >>/tmp/o9ra-%s.log >[2=1]"
              % (KEY, name, target, name))
        guest("echo cap-ra-%s-left `{ls /tmp/o9ra-%s/*.eml >[2]/dev/null "
              "| wc -l}" % (name, name))
        guest("echo cap-ra-%s-failed `{ls /tmp/o9ra-%s/*.failed >[2]/dev/null "
              "| wc -l}" % (name, name))

    # a: the relay wants AUTH and the factotum key matches
    add_key("10.0.2.2", "alice", "relaypass")
    stub = smtp_stub.SmtpStub(0, cert, key, offer_starttls=True,
                              require_auth=("alice", "relaypass")).start()
    queue("a")
    deliver("a", "10.0.2.2:%d" % stub.port)
    stub.stop()
    if not stub.authenticated:
        fail("a: the relay was never authenticated")
    if len(stub.messages) != 1:
        fail("a: the relay received %d messages, want 1" % len(stub.messages))

    # b: the relay rejects the password; the message stays queued, no bounce
    drop_key("10.0.2.2")
    add_key("10.0.2.2", "alice", "wrongpass")
    stub = smtp_stub.SmtpStub(0, cert, key, offer_starttls=True,
                              require_auth=("alice", "relaypass")).start()
    queue("b")
    deliver("b", "10.0.2.2:%d" % stub.port)
    stub.stop()
    if stub.messages:
        fail("b: a rejected credential still delivered the message")
    guest("echo cap-ra-b-log `{grep -c 'smtpout:.*refused the relay "
          "credential' /tmp/o9ra-b.log}")
    drop_key("10.0.2.2")

    # e: a relay that offers only AUTH LOGIN
    add_key("10.0.2.2", "alice", "relaypass")
    stub = smtp_stub.SmtpStub(0, cert, key, offer_starttls=True,
                              require_auth=("alice", "relaypass"),
                              auth_mechs=("LOGIN",)).start()
    queue("e")
    deliver("e", "10.0.2.2:%d" % stub.port)
    stub.stop()
    if not stub.authenticated:
        fail("e: a relay offering only AUTH LOGIN was never authenticated")
    if len(stub.messages) != 1:
        fail("e: the LOGIN relay received %d messages, want 1"
             % len(stub.messages))
    drop_key("10.0.2.2")

    # c: a submission listener that requires AUTH refuses an anonymous session
    guest("O9MAIL_AUTH=1 O9MAIL_AUTH_REQUIRED=1 /tmp/mail-smtpd smtpd "
          "tcp!*!2563 cirno /tmp/keys-alice.tab /tmp/capstore "
          "/tmp/capstore/spool /tmp/tls.cert >/tmp/cap-smtpd-ra.log >[2=1] & "
          "echo $apid >/tmp/cap-smtpd-ra.pid")
    guest("sleep 2")
    queue("c")
    deliver("c", "10.0.2.15:2563")
    guest("echo cap-ra-c-refused `{grep -c 'smtpout:.*requires "
          "authentication' /tmp/o9ra-c.log}")

    # d: with a credential for that listener the submission is accepted.
    # The earlier AUTH wire stage deliberately tripped alice's failure
    # backoff, so clear the counter before a legitimate login.
    guest("rm -f /tmp/capstore/.authfail/alice")
    add_key("10.0.2.15", "alice", "secret")
    queue("d", "alice@cirno")
    deliver("d", "10.0.2.15:2563")
    guest("kill `{cat /tmp/cap-smtpd-ra.pid}")
    guest("echo cap-ra-d-delivered `{grep -c 'delivered 1 message' "
          "/tmp/o9ra-d.log}")
    drop_key("10.0.2.15")

    print("RELAY AUTH STAGE PASS")


def p9tls_stage(guest):
    """P0.4: the mailbox view over TLS, two clients on one 9P session.

    The proxy offers /srv/p9cap over TLS and gives the one session behind it
    to its clients in turn; the forward half pins the proxy certificate and
    republishes the connection as a plain listener that srv(1) and mount(1)
    can use.  Two concurrent mounts prove the sharing; a forward pinned to
    another certificate, and a plaintext client, prove the transport is
    authenticated.
    """

    def fail(message):
        print("P9 TLS STAGE FAIL", message)
        raise AssertionError("9P over TLS checks failed: " + message)

    # The proxy must own the session, so retire the local mount and its
    # server; the store on disk is untouched.
    guest("unmount /tmp/mailmnt >[2=1]; kill `{cat /tmp/capfs.pid} >[2=1]")
    guest("sleep 2")
    guest("rm -f /srv/mailcap")

    # A server key and certificate, plus a second pair for the wrong pin.
    guest("auth/rsagen -t 'service=tls role=client owner=*' >/tmp/9p.key")
    guest("auth/rsa2x509 'C=US CN=o9mail-p9' /tmp/9p.key | "
          "auth/pemencode CERTIFICATE >/tmp/9p.cert")
    guest("cat /tmp/9p.key >/mnt/factotum/ctl")
    guest("auth/rsagen -t 'service=tls role=client owner=*' >/tmp/9p-other.key")
    guest("auth/rsa2x509 'C=US CN=o9mail-p9-other' /tmp/9p-other.key | "
          "auth/pemencode CERTIFICATE >/tmp/9p-other.cert")

    guest("n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);"
          "print $i}}' /tmp/cap-alice.key}")
    guest("e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);"
          "print $i}}' /tmp/cap-alice.key}")

    guest("/tmp/mailfs p9cap /tmp/capstore /tmp/keys-alice.tab </dev/null "
          ">/tmp/cap-p9fs.log >[2=1] & echo $apid >/tmp/cap-p9fs.pid")
    guest("sleep 2; chmod 666 /srv/p9cap")

    guest("/tmp/9pmux proxy p9cap tcp!*!2568 /tmp/9p.cert "
          ">/tmp/cap-9pmux.log >[2=1] & echo $apid >/tmp/cap-9pmux.pid")
    guest("sleep 1")
    guest("/tmp/9pmux forward tcp!10.0.2.15!2568 /tmp/9p.cert "
          "tcp!10.0.2.15!2569 >/tmp/cap-9pmux-fwd.log >[2=1] & "
          "echo $apid >/tmp/cap-9pmux-fwd.pid")
    guest("sleep 2")
    guest("cat /tmp/cap-9pmux.log")
    guest("cat /tmp/cap-9pmux-fwd.log")
    guest("cat /tmp/cap-p9fs.log")

    guest("mkdir /tmp/pxmnt /tmp/pxmnt2 /tmp/pxbad /tmp/pxplain")
    guest("srv tcp!10.0.2.15!2569 pxmnt; echo cap-p9-srv $status")
    guest("mount /srv/pxmnt /tmp/pxmnt; echo cap-p9-mount $status", timeout=45)
    guest("srv tcp!10.0.2.15!2569 pxmnt2; echo cap-p9-srv2 $status")
    guest("mount /srv/pxmnt2 /tmp/pxmnt2; echo cap-p9-mount2 $status",
          timeout=45)

    def auth_and_read(mnt, tag):
        guest("cid=0; cid=`{cat %s/clone}; "
              "echo cap-p9-clone-%s $cid" % (mnt, tag))
        guest("echo auth alice >%s/$cid/ctl" % mnt)
        guest("/tmp/mail-respond respond alice $n $e %s/$cid/challenge.tab "
              "/tmp/cap-p9-resp-%s.tab" % (mnt, tag))
        guest("cat /tmp/cap-p9-resp-%s.tab >%s/$cid/response.tab"
              % (tag, mnt))
        guest("cat %s/$cid/status.tab" % mnt)
        guest("echo cap-p9-principal-%s `{cat %s/$cid/view/principal}"
              % (tag, mnt))
        guest("echo correct-passphrase-123 >%s/$cid/view/unlock" % mnt)
        guest("cat %s/$cid/view/status" % mnt)
        guest("x=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' "
              "%s/$cid/view/inbox/index.tab}; echo $x >%s/$cid/view/inbox/select"
              % (mnt, mnt))
        guest("cat %s/$cid/view/inbox/message >/tmp/cap-p9-msg-%s"
              % (mnt, tag))
        guest("echo cap-p9-msg-%s `{grep -c 'Subject: cap-msg' "
              "/tmp/cap-p9-msg-%s}" % (tag, tag))

    auth_and_read("/tmp/pxmnt", "a")
    auth_and_read("/tmp/pxmnt2", "b")

    # More concurrent mounts than the old 60-slot fid table: every connection
    # needs its own fid space.  Each clone allocates a mailfs session and the
    # appuser pool caps at 128, so the sessions are closed again afterwards.
    # The loop body is an rc script: a 300-character command line loses
    # characters on this console while 30 mounts are starting.
    guest("rm -f /tmp/p9many.rc")
    for line in (
            "mode=$1",
            "shift",
            "for(i in $*){",
            "switch($mode){",
            "case mk",
            "mkdir /tmp/pm$i",
            "srv tcp!10.0.2.15!2569 q$i >/dev/null >[2=1]",
            "mount /srv/q$i /tmp/pm$i >/dev/null >[2=1]",
            "id=`{cat /tmp/pm$i/clone}",
            "echo $i $id >>/tmp/p9many",
            "echo $id >/tmp/pm$i.id",
            "case close",
            "id=`{cat /tmp/pm$i.id}",
            "echo close >/tmp/pm$i/$id/ctl",
            "}",
            "}"):
        guest("echo '%s' >>/tmp/p9many.rc" % line)
    guest("rc /tmp/p9many.rc mk `{seq 1 31}; echo cap-p9-manya "
          "`{wc -l < /tmp/p9many}", timeout=240)
    guest("rc /tmp/p9many.rc mk `{seq 32 62}; echo cap-p9-many 62 "
          "`{wc -l < /tmp/p9many}", timeout=240)
    guest("echo cap-p9-manyids `{awk '{print $2}' /tmp/p9many | "
          "sort -u | wc -l}")
    guest("rc /tmp/p9many.rc close `{seq 1 62}; echo cap-p9-manyclosed",
          timeout=240)

    # A client killed with its request outstanding must give the turn back.
    # A probe mount's clone is started behind the unlock; while that probe is
    # blocked the turn is provably held, so the kill lands mid-request, and
    # after the kill the probe must finish (which also proves the dead
    # request's reply was skipped).
    guest("mkdir /tmp/pxkill")
    guest("srv tcp!10.0.2.15!2569 qkill")
    guest("mount /srv/qkill /tmp/pxkill >/tmp/pxkill.log >[2=1] & "
          "echo $apid >/tmp/pxkill.pid")
    guest("sleep 2")
    guest("kc=0; kc=`{cat /tmp/pxkill/clone}; echo cap-p9-killcid $kc")
    guest("echo auth alice >/tmp/pxkill/$kc/ctl")
    guest("/tmp/mail-respond respond alice $n $e "
          "/tmp/pxkill/$kc/challenge.tab /tmp/cap-p9-resp-kill.tab")
    guest("cat /tmp/cap-p9-resp-kill.tab >/tmp/pxkill/$kc/response.tab")
    guest("mkdir /tmp/pxprobe")
    guest("srv tcp!10.0.2.15!2569 qprobe")
    guest("mount /srv/qprobe /tmp/pxprobe >/tmp/pxprobe.log >[2=1] & "
          "echo $apid >/tmp/pxprobe.pid")
    guest("sleep 2")
    t0 = time.time()
    guest("echo correct-passphrase-123 >/tmp/pxkill/$kc/view/unlock", timeout=90)
    unlock_s = time.time() - t0
    guest("echo lock >/tmp/pxkill/$kc/view/lock", timeout=90)
    delay = max(0.05, min(0.2, unlock_s / 4.0))
    print("cap-p9-unlock-seconds %.2f probe-delay %.2f" % (unlock_s, delay))
    guest("cat /tmp/cap-9pmux.log")
    guest("kpid=`{awk '/client/ {p=$NF} END{print p}' "
          "/tmp/cap-9pmux.log}; echo cap-p9-killpid $kpid")
    guest("rm -f /tmp/p9probe.rc")
    for line in (
            "held=0",
            "for(a in 1 2 3){",
            "if(~ $held 0){",
            "rm -f /tmp/p9probe.out",
            "echo correct-passphrase-123 >/tmp/pxkill/$1/view/unlock "
            ">[2=1] &",
            "sleep $3",
            "cat /tmp/pxprobe/clone >>/tmp/p9probe.out >[2=1] &",
            "sleep $3",
            "if(! test -s /tmp/p9probe.out){ held=1 }",
            "sleep 1",
            "}",
            "}",
            "echo cap-p9-held $held",
            "if(~ $held 1){ echo kill >/proc/$2/ctl; echo cap-p9-killed }"):
        guest("echo '%s' >>/tmp/p9probe.rc" % line)
    guest("cat /tmp/p9probe.rc")
    guest("rc /tmp/p9probe.rc $kc $kpid $delay")
    guest("sleep 2")
    guest("echo cap-p9-probe-after `{cat /tmp/p9probe.out >[2=1]}")

    # a proxy pinned to another certificate must not get a session through
    guest("/tmp/9pmux forward tcp!10.0.2.15!2568 /tmp/9p-other.cert "
          "tcp!10.0.2.15!2570 >/tmp/cap-9pmux-bad.log >[2=1] & "
          "echo $apid >/tmp/cap-9pmux-bad.pid")
    guest("sleep 2")
    guest("srv tcp!10.0.2.15!2570 pxbad")
    guest("mount /srv/pxbad /tmp/pxbad; echo cap-p9-bad $status", timeout=45)
    guest("x=`{cat /tmp/pxbad/clone >[2]/dev/null}; echo cap-p9-badclone $x")
    guest("cat /tmp/cap-9pmux-bad.log")

    # a plaintext client straight to the proxy must not get a session either
    guest("srv tcp!10.0.2.15!2568 pxplain")
    guest("mount /srv/pxplain /tmp/pxplain; echo cap-p9-plain $status",
          timeout=45)
    guest("x=`{cat /tmp/pxplain/clone >[2]/dev/null}; echo cap-p9-plainclone $x")

    guest("unmount /tmp/pxmnt >[2=1]; unmount /tmp/pxmnt2 >[2=1]")
    guest("unmount /tmp/pxbad >[2=1]; unmount /tmp/pxplain >[2=1]")
    guest("unmount /tmp/pxkill >[2=1]; unmount /tmp/pxprobe >[2=1]")
    guest("for(i in `{seq 1 62}) { unmount /tmp/pm$i >[2=1]; "
          "rm -f /srv/q$i }")
    guest("rm -f /srv/pxmnt /srv/pxmnt2 /srv/pxbad /srv/pxplain")
    guest("kill `{cat /tmp/cap-9pmux-bad.pid} `{cat /tmp/cap-9pmux-fwd.pid} "
          "`{cat /tmp/cap-9pmux.pid} `{cat /tmp/cap-p9fs.pid} >[2=1]")
    print("P9 TLS STAGE PASS")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_mailbox_cap_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-cap-") as temporary:
        work = Path(temporary)
        cert_a, key_a, digest_a = smtp_stub.make_cert(work, "/CN=o9mail-stub-a")
        cert_b, key_b, digest_b = smtp_stub.make_cert(work, "/CN=o9mail-stub-b")
        smtp_stub.thumbprint_file(work / "trust-a.pin", [digest_a])
        smtp_stub.thumbprint_file(work / "trust-b.pin", [digest_b])
        for name in ("mailfs", "enroll", "respond", "smtpd", "smtpout", "test_rate", "o9backup", "test_auth", "test_queuecrypt", "test_mx", "9pmux", "mailq", "o9passwd"):
            with (work / f"{name}.c").open("w") as output:
                subprocess.run([str(O9 / "o9c/o9c"), f"{name}.o9"],
                               cwd=PROJECT, stdout=output, check=True)
        disk = work / "test.img"
        subprocess.run(["cp", "--sparse=always", sys.argv[1], disk], check=True)
        fat = f"{disk}@@{builder.ninefat_offset(disk)}"
        (work / "plan9.ini").write_text(
            "bootfile=9pc64\n"
            "bootargs=local!/dev/sdC0/fs\n"
            "nobootprompt=local!/dev/sdC0/fs\n"
            "console=0 b115200\n"
            "user=glenda\n"
        )
        subprocess.run(["mcopy", "-o", "-i", fat, str(work / "plan9.ini"),
                        "::plan9.ini"], check=True)
        subprocess.run(["mmd", "-i", fat, "::o9mail"], check=True)
        subprocess.run(["mmd", "-i", fat, "::o9mlib"], check=True)
        runtime = ("mkfile", "o9.h", "o9_runtime.c", "o9_filetree.c",
                   "o9_view.c", "o9_tab_discard.c", "o9_crypto.c",
                   "monocypher.c", "monocypher.h", "o9_dispatch_amd64.s")
        for name in ("mailfs.c", "enroll.c", "respond.c", "smtpd.c", "smtpout.c", "test_rate.c", "o9backup.c", "test_auth.c", "test_queuecrypt.c", "test_mx.c", "9pmux.c", "mailq.c", "o9passwd.c"):
            subprocess.run(["mcopy", "-i", fat, str(work / name),
                            f"::o9mail/{name}"], check=True)
        for name in runtime:
            subprocess.run(["mcopy", "-i", fat, str(O9 / name),
                            f"::o9mail/{name}"], check=True)
        for name in ("trust-a.pin", "trust-b.pin"):
            subprocess.run(["mcopy", "-i", fat, str(work / name),
                            f"::o9mail/{name}"], check=True)
        for path in (O9 / "libtab").glob("*.[ch]"):
            subprocess.run(["mcopy", "-i", fat, str(path),
                            f"::o9mlib/{path.name}"], check=True)

        qemu = ["qemu-system-x86_64", "-m", "1024", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-no-reboot",
                "-netdev", "user,id=n0,hostfwd=tcp:127.0.0.1:12561-:2561", "-device", "e1000,netdev=n0",
                "-drive", f"file={disk},format=raw,if=ide,index=0"]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            qemu.insert(1, "-enable-kvm")
        logpath = work / "serial.log"
        with logpath.open("w") as log:
            proc = subprocess.Popen(qemu, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            console = builder.Console(proc, log)
            serial = 0

            def guest(command, timeout=180):
                nonlocal serial
                marker = f"CAP{serial:04d}"
                serial += 1
                data = (command + "; echo " + marker + "\n").encode()
                # The emulated 16550 drops characters when a long line is
                # written at once, and the console line editor needs a pause
                # after a newline before accepting the next line.
                for line in data.splitlines(keepends=True):
                    for off in range(0, len(line), 8):
                        proc.stdin.write(line[off:off + 8])
                        proc.stdin.flush()
                        time.sleep(0.005)
                    if line.endswith(b"\n"):
                        time.sleep(0.05)
                if console.expect([marker + "\r\nterm% ", marker + "\nterm% "],
                                  timeout) is None:
                    raise RuntimeError(f"guest command timed out: {command}")

            bulk = ("for(i in `{awk 'BEGIN{for(i=%d;i<=%d;i++)"
                    "printf \"%%03d\\n\", i}'}) { "
                    "echo 'Subject: cap-msg-'^$i >/tmp/mailmnt/0/view/inbox/append; "
                    "echo 'cap-src-'^$i >/tmp/mailmnt/0/view/inbox/source; "
                    "echo save >/tmp/mailmnt/0/view/inbox/commit }")
            shard_files = ("/tmp/capstore/alice/[0-9a-f][0-9a-f]/"
                           "[0-9a-f][0-9a-f]/*.enc")
            smtp_commands = []
            for i in range(291, 296):
                smtp_commands.append(
                    f"echo 'From: sender@cirno' >/tmp/cap-{i}.eml; "
                    f"echo 'To: alice@cirno' >>/tmp/cap-{i}.eml; "
                    f"echo 'Subject: cap-msg-{i}' >>/tmp/cap-{i}.eml; "
                    f"echo '' >>/tmp/cap-{i}.eml; "
                    f"echo 'smtp body {i}' >>/tmp/cap-{i}.eml")
                smtp_commands.append(
                    f"/tmp/mail-smtpout smtpout -s 10.0.2.15 -p 2559 -d cirno "
                    f"sender@cirno alice@cirno /tmp/cap-{i}.eml")

            try:
                boot = console.expect(["term% ", "user[glenda]: ", "user% "], 180)
                if boot is None:
                    raise RuntimeError("9front prompt unavailable")
                if boot != "term% ":
                    console.send("glenda")
                    after = console.expect(["term% ", "Password: ", "password: "], 30)
                    if after is None:
                        raise RuntimeError("login did not reach a shell")
                    if after != "term% ":
                        console.send("")
                        if console.expect(["term% "], 30) is None:
                            raise RuntimeError("login did not reach a shell")

                commands = [
                    "9fs 9fat", "ramfs", "mkdir /tmp/o9mail",
                    "mkdir /tmp/o9mail/libtab",
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cd /tmp/o9mail; mk libo9.a",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/mailfs.6 /tmp/o9mail/mailfs.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/enroll.6 /tmp/o9mail/enroll.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/respond.6 /tmp/o9mail/respond.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/smtpd.6 /tmp/o9mail/smtpd.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/smtpout.6 /tmp/o9mail/smtpout.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_rate.6 /tmp/o9mail/test_rate.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/o9backup.6 /tmp/o9mail/o9backup.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_auth.6 /tmp/o9mail/test_auth.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_mx.6 /tmp/o9mail/test_mx.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/9pmux.6 /tmp/o9mail/9pmux.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_queuecrypt.6 /tmp/o9mail/test_queuecrypt.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/mailq.6 /tmp/o9mail/mailq.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/o9passwd.6 /tmp/o9mail/o9passwd.c",
                    "6l -o /tmp/mailfs /tmp/o9mail/mailfs.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-enroll /tmp/o9mail/enroll.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-respond /tmp/o9mail/respond.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-smtpd /tmp/o9mail/smtpd.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-smtpout /tmp/o9mail/smtpout.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/rate-test /tmp/o9mail/test_rate.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/o9backup-bin /tmp/o9mail/o9backup.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/auth-test /tmp/o9mail/test_auth.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mx-test /tmp/o9mail/test_mx.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/9pmux /tmp/o9mail/9pmux.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/queue-test /tmp/o9mail/test_queuecrypt.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mailq /tmp/o9mail/mailq.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/o9passwd-bin /tmp/o9mail/o9passwd.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "/tmp/rate-test rate-test",
                    "/tmp/auth-test auth-test",
                    "/tmp/mx-test mx-test",
                    "mkdir /tmp/capstore", "chmod 700 /tmp/capstore",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail appuser=alice hash=sha256' >/tmp/cap-alice.key",
                    "cat /tmp/cap-alice.key >/mnt/factotum/ctl",
                    "n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);print $i}}' /tmp/cap-alice.key}",
                    "e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);print $i}}' /tmp/cap-alice.key}",
                    "/tmp/mail-enroll enroll /tmp/keys-alice.tab alice $n $e",
                    "/tmp/mailfs mailcap /tmp/capstore /tmp/keys-alice.tab </dev/null >/tmp/capfs.log >[2=1] & echo $apid >/tmp/capfs.pid",
                    "sleep 2", "chmod 666 /srv/mailcap",
                    "mkdir /tmp/mailmnt", "mount /srv/mailcap /tmp/mailmnt",
                    "cat /tmp/mailmnt/clone",
                    "echo auth alice >/tmp/mailmnt/0/ctl",
                    "/tmp/mail-respond respond alice $n $e /tmp/mailmnt/0/challenge.tab /tmp/cap-resp.tab",
                    "cat /tmp/cap-resp.tab >/tmp/mailmnt/0/response.tab",
                    "cat /tmp/mailmnt/0/status.tab",
                    "cat /tmp/mailmnt/0/view/principal",
                    "echo correct-passphrase-123 >/tmp/mailmnt/0/view/unlock",
                    "cat /tmp/mailmnt/0/view/status",
                    bulk % (1, 290),
                    "echo CAP-BULK-290",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/cap-index-290.tab",
                    "echo cap-count-290 `{grep -c '^id=' /tmp/cap-index-290.tab}",
                    "/tmp/o9backup-bin o9backup /tmp/capstore /tmp/capbackup",
                    "echo cap-backup-cmp `{cmp /tmp/capstore/alice/quota.used /tmp/capbackup/alice/quota.used && echo OK}",
                    "echo cap-backup-manifest `{wc -l < /tmp/capbackup/MANIFEST}",
                    ("cat >/tmp/cap-backup.rc <<'EOF'\n"
                     "cat /dev/null >/tmp/cap-backup-present\n"
                     "for(f in `{awk '{print $3}' /tmp/capbackup/MANIFEST}) {\n"
                     "if(test -e /tmp/capbackup/$f) echo $f >>/tmp/cap-backup-present\n"
                     "}\n"
                     "echo cap-backup-present `{wc -l < /tmp/cap-backup-present}\n"
                     "echo cap-backup-plain `{grep -l 'cap-msg-' /tmp/capbackup/alice/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc >[2]/dev/null | wc -l}\n"
                     "mkdir /tmp/bksrc >[2]/dev/null\n"
                     "echo hello >/tmp/bksrc/f\n"
                     "/tmp/o9backup-bin o9backup /tmp/bksrc /tmp/bksrc/sub >>/tmp/cap-backup-in.log >[2=1]\n"
                     "if(test -e /tmp/bksrc/sub) echo cap-backup-inside\n"
                     "echo cap-backup-refused `{grep -c 'refusing' /tmp/cap-backup-in.log}\n"
                     "EOF\n"
                     "rc /tmp/cap-backup.rc"),
                    "cat /tmp/mailmnt/0/view/inbox/counts.tab >/tmp/cap-counts-290.tab",
                    "echo cap-counts-290 `{grep '^Inbox ' /tmp/cap-counts-290.tab}",
                    "echo 'after - 5' >/tmp/mailmnt/0/view/inbox/page.ctl",
                    "cat /tmp/mailmnt/0/view/inbox/page.tab >/tmp/cap-page.tab",
                    "echo cap-page-schema `{grep -c 'col=flags' /tmp/cap-page.tab}",
                    "echo cap-page-meta `{grep -c 'meta=1' /tmp/cap-page.tab}",
                    "echo cap-page-subject `{grep -c 'subject=cap-msg' /tmp/cap-page.tab}",
                    "ip/ipconfig ether /net/ether0 10.0.2.15 255.255.255.0 10.0.2.2",
                    "/tmp/mail-smtpd smtpd tcp!*!2559 cirno /tmp/keys-alice.tab /tmp/capstore /tmp/capstore/spool >/tmp/cap-smtpd.log >[2=1] &",
                    "sleep 3",
                    *smtp_commands,
                    "sleep 2",
                    "for(d in /net/tcp/[0-9]*) { if(test -e $d/local) { "
                    "st=`{cat $d/status}; if(~ $st(1) Listen) { "
                    "l=`{cat $d/local}; if(~ $l *!2559) { echo hangup >$d/ctl } } } }",
                    "cat /tmp/cap-smtpd.log",
                    "ls /tmp/capstore/spool >[2=1]",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/cap-index-295.tab",
                    "echo cap-count-295 `{grep -c '^id=' /tmp/cap-index-295.tab}",
                    "cat /tmp/mailmnt/0/view/inbox/counts.tab >/tmp/cap-counts-295.tab",
                    "echo cap-counts-295 `{grep '^Inbox ' /tmp/cap-counts-295.tab}",
                    bulk % (296, 300),
                    "echo CAP-BULK-300",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/cap-index-300.tab",
                    "echo cap-count-300 `{grep -c '^id=' /tmp/cap-index-300.tab}",
                    "cat /tmp/mailmnt/0/view/inbox/counts.tab >/tmp/cap-counts-300.tab",
                    "echo cap-counts-300 `{grep '^Inbox ' /tmp/cap-counts-300.tab}",
                    "echo cap-unique-300 `{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/cap-index-300.tab | sort -u | wc -l}",
                    "echo cap-seal3 `{grep -l '^O9SEAL3' " + shard_files + " | wc -l}",
                    "awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/cap-index-300.tab | sort > /tmp/cap-index-ids",
                    "mid=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' /tmp/cap-page.tab}",
                    "echo $mid >/tmp/mailmnt/0/view/inbox/select",
                    "echo $mid >/tmp/mailmnt/0/view/inbox/read",
                    "echo cap-flag-selected `{cat /tmp/mailmnt/0/view/inbox/flag}",
                    "cat /tmp/mailmnt/0/view/inbox/counts.tab >/tmp/cap-counts-read.tab",
                    "echo cap-counts-read `{grep '^Inbox ' /tmp/cap-counts-read.tab}",
                ]
                for command in commands:
                    guest(command, 900 if "for(i in `{awk 'BEGIN{for(i=" in command
                           or "cap-index-300.tab}) {" in command else
                           300 if "mk libo9" in command else
                           300 if "mail-smtpd" in command else 180)

                # Keyset page walk, limit 37 (nine pages for 300 rows).
                def page_walk(prefix, limit, expect_pages):
                    guest("rm -f /tmp/" + prefix + "-mids")
                    next_mid = "-"
                    pages = 0
                    for _ in range(expect_pages + 3):
                        guest("echo 'after " + next_mid + " " + str(limit) +
                              "' >/tmp/mailmnt/0/view/inbox/page.ctl")
                        guest("cat /tmp/mailmnt/0/view/inbox/page.tab | "
                              "awk '/^id=/{sub(/^id=/,\"\");print}' >>/tmp/" +
                              prefix + "-mids")
                        guest("cat /tmp/mailmnt/0/view/inbox/page.next")
                        text = logpath.read_text(errors="replace")
                        found = re.findall(
                            r"term% cat [^\n]*inbox/page\.next[^\n]*CAP\d+\r?\n"
                            r"(.*?)CAP\d+\r?\n", text, re.S)
                        if not found:
                            raise AssertionError("page.next output missing")
                        next_mid = found[-1].strip()
                        pages += 1
                        if next_mid == "":
                            break
                    if next_mid != "":
                        raise AssertionError(
                            f"{prefix} did not reach the end after {pages} pages")
                    guest("echo " + prefix + "-count `{wc -l < /tmp/" +
                          prefix + "-mids}")
                    guest("echo " + prefix + "-unique `{sort -u /tmp/" +
                          prefix + "-mids | wc -l}")
                    guest("sort /tmp/" + prefix + "-mids > /tmp/" + prefix + "-sorted")
                    guest("cmp /tmp/" + prefix + "-sorted /tmp/cap-index-ids"
                          " && echo " + prefix.upper() + "-OK")

                page_walk("cap-page", 37, 9)

                for command in (
                    "echo '137 5' >/tmp/mailmnt/0/view/inbox/page.ctl",
                    "cat /tmp/mailmnt/0/view/inbox/page.tab | "
                    "awk '/^id=/{sub(/^id=/,\"\");print}' >/tmp/cap-offset-ids",
                    "awk 'NR>=138 && NR<=142' /tmp/cap-index-ids >/tmp/cap-want-offset",
                    "cmp /tmp/cap-offset-ids /tmp/cap-want-offset && echo CAP-OFFSET-OK",
                    "echo 'after - 0' >/tmp/mailmnt/0/view/inbox/page.ctl",
                    "echo cap-clamp-one `{grep -c '^id=' /tmp/mailmnt/0/view/inbox/page.tab}",
                    "echo 'after bogus 10' >/tmp/mailmnt/0/view/inbox/page.ctl",
                    "echo CAP-BAD-DONE",
                    "echo 'Subject: cap-dup-1' >/tmp/mailmnt/0/view/inbox/append",
                    "echo 'cap-src-001' >/tmp/mailmnt/0/view/inbox/source",
                    "echo save >/tmp/mailmnt/0/view/inbox/commit",
                    "cat /tmp/mailmnt/0/view/inbox/last",
                    "cat /tmp/capfs.log",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/cap-index-dedup1.tab",
                    "echo cap-count-dedup1 `{grep -c '^id=' /tmp/cap-index-dedup1.tab}",
                    "unmount /tmp/mailmnt >[2=1]",
                    "kill `{cat /tmp/capfs.pid}",
                    "sleep 2",
                    "unmount /tmp/mailmnt >[2=1]",
                    "rm -f /srv/mailcap",
                    "recid=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' /tmp/cap-index-300.tab}",
                    "flatid=`{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/cap-index-300.tab | sed -n '2p'}",
                    "rab=`{echo $recid | awk '{print substr($0,1,2)}'}",
                    "rcd=`{echo $recid | awk '{print substr($0,3,2)}'}",
                    "rec=/tmp/capstore/alice/$rab/$rcd/$recid.enc",
                    "fab=`{echo $flatid | awk '{print substr($0,1,2)}'}",
                    "fcd=`{echo $flatid | awk '{print substr($0,3,2)}'}",
                    "frec=/tmp/capstore/alice/$fab/$fcd/$flatid.enc",
                    "flat=/tmp/capstore/alice/$flatid.enc",
                    "echo cap-interrupted $rec",
                    "mv $rec $rec.tmp",
                    "cat /dev/null > $rec.done",
                    "test ! -e $rec && echo SIMULATED-MISSING",
                    "echo cap-flat $frec",
                    "mv $frec $flat",
                    "test ! -e $frec && echo FLAT-SIMULATED",
                    "rm -f /tmp/capstore/alice/dedup/ready",
                    "cat /tmp/capfs.log",
                    "O9MAIL_TRASH_DAYS=1 O9MAIL_TRASH_TEST=1 O9MAIL_TRASH_NOW=2000000000 /tmp/mailfs mailcap /tmp/capstore /tmp/keys-alice.tab </dev/null >/tmp/capfs2.log >[2=1] & echo $apid >/tmp/capfs2.pid",
                    "sleep 2",
                    "chmod 666 /srv/mailcap",
                    "mount /srv/mailcap /tmp/mailmnt",
                    "cat /tmp/mailmnt/clone",
                    "echo auth alice >/tmp/mailmnt/0/ctl",
                    "/tmp/mail-respond respond alice $n $e /tmp/mailmnt/0/challenge.tab /tmp/cap-resp2.tab",
                    "cat /tmp/cap-resp2.tab >/tmp/mailmnt/0/response.tab",
                    "cat /tmp/mailmnt/0/status.tab",
                    "cat /tmp/mailmnt/0/view/principal",
                    "echo correct-passphrase-123 >/tmp/mailmnt/0/view/unlock",
                    "cat /tmp/mailmnt/0/view/status",
                    "test -e $rec && echo RECOVERED",
                    "test ! -e $flat && test -e $frec && echo FLAT-MIGRATED",
                    "cat /tmp/capfs2.log",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/cap-index-restart.tab",
                    "echo cap-count-restart `{grep -c '^id=' /tmp/cap-index-restart.tab}",
                    "echo cap-unique-restart `{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/cap-index-restart.tab | sort -u | wc -l}",
                    "echo cap-seal3-restart `{grep -l '^O9SEAL3' " + shard_files + " | wc -l}",
                ):
                    guest(command, 900 if "view/unlock" in command else
                          300 if "cap-index-restart.tab" in command else 180)

                page_walk("cap-page-restart", 100, 3)

                for command in (
                    "echo 'Subject: cap-dup-300' >/tmp/mailmnt/0/view/inbox/append",
                    "echo 'cap-src-300' >/tmp/mailmnt/0/view/inbox/source",
                    "echo save >/tmp/mailmnt/0/view/inbox/commit",
                    "cat /tmp/mailmnt/0/view/inbox/last",
                    "cat /tmp/capfs2.log",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/cap-index-dedup300.tab",
                    "echo cap-count-dedup300 `{grep -c '^id=' /tmp/cap-index-dedup300.tab}",
                    "pid=`{cat /tmp/capfs2.pid}; ps | grep '[m]ailfs'",
                    ("cat >/tmp/cap-loop.rc <<'EOF'\n"
                     "pid=`{cat /tmp/capfs2.pid}\n"
                     "rm -f /tmp/cap-read2\n"
                     "echo cap-mem 0 `{awk '{print $10}' /proc/$pid/status} >[1=2]\n"
                     "n=0\n"
                     "for(id in `{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/cap-index-restart.tab}) {\n"
                     "echo $id >/tmp/mailmnt/0/view/inbox/select\n"
                     "cat /tmp/mailmnt/0/view/inbox/message >>/tmp/cap-read2\n"
                     "n=`{awk 'BEGIN{print '$n'+1}'}\n"
                     "if(~ `{awk 'BEGIN{print '$n'%25}'} 0) echo cap-mem $n `{awk '{print $10}' /proc/$pid/status} >[1=2]\n"
                     "}\n"
                     "EOF\n"
                     "rc /tmp/cap-loop.rc"),
                    "grep '^Subject: cap-msg-' /tmp/cap-read2 | "
                    "awk '{ c=sprintf(\"%c\",13); if(substr($0,length($0),1)==c) "
                    "print substr($0,1,length($0)-1); else print }' | sort >/tmp/cap-got2",
                    "awk 'BEGIN{for(i=1;i<=300;i++)printf \"Subject: cap-msg-%03d\\n\", i}' >/tmp/cap-want",
                    "cmp /tmp/cap-got2 /tmp/cap-want && echo CAP-RESTART-OK",
                    "echo cap-seal3-after-read `{grep -l '^O9SEAL3' " + shard_files + " | wc -l}",
                    "mid=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' /tmp/cap-page.tab}",
                    "echo $mid >/tmp/mailmnt/0/view/inbox/select",
                    "echo Trash >/tmp/mailmnt/0/view/inbox/move",
                    "echo purge >/tmp/mailmnt/0/view/inbox/purge",
                    "cat /tmp/mailmnt/0/view/inbox/counts.tab >/tmp/cap-trash-counts.tab",
                    "echo cap-trash `{grep '^Trash ' /tmp/cap-trash-counts.tab}",
                    "echo cap-trash-inbox `{grep '^Inbox ' /tmp/cap-trash-counts.tab}",
                    "echo cap-trash-files `{ls " + shard_files + " | wc -l}",
                    ("cat >/tmp/cap-trash.rc <<'EOF'\n"
                     "u=/tmp/capstore/alice\n"
                     "idx=/tmp/cap-index-300.tab\n"
                     "view=/tmp/mailmnt/0/view/inbox\n"
                     "m2=`{awk '/^id=/{sub(/^id=/,\"\");print}' $idx | sed -n '2p'}\n"
                     "m3=`{awk '/^id=/{sub(/^id=/,\"\");print}' $idx | sed -n '3p'}\n"
                     "m4=`{awk '/^id=/{sub(/^id=/,\"\");print}' $idx | sed -n '4p'}\n"
                     "a2=`{echo $m2 | awk '{print substr($0,1,2)}'}\n"
                     "b2=`{echo $m2 | awk '{print substr($0,3,2)}'}\n"
                     "a3=`{echo $m3 | awk '{print substr($0,1,2)}'}\n"
                     "b3=`{echo $m3 | awk '{print substr($0,3,2)}'}\n"
                     "a4=`{echo $m4 | awk '{print substr($0,1,2)}'}\n"
                     "b4=`{echo $m4 | awk '{print substr($0,3,2)}'}\n"

                     "echo cap-trash-m2 $m2\n"
                     "for(m in `{awk '/^id=/{sub(/^id=/,\"\");print}' $idx | sed -n '2,11p'}) {\n"
                     "a=`{echo $m | awk '{print substr($0,1,2)}'}\n"
                     "b=`{echo $m | awk '{print substr($0,3,2)}'}\n"
                     "echo $m >$view/select\n"
                     "if(echo Trash >$view/move) echo cap-trash-rt $m in\n"
                     "if(echo Inbox >$view/move) echo cap-trash-rt $m out\n"
                     "if(test -e $u/$a/$b/$m.enc) echo cap-trash-rt $m kept\n"
                     "}\n"
                     "echo purge >$view/purge\n"
                     "for(m in `{awk '/^id=/{sub(/^id=/,\"\");print}' $idx | sed -n '2,11p'}) {\n"
                     "a=`{echo $m | awk '{print substr($0,1,2)}'}\n"
                     "b=`{echo $m | awk '{print substr($0,3,2)}'}\n"
                     "if(test -e $u/$a/$b/$m.enc) echo cap-trash-rt $m survived\n"
                     "}\n"
                     "echo $m2 >$view/select\n"
                     "echo Trash >$view/move\n"
                     "echo Inbox >$view/move\n"
                     "mkdir -p $u/trash/$a2/$b2\n"
                     "echo 1 >$u/trash/$a2/$b2/$m2\n"
                     "mkdir -p $u/trash/$a3/$b3\n"
                     "echo 1 >$u/trash/$a3/$b3/$m3\n"
                     "echo $m4 >$view/select\n"
                     "echo Trash >$view/move\n"
                     "echo 1999999999 >$u/trash/$a4/$b4/$m4\n"
                     "mkdir -p $u/trash/de/ad\n"
                     "echo 1 >$u/trash/de/ad/deadbeefdeadbeefdeadbeefdeadbeef\n"
                     "echo purge >$view/purge\n"
                     "if(test -e $u/$a2/$b2/$m2.enc) echo cap-trash-kept-movedback\n"
                     "if(test -e $u/$a3/$b3/$m3.enc) echo cap-trash-kept-inbox\n"
                     "if(test -e $u/$a4/$b4/$m4.enc) echo cap-trash-kept-unexpired\n"
                     "if(test -e $u/trash/$a4/$b4/$m4) echo cap-trash-marker-kept\n"
                     "if(test -e $u/trash/de/ad/deadbeefdeadbeefdeadbeefdeadbeef) "
                     "echo cap-trash-marker-orphan\n"
                     "if(test -e $u/trash/$a3/$b3/$m3) echo cap-trash-stale-marker\n"
                     "echo $m4 >$view/select\n"
                     "echo Inbox >$view/move\n"
                     "echo cap-trash-after `{grep '^Trash ' $view/counts.tab}\n"
                     "EOF\n"
                     "rc /tmp/cap-trash.rc"),
                    "rm -f /tmp/o9queue/*",
                    "/tmp/mail-smtpd smtpd tcp!*!2559 cirno /tmp/keys-alice.tab /tmp/capstore /tmp/capstore/spool >/tmp/cap-smtpd-queue.log >[2=1] &",
                    "sleep 2",
                    "echo 'From: sender@cirno' >/tmp/cap-queue.eml",
                    "echo 'To: alice@cirno' >>/tmp/cap-queue.eml",
                    "echo 'Subject: cap-queued' >>/tmp/cap-queue.eml",
                    "echo '' >>/tmp/cap-queue.eml",
                    "echo 'queued body' >>/tmp/cap-queue.eml",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mail-smtpout smtpout -q /tmp/o9queue -s 10.0.2.15 -p 2562 -d cirno sender@cirno alice@cirno /tmp/cap-queue.eml",
                    "ls /tmp/o9queue >[2=1]",
                    "echo cap-queue-sealed `{grep -l 'O9QUEUE2' /tmp/o9queue/*.eml}",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue -s 10.0.2.15 -p 2562 -d cirno -1",
                    "echo cap-queue-resched `{ls /tmp/o9queue | grep -c 'eml$'}",
                    "echo cap-queue-resched-sealed `{grep -l 'O9QUEUE2' /tmp/o9queue/*.eml}",
                    "echo cap-queue-resched-plain `{ls /tmp/o9queue | grep -c 'plain$'}",
                    "rm -f /tmp/o9queue/*.state",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue -s 10.0.2.15 -p 2559 -d cirno -1",
                    "echo cap-queue-left `{ls /tmp/o9queue | grep -c 'eml$'}",
                    "echo cap-queue-plain `{ls /tmp/o9queue | grep -c 'plain$'}",
                    "cat /tmp/mailmnt/0/view/inbox/counts.tab >/tmp/cap-queue-counts.tab",
                    "echo cap-queue-inbox `{grep '^Inbox ' /tmp/cap-queue-counts.tab}",
                    # Finding 2: a permanent failure keeps the entry sealed and
                    # the bounce it writes is sealed too.
                    "echo 'From: sender@cirno' >/tmp/cap-bounce.eml",
                    "echo 'To: nobody@cirno' >>/tmp/cap-bounce.eml",
                    "echo 'Subject: cap-bounce' >>/tmp/cap-bounce.eml",
                    "echo '' >>/tmp/cap-bounce.eml",
                    "echo 'cap-bounce-body' >>/tmp/cap-bounce.eml",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mail-smtpout smtpout -q /tmp/o9queue -s 10.0.2.15 -p 9999 -d cirno alice@cirno nobody@cirno /tmp/cap-bounce.eml",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue -s 10.0.2.15 -p 2559 -d cirno -1 >>/tmp/cap-mailq2.log >[2=1]",
                    "echo cap-failed-sealed `{grep -l O9QUEUE2 /tmp/o9queue/*.failed >[2]/dev/null | wc -l}",
                    "echo cap-bounce-sealed `{grep -l O9QUEUE2 /tmp/o9queue/*-bounce.eml >[2]/dev/null | wc -l}",
                    "echo cap-failed-plain `{grep -l 'cap-bounce-body' /tmp/o9queue/* >[2]/dev/null | wc -l}",
                    "echo cap-bounce-plain `{grep -l 'could not be delivered' /tmp/o9queue/* >[2]/dev/null | wc -l}",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue -s 10.0.2.15 -p 2559 -d cirno -1 >>/tmp/cap-mailq2.log >[2=1]",
                    # Finding 3: an entry that cannot be decrypted leaves no
                    # plain text, is not retried before its state says so, and
                    # is retired after the attempt budget.
                    "mkdir /tmp/o9queue3 >[2]/dev/null",
                    "mkdir /tmp/o9queue4 >[2]/dev/null",
                    "mkdir /tmp/o9queue5 >[2]/dev/null",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mail-smtpout smtpout -q /tmp/o9queue3 -s 10.0.2.15 -p 9999 -d cirno sender@cirno alice@cirno /tmp/cap-queue.eml",
                    "q3=`{basename /tmp/o9queue3/*.eml .eml}",
                    "echo cap-q3 `{ls /tmp/o9queue3/*.eml | wc -l}",
                    "echo x >>/tmp/o9queue3/$q3.eml",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue3 -s 10.0.2.15 -p 2559 -d cirno -n 2 -1 >>/tmp/cap-mailq3.log >[2=1]",
                    "echo cap-decrypt-plain `{ls /tmp/o9queue3/.*plain* >[2]/dev/null | wc -l}",
                    "echo cap-decrypt-failed1 `{ls /tmp/o9queue3/*.failed >[2]/dev/null | wc -l}",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue3 -s 10.0.2.15 -p 2559 -d cirno -n 2 -1 >>/tmp/cap-mailq3.log >[2=1]",
                    "echo cap-decrypt-once `{grep -c 'cannot decrypt' /tmp/cap-mailq3.log}",
                    "echo '1 1 decrypt failed' >/tmp/o9queue3/$q3.state",
                    "O9MAIL_QUEUE_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef /tmp/mailq mailq -o /tmp/o9queue3 -s 10.0.2.15 -p 2559 -d cirno -n 2 -1 >>/tmp/cap-mailq3.log >[2=1]",
                    "echo cap-decrypt-gaveup `{grep -l O9QUEUE2 /tmp/o9queue3/*.failed >[2]/dev/null | wc -l}",
                    "echo cap-decrypt-left `{ls /tmp/o9queue3/*.eml >[2]/dev/null | wc -l}",
                    # Finding 4: a key file with a trailing newline still seals,
                    # an unusable key queues nothing, and mailq refuses an
                    # unsealed entry while a key is configured.
                    "echo 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef >/tmp/o9queue4/.key",
                    "/tmp/mail-smtpout smtpout -q /tmp/o9queue4 -s 10.0.2.15 -p 9999 -d cirno sender@cirno alice@cirno /tmp/cap-queue.eml",
                    "echo cap-key-sealed `{grep -l O9QUEUE2 /tmp/o9queue4/*.eml >[2]/dev/null | wc -l}",
                    "echo zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz >/tmp/o9queue5/.key",
                    "/tmp/mail-smtpout smtpout -q /tmp/o9queue5 -s 10.0.2.15 -p 9999 -d cirno sender@cirno alice@cirno /tmp/cap-queue.eml >>/tmp/cap-smtpout5.log >[2=1]",
                    "echo cap-badkey-eml `{ls /tmp/o9queue5/*.eml >[2]/dev/null | wc -l}",
                    "echo cap-badkey-temp `{ls /tmp/o9queue5/.?*.tmp /tmp/o9queue5/.?*.plain /tmp/o9queue5/.?*.seal >[2]/dev/null | wc -l}",
                    "echo 'Return-Path: <sender@cirno>' >/tmp/o9queue4/deadbeefdeadbeefdeadbeefdeadbeef.eml",
                    "echo 'X-Envelope-To: <alice@cirno>' >>/tmp/o9queue4/deadbeefdeadbeefdeadbeefdeadbeef.eml",
                    "echo 'Subject: cap-unsealed' >>/tmp/o9queue4/deadbeefdeadbeefdeadbeefdeadbeef.eml",
                    "echo '' >>/tmp/o9queue4/deadbeefdeadbeefdeadbeefdeadbeef.eml",
                    "echo 'unsealed body' >>/tmp/o9queue4/deadbeefdeadbeefdeadbeefdeadbeef.eml",
                    "/tmp/mailq mailq -o /tmp/o9queue4 -s 10.0.2.15 -p 2559 -d cirno -1 >>/tmp/cap-mailq4.log >[2=1]",
                    "echo cap-unsealed-kept `{ls /tmp/o9queue4/deadbeefdeadbeefdeadbeefdeadbeef.eml | wc -l}",
                    "echo cap-unsealed-warn `{grep -c 'refusing unsealed' /tmp/cap-mailq4.log}",
                    # Finding 9: numbers follow the folder's meaning, a missing
                    # counts file is rebuilt by a reconcile, and updates land
                    # through a temporary.
                    ("cat >/tmp/cap-counts.rc <<'EOF'\n"
                     "view=/tmp/mailmnt/0/view/inbox\n"
                     "u=/tmp/capstore/alice\n"
                     "m=`{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/cap-index-300.tab | sed -n '12p'}\n"
                     "echo cap-counts-m $m\n"
                     "echo $m >$view/select\n"
                     "if(echo Drafts >$view/move) echo cap-counts-drafts-moved\n"
                     "echo cap-counts-drafts `{grep '^Drafts ' $u/counts.tab}\n"
                     "if(echo Inbox >$view/move) echo cap-counts-drafts-back\n"
                     "echo cap-counts-inbox `{grep '^Inbox ' $u/counts.tab}\n"
                     "old=`{awk '/^Inbox /{print $2}' $u/counts.tab}\n"
                     "echo cap-counts-before $old\n"
                     "rm -f $u/counts.tab\n"
                     "echo 'Subject: cap-counts-new' >$view/append\n"
                     "echo save >$view/commit\n"
                     "if(test -e $u/counts.tab) echo cap-counts-present\n"
                     "echo lock >/tmp/mailmnt/0/view/lock\n"
                     "echo correct-passphrase-123 >/tmp/mailmnt/0/view/unlock\n"
                     "echo cap-counts-after `{awk '/^Inbox /{print $2}' $u/counts.tab}\n"
                     "if(test -e $u/counts.tab.tmp) echo cap-counts-temp\n"
                     "EOF\n"
                     "rc /tmp/cap-counts.rc"),                    "cat /tmp/cap-smtpd-queue.log",
                    "echo secret | /tmp/o9passwd-bin o9passwd /tmp/capstore alice",
                    "auth/rsagen -t 'service=tls role=client owner=*' >/tmp/tls.key",
                    "auth/rsa2x509 'C=US CN=cirno' /tmp/tls.key | auth/pemencode CERTIFICATE >/tmp/tls.cert",
                    "cat /tmp/tls.key >/mnt/factotum/ctl",
                    "O9MAIL_AUTH=1 O9MAIL_AUTH_FAILS=10 /tmp/mail-smtpd smtpd tcp!*!2561 cirno /tmp/keys-alice.tab /tmp/capstore /tmp/capstore/spool /tmp/tls.cert >/tmp/cap-smtpd-auth.log >[2=1] &",
                    "sleep 2",
                    "cat /tmp/cap-smtpd-auth.log",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_queuecrypt.6 /tmp/o9mail/test_queuecrypt.c",
                    "6l -o /tmp/queue-test /tmp/o9mail/test_queuecrypt.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "ls -l /tmp/queue-test >[2=1]",
                    "/tmp/queue-test queue-test",
                ):
                    guest(command, 900 if "cap-index-restart.tab}) {" in command else 180)

                log.flush()
                auth_wire(12561, "alice", "secret")
                tls_stage(guest, cert_a, key_a, cert_b, key_b,
                          "/tmp/cap-queue.eml")
                mx_stage(guest, "/tmp/cap-queue.eml")
                relay_auth_stage(guest, cert_a, key_a, "/tmp/cap-queue.eml")
                p9tls_stage(guest)
                guest("echo cap-authfail-ghosts "
                      "`{ls /tmp/capstore/.authfail/ghost* >[2]/dev/null | wc -l}")
                guest("/tmp/o9passwd-bin o9passwd >/tmp/cap-usage.txt >[2=1]")
                guest("cat /tmp/cap-usage.txt")
                transcript = logpath.read_text(errors="replace")

                def has_line(text):
                    return re.search(r"(?m)^" + re.escape(text) + r"\r?$",
                                     transcript) is not None

                copied = re.search(
                    r"(?m)^o9backup: files=(\d+) verified=(\d+) dest=", transcript)
                if copied is None:
                    raise AssertionError("backup did not report verified copies")
                if copied.group(1) != copied.group(2) or copied.group(1) == "0":
                    raise AssertionError(
                        "backup verified %s of %s copies"
                        % (copied.group(2), copied.group(1)))
                if not has_line("cap-backup-cmp OK"):
                    raise AssertionError("backup copy differs from the source")
                manifest = re.search(r"(?m)^cap-backup-manifest (\d+)\r?$", transcript)
                present = re.search(r"(?m)^cap-backup-present (\d+)\r?$", transcript)
                if manifest is None or present is None:
                    raise AssertionError("backup manifest was not compared")
                if manifest.group(1) != present.group(1):
                    raise AssertionError(
                        "manifest lists %s files but %s are present"
                        % (manifest.group(1), present.group(1)))
                if not has_line("cap-backup-plain 0"):
                    raise AssertionError("backup contains a plaintext message")
                if has_line("cap-backup-inside"):
                    raise AssertionError("backup copied a tree into itself")
                if not has_line("cap-backup-refused 1"):
                    raise AssertionError("backup did not refuse a destination inside its source")
                if not re.search(r"(?m)^QUEUE PASS size=2500000 chunks=3 empty=1\r?$",
                                 transcript):
                    raise AssertionError("queue chunk format check failed")
                if not has_line("AUTH PASS"):
                    raise AssertionError("submission verifier check failed")
                if not has_line("RATE PASS"):
                    raise AssertionError("rate limiter burst/reject/disabled check failed")
                if "state=verified" not in transcript:
                    raise AssertionError("Alice's AppUser session was not verified")
                if "principal=alice" not in transcript:
                    raise AssertionError("Alice's view principal was not alice")
                if not has_line("unlocked"):
                    raise AssertionError("Alice's vault did not unlock")
                if not has_line("CAP-BULK-290"):
                    raise AssertionError("bulk append through 290 did not finish")
                if not has_line("cap-count-290 290"):
                    raise AssertionError("mailfs did not store 290 committed messages")
                if transcript.count("delivered=1 spooled=0") < 5:
                    raise AssertionError("smtpd did not deliver all five vault messages")
                if not has_line("cap-count-295 295"):
                    raise AssertionError("smtpd delivery did not bring the count to 295")
                if not has_line("cap-count-300 300"):
                    raise AssertionError("the last commits did not reach 300 messages")
                if not has_line("cap-unique-300 300"):
                    raise AssertionError("the 300-message index was not unique")
                if not has_line("cap-seal3 5"):
                    raise AssertionError("smtpd files were not untouched O9SEAL3")
                if not has_line("cap-page-schema 1"):
                    raise AssertionError("paged rows did not carry the metadata schema")
                if not has_line("cap-page-meta 5"):
                    raise AssertionError("committed messages did not get metadata sidecars")
                if not has_line("cap-page-subject 5"):
                    raise AssertionError("paged rows did not carry the subject from metadata")
                if not has_line("cap-flag-selected read"):
                    raise AssertionError("inbox/read did not mark the selected message")
                for line in ("cap-counts-290 Inbox 290 290",
                             "cap-counts-295 Inbox 295 295",
                             "cap-counts-300 Inbox 300 300",
                             "cap-counts-read Inbox 300 299"):
                    if not has_line(line):
                        raise AssertionError("folder counts are wrong: " + line)
                if not has_line("CAP-PAGE-OK"):
                    raise AssertionError("keyset page walk did not match index.tab")
                if not has_line("cap-page-count 300") or not has_line("cap-page-unique 300"):
                    raise AssertionError("keyset page walk did not collect 300 unique mids")
                if not has_line("CAP-OFFSET-OK"):
                    raise AssertionError("numeric offset page did not match index.tab")
                if not has_line("cap-clamp-one 1"):
                    raise AssertionError("limit was not clamped to one row")
                if "write failed" not in transcript or not has_line("CAP-BAD-DONE"):
                    raise AssertionError("bad page.ctl input was not rejected")
                if len(re.findall(r"(?m)^duplicate [0-9a-f]{32}",
                                  transcript)) < 2:
                    raise AssertionError("dedup did not report both duplicates")
                hits = set(re.findall(
                    r"dedup hit mid=([0-9a-f]{32}) opens=0 unseals=0",
                    transcript))
                if len(hits) < 2:
                    raise AssertionError(
                        f"dedup zero-unseal hits for distinct mids missing: {sorted(hits)}")
                if not has_line("cap-count-dedup1 300"):
                    raise AssertionError("duplicate 1 changed the message count")
                if not has_line("SIMULATED-MISSING"):
                    raise AssertionError("the interrupted write was not simulated")
                if not has_line("FLAT-SIMULATED"):
                    raise AssertionError("the flat migration was not simulated")
                if not has_line("RECOVERED"):
                    raise AssertionError("the interrupted .tmp/.done was not recovered")
                if not has_line("FLAT-MIGRATED"):
                    raise AssertionError("the flat file was not migrated to its shard")
                if not has_line("cap-count-restart 300"):
                    raise AssertionError("restart did not list all 300 messages")
                if not has_line("cap-unique-restart 300"):
                    raise AssertionError("restart index was not unique")
                if not has_line("cap-seal3-restart 5"):
                    raise AssertionError("rebuild rewrote untouched O9SEAL3 files")
                if "dedup rebuild messages=300 tagged=300 indexed=300 skipped=0 opens=300 unseals=300 ready=1" not in transcript:
                    raise AssertionError("dedup rebuild counts are wrong")
                if not has_line("CAP-PAGE-RESTART-OK"):
                    raise AssertionError("paged listing failed after restart")
                if not has_line("cap-page-restart-count 300") or not has_line("cap-page-restart-unique 300"):
                    raise AssertionError("restart page walk did not collect 300 unique mids")
                if not has_line("cap-count-dedup300 300"):
                    raise AssertionError("duplicate 300 changed the message count")
                if not has_line("CAP-RESTART-OK"):
                    raise AssertionError("not every message matched cap-msg-001..300")
                if not has_line("cap-seal3-after-read 0"):
                    raise AssertionError("reading did not convert all smtpd files")
                mem = {int(n): int(kb) for n, kb in re.findall(
                    r"(?m)^cap-mem (\d+) (\d+)\r?$", transcript)}
                want_mem = list(range(0, 301, 25))
                if any(n not in mem for n in want_mem):
                    raise AssertionError(f"missing cap-mem samples: {sorted(set(want_mem) - set(mem))}")
                lo = min(mem[n] for n in want_mem)
                hi = max(mem[n] for n in want_mem)
                if hi - lo > 4096:
                    raise AssertionError(
                        f"mailfs memory did not stay flat across 300 reads: "
                        f"min={lo}KB max={hi}KB delta={hi-lo}KB")
                if not re.search(r"cap-queue-sealed /tmp/o9queue/\S+\.eml", transcript):
                    raise AssertionError("queued entry was not sealed")
                if not has_line("cap-queue-resched 1"):
                    raise AssertionError("reschedule removed the sealed entry")
                if not re.search(r"cap-queue-resched-sealed /tmp/o9queue/\S+\.eml", transcript):
                    raise AssertionError("rescheduled entry is no longer sealed")
                if not has_line("cap-queue-resched-plain 0"):
                    raise AssertionError("reschedule left a plaintext temporary")
                if not has_line("cap-queue-left 0"):
                    raise AssertionError("mailq left the sealed entry behind")
                if not has_line("cap-queue-plain 0"):
                    raise AssertionError("mailq left a plaintext temporary")
                failures = []
                if not has_line("cap-trash-kept-movedback"):
                    failures.append(
                        "purge deleted a message that was moved back out of Trash")
                if not has_line("cap-trash-kept-inbox"):
                    failures.append(
                        "purge deleted a message that was never in Trash")
                if not has_line("cap-trash-kept-unexpired"):
                    failures.append("purge deleted an unexpired Trash message")
                if not has_line("cap-trash-marker-kept"):
                    failures.append("purge dropped the marker of a kept entry")
                if not has_line("cap-trash Trash 0 0"):
                    failures.append("purge kept the expired Trash entry")
                if not has_line("cap-trash-after Trash 0 0"):
                    failures.append("purge left Trash counts unsettled")
                if has_line("cap-trash-marker-orphan"):
                    failures.append("purge left a marker without its message")
                if has_line("cap-trash-stale-marker"):
                    failures.append(
                        "purge kept a marker for a non-Trash message")
                if not has_line("cap-counts-drafts-moved"):
                    failures.append("counts check could not move a message to Drafts")
                if not has_line("cap-counts-drafts Drafts 1 0"):
                    failures.append("Drafts counted a message as unread")
                if not has_line("cap-counts-drafts-back"):
                    failures.append("counts check could not move the message back")
                if has_line("cap-counts-present"):
                    failures.append("a message delta created counts.tab")
                if has_line("cap-counts-temp"):
                    failures.append("counts.tab was written without a temporary")
                before = re.search(r"(?m)^cap-counts-before (\d+)\r?$", transcript)
                after = re.search(r"(?m)^cap-counts-after (\d+)\r?$", transcript)
                if before is None or after is None:
                    failures.append("counts reconcile did not report totals")
                elif int(after.group(1)) != int(before.group(1)) + 1:
                    failures.append(
                        "reconcile rebuilt Inbox as %s, expected %d"
                        % (after.group(1), int(before.group(1)) + 1))
                for line, why in (
                        ("cap-tls-a-left 0",
                         "a pinned TLS delivery left the entry queued"),
                        ("cap-tls-e-left 0",
                         "a trust-store delivery left the entry queued"),
                        ("cap-tls-e-verified 1",
                         "a trust-store delivery was not reported as verified"),
                        ("cap-tls-f-left 1",
                         "an untrusted certificate dropped the entry"),
                        ("cap-tls-f-log 1",
                         "an untrusted certificate was not reported"),
                        ("cap-tls-a-verified 1",
                         "a verified TLS delivery was not reported"),
                        ("cap-tls-b-left 1",
                         "a mismatched certificate dropped the entry"),
                        ("cap-tls-b-trust 1",
                         "a mismatched certificate was not reported"),
                        ("cap-tls-c-left 1",
                         "a peer without STARTTLS dropped the entry under a "
                         "require policy"),
                        ("cap-tls-c-required 1",
                         "a require policy did not name STARTTLS as the reason"),
                        ("cap-tls-d-left 0",
                         "opportunistic delivery left the entry queued")):
                    if not has_line(line):
                        failures.append(why)
                for line, why in (
                        ("cap-ra-a-left 0",
                         "an authenticated relay delivery left the entry queued"),
                        ("cap-ra-b-left 1",
                         "a rejected relay credential dropped the entry"),
                        ("cap-ra-b-failed 0",
                         "a rejected relay credential bounced the message"),
                        ("cap-ra-b-log 1",
                         "a rejected relay credential was not reported"),
                        ("cap-ra-e-left 0",
                         "an AUTH LOGIN relay delivery left the entry queued"),
                        ("cap-ra-c-left 1",
                         "a required-AUTH listener delivered an anonymous "
                         "submission"),
                        ("cap-ra-c-refused 1",
                         "a required-AUTH listener did not name authentication"),
                        ("cap-ra-d-left 0",
                         "an authenticated submission left the entry queued"),
                        ("cap-ra-d-delivered 1",
                         "an authenticated submission was not delivered")):
                    if not has_line(line):
                        failures.append(why)
                if re.search(r"(?m)^cap-p9-clone-a (\d+)\r?$",
                             transcript) is None:
                    failures.append("the first TLS client got no 9P session")
                if re.search(r"(?m)^cap-p9-clone-b (\d+)\r?$",
                             transcript) is None:
                    failures.append(
                        "a second concurrent TLS client got no 9P session")
                for line, why in (
                        ("cap-p9-msg-a 1",
                         "the first TLS client could not read a message"),
                        ("cap-p9-msg-b 1",
                         "the second TLS client could not read a message"),
                        ("cap-p9-principal-a alice",
                         "the first TLS client was not authenticated"),
                        ("cap-p9-principal-b alice",
                         "the second TLS client was not authenticated")):
                    if not has_line(line):
                        failures.append(why)
                if not has_line("cap-p9-manya 31"):
                    failures.append(
                        "the first batch of 62 concurrent mounts lost "
                        "sessions")
                if not has_line("cap-p9-many 62 62"):
                    failures.append(
                        "not every one of 62 concurrent mounts got a session")
                if not has_line("cap-p9-manyids 62"):
                    failures.append("concurrent mounts shared a 9P session")
                if not has_line("cap-p9-manyclosed"):
                    failures.append("closing the session of 62 mounts failed")
                if not has_line("cap-p9-held 1"):
                    failures.append(
                        "the kill case never caught a request in flight")
                if not has_line("cap-p9-killed"):
                    failures.append("the kill case never killed its client")
                if re.search(r"(?m)^cap-p9-probe-after \d+\r?$",
                             transcript) is None:
                    failures.append(
                        "a client waiting behind the killed one never got "
                        "the turn")
                if re.search(r"(?m)^cap-p9-badclone \d+\r?$",
                             transcript) is not None:
                    failures.append(
                        "a proxy pinned to another certificate still served")
                if re.search(r"(?m)^cap-p9-plainclone \d+\r?$",
                             transcript) is not None:
                    failures.append(
                        "a plaintext client still got a 9P session")
                if not has_line("MX PASS"):
                    failures.append("outbound target resolution checks failed")
                for line, why in (
                        ("cap-mx-a-left 0",
                         "relay failover left the delivered entry queued"),
                        ("cap-mx-b-left 0",
                         "a 4xx greeting left the entry queued instead of "
                         "trying the next relay"),
                        ("cap-mx-c-failed 1",
                         "a 5xx greeting did not retire the entry")):
                    if not has_line(line):
                        failures.append(why)
                rts = set(re.findall(r"(?m)^cap-trash-rt (\w+) in\r?$", transcript))
                outs = set(re.findall(r"(?m)^cap-trash-rt (\w+) out\r?$", transcript))
                kept = set(re.findall(r"(?m)^cap-trash-rt (\w+) kept\r?$", transcript))
                survived = set(re.findall(r"(?m)^cap-trash-rt (\w+) survived\r?$",
                                          transcript))
                if len(rts) != 10 or rts != outs or rts != kept or rts != survived:
                    failures.append(
                        "trash round trips failed: moved=%d back=%d kept=%d after "
                        "purge=%d" % (len(rts), len(outs), len(kept), len(survived)))
                for line, why in (
                        ("cap-failed-sealed 1",
                         "a permanently failed entry was kept in plain text"),
                        ("cap-bounce-sealed 1",
                         "a bounce was queued in plain text"),
                        ("cap-failed-plain 0",
                         "the queue still holds a message body in plain text"),
                        ("cap-bounce-plain 0",
                         "a bounce body was written in plain text"),
                        ("cap-q3 1", "the decode check could not queue an entry"),
                        ("cap-decrypt-plain 0",
                         "a failed decryption left plain text behind"),
                        ("cap-decrypt-failed1 0",
                         "one decryption failure already retired the entry"),
                        ("cap-decrypt-once 1",
                         "a scheduled entry was decrypted before its time"),
                        ("cap-decrypt-gaveup 1",
                         "repeated decryption failures never gave up"),
                        ("cap-decrypt-left 0",
                         "the undecryptable entry was not retired"),
                        ("cap-key-sealed 1",
                         "a key file ending in a newline left the entry plain"),
                        ("cap-badkey-eml 0",
                         "an unusable key still put a message in the queue"),
                        ("cap-badkey-temp 0",
                         "an unusable key left a temporary behind"),
                        ("cap-unsealed-kept 1",
                         "mailq accepted an unsealed entry beside a key"),
                        ("cap-unsealed-warn 1",
                         "mailq did not report the unsealed entry")):
                    if not has_line(line):
                        failures.append(why)
                ghosts = re.search(r"(?m)^cap-authfail-ghosts (\d+)\r?$",
                                   transcript)
                if ghosts is None or ghosts.group(1) != "0":
                    failures.append(
                        "authentication failures left per-user files for "
                        "unknown names")
                if ("usage: o9passwd <mailRoot> <local>  "
                        "(password on stdin)") not in transcript:
                    failures.append("o9passwd usage text does not match its "
                                    "arguments")
                if failures:
                    raise AssertionError("; ".join(failures))
                if not has_line("cap-queue-inbox Inbox 300 300"):
                    raise AssertionError("queued delivery did not reach the mailbox")
                if "mailq: delivered 1 message(s)" not in transcript:
                    raise AssertionError("mailq did not report one delivery")

                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if (line.startswith("CAP-") or line.startswith("cap-") or
                            line.startswith("MX ") or
                            line.startswith("RECOVERED") or
                            line.startswith("SIMULATED-") or
                            line.startswith("FLAT-") or
                            line.startswith("duplicate ") or
                            line.startswith("mailfs:") or
                            line.startswith("dedup hit") or
                            "delivered=1 spooled=0" in line or
                            line.strip().startswith("state=") or
                            line.strip().startswith("principal=") or line == "unlocked"):
                        print(line)
                print("O9MAIL MAILBOX CAP PASS: 300 messages, paged listing, dedup, restart recovery")
            except Exception:
                log.flush()
                Path("/tmp/opencode/serial-last.log").write_text(
                    logpath.read_text(errors="replace"))
                print(logpath.read_text(errors="replace")[-26000:])
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
