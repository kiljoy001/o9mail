#!/usr/bin/env python3
"""Exercise AppUser mailboxes and a local UPAS import in a 9front VM."""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from live_imaps import HOST as IMAP_HOST, LOGIN as IMAP_LOGIN, PASSWORD as IMAP_PASSWORD, LiveImaps


PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_mailfs_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-qemu-") as temporary:
        work = Path(temporary)
        imaps = LiveImaps(work / "imaps")
        for name in ("mailfs", "enroll", "respond", "upas-sync",
                     "test_mailfs_recover", "o9mail", "o9report", "o9admin"):
            with (work / f"{name}.c").open("w") as output:
                subprocess.run([str(O9 / "o9c/o9c"), f"{name}.o9"],
                               cwd=PROJECT, stdout=output, check=True)
        with ((O9 / "o9c/test/e2e_vault.o9").open("rb") as source,
              (work / "vault-test.c").open("wb") as output):
            subprocess.run([str(O9 / "o9c/o9c")], cwd=O9, stdin=source,
                           stdout=output, check=True)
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
        for name, path in ((name, work / name) for name in
                           ("mailfs.c", "enroll.c", "respond.c", "upas-sync.c",
                            "vault-test.c", "test_mailfs_recover.c", "o9mail.c",
                            "o9report.c", "o9admin.c")):
            subprocess.run(["mcopy", "-i", fat, str(path),
                            f"::o9mail/{name}"], check=True)
        for name in runtime:
            subprocess.run(["mcopy", "-i", fat, str(O9 / name),
                            f"::o9mail/{name}"], check=True)
        for path in (O9 / "libtab").glob("*.[ch]"):
            subprocess.run(["mcopy", "-i", fat, str(path),
                            f"::o9mlib/{path.name}"], check=True)
        subprocess.run(["mcopy", "-i", fat, str(imaps.trust),
                        "::o9mail/mail-trust"], check=True)

        qemu = ["qemu-system-x86_64", "-m", "1024", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-no-reboot",
                "-netdev", f"user,id=n0,guestfwd=tcp:{IMAP_HOST}:993-tcp:127.0.0.1:{imaps.port}",
                "-device", "e1000,netdev=n0",
                "-drive", f"file={disk},format=raw,if=ide,index=0"]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            qemu.insert(1, "-enable-kvm")
        logpath = work / "serial.log"
        with logpath.open("w") as log:
            proc = subprocess.Popen(qemu, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            imaps.start()
            console = builder.Console(proc, log)
            serial = 0

            def guest(command, timeout=90):
                nonlocal serial
                marker = f"MAILEND{serial:04d}"
                serial += 1
                proc.stdin.write((command + "; echo " + marker + "\n").encode())
                proc.stdin.flush()
                if console.expect([marker + "\r\nterm% ", marker + "\nterm% "], timeout) is None:
                    raise RuntimeError(f"guest command timed out: {command}")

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
                for command in (
                    "9fs 9fat", "ramfs", "mkdir /tmp/o9mail", "mkdir /tmp/o9mail/libtab",
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cd /tmp/o9mail; mk libo9.a",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/mailfs.6 /tmp/o9mail/mailfs.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/enroll.6 /tmp/o9mail/enroll.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/respond.6 /tmp/o9mail/respond.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/upas-sync.6 /tmp/o9mail/upas-sync.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/vault-test.6 /tmp/o9mail/vault-test.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_mailfs_recover.6 /tmp/o9mail/test_mailfs_recover.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/o9mail.6 /tmp/o9mail/o9mail.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/o9report.6 /tmp/o9mail/o9report.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/o9admin.6 /tmp/o9mail/o9admin.c",
                    "6l -o /tmp/mailfs /tmp/o9mail/mailfs.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-enroll /tmp/o9mail/enroll.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-respond /tmp/o9mail/respond.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/upas-sync /tmp/o9mail/upas-sync.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/vault-test /tmp/o9mail/vault-test.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/recover-test /tmp/o9mail/test_mailfs_recover.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/o9mail-bin /tmp/o9mail/o9mail.6 /tmp/o9mail/libo9.a /amd64/lib/libdraw.a /amd64/lib/libmemdraw.a /amd64/lib/libmemlayer.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a",
                    "6l -o /tmp/o9report /tmp/o9mail/o9report.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/o9admin /tmp/o9mail/o9admin.6 /tmp/o9mail/libo9.a /amd64/lib/libdraw.a /amd64/lib/libmemdraw.a /amd64/lib/libmemlayer.a /amd64/lib/libsec.a /amd64/lib/libmp.a /amd64/lib/libndb.a",
                    "/tmp/vault-test vault-test",
                    "/tmp/recover-test recover-test",
                    "/tmp/o9mail-bin o9mail",
                    "mkdir /tmp/o9mail-private", "chmod 700 /tmp/o9mail-private",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail hash=sha256' >/tmp/o9mail-key",
                    "cat /tmp/o9mail-key >/mnt/factotum/ctl",
                    "n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);print $i}}' /tmp/o9mail-key}",
                    "e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);print $i}}' /tmp/o9mail-key}",
                    "/tmp/mail-enroll enroll /tmp/o9mail-keys.tab alice $n $e",
                    "/tmp/mailfs mailtest /tmp/o9mail-private /tmp/o9mail-keys.tab </dev/null >/tmp/mailfs.log >[2=1] &",
                    "sleep 2", "chmod 666 /srv/mailtest", "mkdir /tmp/mailmnt",
                    "mount /srv/mailtest /tmp/mailmnt",
                    "cat /tmp/mailmnt/clone", "mkdir /tmp/othermnt",
                    "mount /srv/mailtest /tmp/othermnt",
                    "cat /tmp/othermnt/0/view/principal >[2=1]",
                    "echo auth alice >/tmp/mailmnt/0/ctl",
                    "/tmp/mail-respond respond alice $n $e /tmp/mailmnt/0/challenge.tab /tmp/o9mail-response.tab",
                    "cat /tmp/o9mail-response.tab >/tmp/mailmnt/0/response.tab",
                    "cat /tmp/mailmnt/0/status.tab",
                    "cat /tmp/mailmnt/0/view/principal",
                    "echo correct-passphrase-123 >/tmp/mailmnt/0/view/unlock",
                    "cat /tmp/mailmnt/0/view/status",
                    "echo 'Subject: secret-owl-5937' >/tmp/mailmnt/0/view/inbox/append",
                    "echo save >/tmp/mailmnt/0/view/inbox/commit",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/mail-index.tab",
                    "cat /tmp/mail-index.tab",
                    "ls /tmp/o9mail-private/alice",
                    "grep secret-owl-5937 /tmp/o9mail-private/alice/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc >/tmp/mail-leak",
                    "wc -c /tmp/mail-leak",
                    "mid=`{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/mail-index.tab}",
                    "echo $mid >/tmp/mailmnt/0/view/inbox/select",
                    "cat /tmp/mailmnt/0/view/inbox/message",
                    "cat /tmp/mailmnt/0/view/quota",
                    "echo Archive >/tmp/mailmnt/0/view/inbox/move",
                    "cat /tmp/mailmnt/0/view/inbox/folder",
                    "echo Inbox >/tmp/mailmnt/0/view/inbox/move",
                    "cat /tmp/mailmnt/0/view/inbox/folder",
                    "echo lock >/tmp/mailmnt/0/view/lock",
                    "cat /tmp/mailmnt/0/view/status",
                    "cat /tmp/mailmnt/0/view/inbox/message >[2=1]",
                    "echo wrong-passphrase-123 >/tmp/mailmnt/0/view/unlock",
                    "cat /tmp/mailmnt/0/view/status",
                    "echo correct-passphrase-123 >/tmp/mailmnt/0/view/unlock",
                    "echo $mid >/tmp/mailmnt/0/view/inbox/select",
                    "cat /tmp/mailmnt/0/view/status",
                    "cat /tmp/mailmnt/0/view/inbox/message",
                    "echo imaps >/tmp/mailmnt/0/view/account/protocol",
                    "echo mail.example.test >/tmp/mailmnt/0/view/account/host",
                    "echo alice@example.test >/tmp/mailmnt/0/view/account/user",
                    "echo INBOX >/tmp/mailmnt/0/view/account/folder",
                    "echo save >/tmp/mailmnt/0/view/account/save",
                    "cat /tmp/mailmnt/0/view/account/current.tab",
                    "grep mail.example.test /tmp/o9mail-private/alice/account.enc >/tmp/account-leak",
                    "wc -c /tmp/account-leak",
                    "mkdir /tmp/fakeupas", "mkdir /tmp/fakeupas/fixture",
                    "mkdir /tmp/fakeupas/fixture/42",
                    "echo 'Subject: imported-otter-3741' >/tmp/fakeupas/fixture/42/raw",
                    "echo 0123456789abcdef0123456789abcdef01234567 >/tmp/fakeupas/fixture/42/digest",
                    "/tmp/upas-sync sync /tmp/mailmnt/0/view /tmp/fakeupas wrong.example.test fixture",
                    "/tmp/upas-sync sync /tmp/mailmnt/0/view /tmp/fakeupas mail.example.test fixture",
                    "cat /tmp/mailmnt/0/view/inbox/last",
                    "cat /tmp/mailmnt/0/view/inbox/origin",
                    "cat /tmp/mailmnt/0/view/inbox/message",
                    "/tmp/upas-sync sync /tmp/mailmnt/0/view /tmp/fakeupas mail.example.test fixture",
                    "cat /tmp/mailmnt/0/view/inbox/last",
                    "awk '{print $2}' /tmp/mailmnt/0/view/inbox/last >/tmp/fixture-mid",
                    "cat /tmp/fixture-mid",
                    "cat /tmp/mailmnt/0/view/inbox/origin",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab",
                    "cat /tmp/mailmnt/0/view/inbox/message",
                    "echo MSGCOUNT `{ls /tmp/o9mail-private/alice/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc | wc -l}",
                    "echo 'after - 1' >/tmp/mailmnt/0/view/inbox/page.ctl",
                    "cat /tmp/mailmnt/0/view/inbox/page.tab | awk '/^id=/{sub(/^id=/,\"\");print}' >/tmp/page1-ids",
                    "pnext=`{cat /tmp/mailmnt/0/view/inbox/page.next}",
                    "echo 'after '$pnext' 1' >/tmp/mailmnt/0/view/inbox/page.ctl",
                    "cat /tmp/mailmnt/0/view/inbox/page.tab | awk '/^id=/{sub(/^id=/,\"\");print}' >/tmp/page2-ids",
                    "cat /tmp/page1-ids /tmp/page2-ids | sort >/tmp/page-ids",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/page-index.tab",
                    "awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/page-index.tab | sort >/tmp/index-ids",
                    "cmp /tmp/page-ids /tmp/index-ids && echo CAP-PAGE-OK",
                    "echo CAP-PAGE-NEXT `{wc -c < /tmp/mailmnt/0/view/inbox/page.next}",
                    "cat /tmp/mailfs.log",
                    "ip/ipconfig ether /net/ether0 10.0.2.15 255.255.255.0 10.0.2.2",
                    "mkdir /tmp/o9mail-trust",
                    "cp /n/9fat/o9mail/mail-trust /tmp/o9mail-trust/mail",
                    "bind -b /tmp/o9mail-trust /sys/lib/tls",
                    f"echo 'key proto=pass service=imap server={IMAP_HOST} user={IMAP_LOGIN} !password={IMAP_PASSWORD}' >/mnt/factotum/ctl",
                    "upas/fs -np -m /mail/fs",
                    "echo imaps >/tmp/mailmnt/0/view/account/protocol",
                    f"echo {IMAP_HOST} >/tmp/mailmnt/0/view/account/host",
                    f"echo {IMAP_LOGIN} >/tmp/mailmnt/0/view/account/user",
                    "echo INBOX >/tmp/mailmnt/0/view/account/folder",
                    "echo save >/tmp/mailmnt/0/view/account/save",
                    f"/tmp/upas-sync sync /tmp/mailmnt/0/view /mail/fs {IMAP_HOST}",
                    "cat /tmp/mailmnt/0/view/inbox/index.tab >/tmp/live-index.tab",
                    "for(id in `{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/live-index.tab}) { echo $id >/tmp/mailmnt/0/view/inbox/select; cat /tmp/mailmnt/0/view/inbox/message }",
                    f"/tmp/upas-sync sync /tmp/mailmnt/0/view /mail/fs {IMAP_HOST}",
                    "cat /tmp/mailmnt/0/view/inbox/last",
                    "mkdir /tmp/rotaudit",
                    "echo 'time=1000 from=example.com rua=mailto:dmarc@example.net action=accept mid=aaaa dkim=fail spf=fail dmarcdisp=reject dkimaligned=0 spfaligned=0' >/tmp/rotaudit/1000.1",
                    "echo 'time=150000 from=example.com rua=mailto:dmarc@example.net action=accept mid=bbbb dkim=fail spf=fail dmarcdisp=reject dkimaligned=0 spfaligned=0' >/tmp/rotaudit/150000.2",
                    "echo 'not an event' >/tmp/rotaudit/notatime",
                    "O9REPORT_NOW=200000 /tmp/o9report o9report rotate /tmp/rotaudit 1",
                    "cat /tmp/rotaudit/archive/1970-01/1000.1 >/dev/null && echo ROTATED-OLD",
                    "cat /tmp/rotaudit/150000.2 >/dev/null && echo KEPT-NEW",
                    "cat /tmp/rotaudit/notatime >/dev/null && echo KEPT-UNDATED",
                    "mkdir /tmp/rotreports",
                    "O9REPORT_NOW=200000 /tmp/o9report o9report /tmp/rotaudit /tmp/rotreports 900 200000 example.com dmarc@example.com",
                    "echo rotate-count `{grep -c '<count>2</count>' /tmp/rotreports/example.com-900-200000.xml}",
                    "test ! -e /tmp/rotaudit/1000.1 && echo REMOVED-LIVE",
                    "cp /tmp/rotaudit/archive/1970-01/1000.1 /tmp/rotaudit/1000.1",
                    "mkdir /tmp/rotreports2",
                    "O9REPORT_NOW=200000 /tmp/o9report o9report /tmp/rotaudit /tmp/rotreports2 900 200000 example.com dmarc@example.com",
                    "echo rotate-count2 `{grep -c '<count>2</count>' /tmp/rotreports2/example.com-900-200000.xml}",
                    "O9REPORT_NOW=200000 /tmp/o9report o9report rotate /tmp/rotaudit 1",
                    "test ! -e /tmp/rotaudit/1000.1 && echo DEDUP-ROTATED",
                    "mkdir /tmp/rotroot",
                    "mkdir /tmp/rotroot/audit",
                    "mkdir /tmp/rotroot/audit/archive",
                    "mkdir /tmp/rotroot/audit/archive/1970-01",
                    "echo 'time=1000 action=accept' >/tmp/rotroot/audit/archive/1970-01/1000.1",
                    "echo 'time=150000 action=accept' >/tmp/rotroot/audit/150000.2",
                    "O9MAIL_ROOT=/tmp/rotroot /tmp/o9admin o9admin",
                    "/tmp/o9mail-bin o9mail viewlive /tmp/mailmnt/0/view",
                    "rm /tmp/o9mail-private/alice/dedup/ready",
                    "echo lock >/tmp/mailmnt/0/view/lock",
                    "echo correct-passphrase-123 >/tmp/mailmnt/0/view/unlock",
                    "cat /tmp/mailfs.log",
                    "echo imaps >/tmp/mailmnt/0/view/account/protocol",
                    "echo mail.example.test >/tmp/mailmnt/0/view/account/host",
                    "echo alice@example.test >/tmp/mailmnt/0/view/account/user",
                    "echo INBOX >/tmp/mailmnt/0/view/account/folder",
                    "echo save >/tmp/mailmnt/0/view/account/save",
                    "/tmp/upas-sync sync /tmp/mailmnt/0/view /tmp/fakeupas mail.example.test fixture",
                    "echo POSTREBUILD `{cat /tmp/mailmnt/0/view/inbox/last}",
                    "did=`{cat /tmp/fixture-mid}",
                    "echo $did >/tmp/mailmnt/0/view/inbox/select",
                    "echo Trash >/tmp/mailmnt/0/view/inbox/move",
                    "echo delete >/tmp/mailmnt/0/view/inbox/delete",
                    "/tmp/upas-sync sync /tmp/mailmnt/0/view /tmp/fakeupas mail.example.test fixture",
                    "echo POSTDEL `{cat /tmp/mailmnt/0/view/inbox/last}",
                ):
                    guest(command, 300 if "mk libo9" in command else
                          60 if "upas-sync sync" in command and "/mail/fs" in command else 180)
                transcript = logpath.read_text(errors="replace")
                if "ENROLL READY" not in transcript or "RESPONSE READY" not in transcript:
                    raise AssertionError("enrollment or AppUser proof failed")
                if "binary roundtrip: 7 6d61696c00ff2a" not in transcript:
                    raise AssertionError("Vault did not preserve binary plaintext")
                if "=== o9mail email client verification PASSED ===" not in transcript:
                    raise AssertionError("client headless verification failed")
                if not re.search(r"term% cat /tmp/mailmnt/0/view/quota; echo MAILEND\d+\n"
                                 r"\s*\d+\s+1073741824\s*\n", transcript):
                    raise AssertionError("quota view did not report used and limit")
                if not re.search(r"term% cat /tmp/mailmnt/0/view/inbox/folder; echo MAILEND\d+\n"
                                 r"Archive", transcript):
                    raise AssertionError("Archive move was not reflected")
                if not re.search(r"term% cat /tmp/mailmnt/0/view/inbox/folder; echo MAILEND\d+\n"
                                 r"Inbox", transcript):
                    raise AssertionError("Inbox move was not reflected")
                client = re.search(
                    r"term% /tmp/o9mail-bin o9mail viewlive /tmp/mailmnt/0/view; echo MAILEND\d+\n"
                    r"(.*?)MAILEND\d+", transcript, re.S)
                if client is None:
                    raise AssertionError("live view client did not run")
                ctext = client.group(1)
                if "View mode: /tmp/mailmnt/0/view messages=" not in ctext:
                    raise AssertionError("live view client did not load the mailbox")
                if "Vault status: Vault: Unlocked (" not in ctext or " bytes)" not in ctext:
                    raise AssertionError("live view client did not show the quota")
                if "Switched to Archive folder: notice=Archive:" not in ctext:
                    raise AssertionError("live view client did not render the Archive folder")
                if "=== o9mail email client verification PASSED ===" not in ctext:
                    raise AssertionError("live view client verification failed")
                for line in ("s1=A|nil|nil|nil", "s2=TMPB|nil|nil|nil",
                             "s3=OLDC|nil|nil|nil", "s4=nil|nil|TMPD|nil",
                             "s5=E|nil|nil|nil"):
                    if line not in transcript:
                        raise AssertionError(f"recovery check failed: {line}")
                for line in ("s6=SIXTMP|nil|nil|nil", "s7=SEVEN|nil",
                             "s8=FLATDIFF|SHARDDIFF",
                             "s9=promoted|nil|nil|nil"):
                    if not re.search(r"(?m)^" + re.escape(line) + r"\r?$", transcript):
                        raise AssertionError(f"shard recovery check failed: {line}")
                if "rotated 1 event(s)" not in transcript:
                    raise AssertionError("audit rotation did not move the old event")
                if not re.search(r"(?m)^ROTATED-OLD\r?$", transcript):
                    raise AssertionError("rotated event missing from the archive")
                if not re.search(r"(?m)^KEPT-NEW\r?$", transcript):
                    raise AssertionError("rotation moved a recent event")
                if not re.search(r"(?m)^KEPT-UNDATED\r?$", transcript):
                    raise AssertionError("rotation moved an undated file")
                if not re.search(r"(?m)^rotate-count\s+1\r?$", transcript):
                    raise AssertionError("report did not read live and archived events")
                if not re.search(r"(?m)^REMOVED-LIVE\r?$", transcript):
                    raise AssertionError("rotation left the live event behind")
                if not re.search(r"(?m)^rotate-count2\s+1\r?$", transcript):
                    raise AssertionError("interrupted-removal copy was counted twice")
                if not re.search(r"(?m)^DEDUP-ROTATED\r?$", transcript):
                    raise AssertionError("re-rotation did not remove the duplicate live file")
                if not re.search(r"(?m)^Audit log length=26\r?$", transcript):
                    raise AssertionError("o9admin included the archive directory in the audit log")
                if "=== o9admin verification PASSED ===" not in transcript:
                    raise AssertionError("o9admin verification failed")
                if "state=verified" not in transcript or "principal=alice" not in transcript:
                    raise AssertionError("AppUser principal not verified")
                if not re.search(
                    r"term% cat /tmp/othermnt/0/view/principal.*?permission denied",
                    transcript, re.S | re.I
                ):
                    raise AssertionError("other attach accessed Alice's view")
                statuses = re.findall(
                    r"term% cat /tmp/mailmnt/0/view/status; echo MAILEND\d+\n"
                    r"(locked|unlocked)\n", transcript
                )
                if statuses != ["unlocked", "locked", "locked", "unlocked"]:
                    raise AssertionError(f"unexpected lock transitions: {statuses}")
                if "secret-owl-5937" not in transcript:
                    raise AssertionError("decrypted message unavailable")
                if not re.search(r"[0-9a-f]{32}\.enc", transcript):
                    raise AssertionError("ciphertext message missing")
                if not re.search(r"term% wc -c /tmp/mail-leak.*?\n\s*0\s+/tmp/mail-leak", transcript, re.S):
                    raise AssertionError("plaintext appeared in ciphertext")
                if not re.search(r"term% wc -c /tmp/account-leak.*?\n\s*0\s+/tmp/account-leak", transcript, re.S):
                    raise AssertionError("account settings appeared in ciphertext")
                if "host=mail.example.test" not in transcript:
                    raise AssertionError("encrypted account did not round trip")
                if "stored " not in transcript or "duplicate " not in transcript:
                    raise AssertionError("UPAS import did not deduplicate")
                if not re.search(r"dedup hit mid=[0-9a-f]{32} opens=0 unseals=0", transcript):
                    raise AssertionError("dedup hit did not report zero opens/unseals")
                if not re.search(r"(?m)^CAP-PAGE-OK\r?$", transcript):
                    raise AssertionError("keyset pages did not match index.tab")
                if not re.search(r"(?m)^CAP-PAGE-NEXT 0\r?$", transcript):
                    raise AssertionError("page.next was not empty at the end")
                if not re.search(
                    r"dedup rebuild messages=4 tagged=3 indexed=3 skipped=1 "
                    r"opens=4 unseals=4 ready=1", transcript):
                    raise AssertionError("dedup rebuild counts are wrong")
                if not re.search(r"(?m)^POSTREBUILD duplicate [0-9a-f]{32}\r?$", transcript):
                    raise AssertionError("rebuilt dedup index did not detect the duplicate")
                if not re.search(r"(?m)^POSTDEL stored [0-9a-f]{32}\r?$", transcript):
                    raise AssertionError("delete did not clear the dedup entry")
                if "upas-sync: invalid account or unexpected host" not in transcript:
                    raise AssertionError("UPAS import accepted an unexpected host")
                filecount = re.search(r"(?m)^MSGCOUNT (\d+)\r?$", transcript)
                if filecount is None or filecount.group(1) != "2":
                    raise AssertionError(
                        f"duplicate sync changed message count: "
                        f"{filecount.group(1) if filecount else None}")
                if not re.search(
                    r"term% cat /tmp/mailmnt/0/view/inbox/message; echo MAILEND\d+\n"
                    r"Subject: imported-otter-3741",
                    transcript
                ):
                    raise AssertionError("UPAS fixture was not processed")
                if "live-imaps-finch-7043" not in transcript or "live-imaps-heron-8261" not in transcript:
                    raise AssertionError("live IMAPS messages were not imported")
                live_runs = re.findall(
                    r"term% /tmp/upas-sync sync /tmp/mailmnt/0/view /mail/fs "
                    r"10\.0\.2\.100; echo MAILEND\d+\n(.*?)MAILEND\d+",
                    transcript, re.S
                )
                if len(live_runs) != 2 or "1 stored " not in live_runs[0] or \
                   "2 stored " not in live_runs[0] or "1 duplicate " not in live_runs[1] or \
                   "2 duplicate " not in live_runs[1]:
                    raise AssertionError(f"live IMAPS dedup failed: {live_runs}")
                if imaps.commands.count("login") < 1 or imaps.commands.count("uid") < 2:
                    raise AssertionError(f"UPAS did not fetch live IMAPS bodies: {imaps.commands}")
                if imaps.errors:
                    raise AssertionError(f"IMAPS server errors: {imaps.errors}")
                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if (line.startswith("s6=") or line.startswith("s7=") or
                            line.startswith("s8=") or line.startswith("s9=") or
                            "rotated " in line or "ROTATED-OLD" in line or
                            "KEPT-NEW" in line or "KEPT-UNDATED" in line or
                            "REMOVED-LIVE" in line or "rotate-count" in line or
                            "DEDUP-ROTATED" in line or
                            "Audit log length=26" in line or
                            "=== o9admin verification PASSED ===" in line):
                        print(line)
                print("O9MAIL VM PASS: AppUser, encrypted account, offline and live IMAPS import, dedup")
            except Exception:
                log.flush()
                print(logpath.read_text(errors="replace")[-18000:])
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                imaps.close()


if __name__ == "__main__":
    main()
