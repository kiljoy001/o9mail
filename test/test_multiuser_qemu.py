#!/usr/bin/env python3
"""Multiuser deployment test: one factotum and one mailfs per user.

Boots a disposable 9front image, delivers one message to each user alone and
one to both in a single SMTP transaction, then starts Alice's and Bob's
mailfs processes against separate factotums.  Each user must read only their
own sealed copies; the other user's service must refuse authentication and
the other user's password must not unlock the vault.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_multiuser_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-multi-") as temporary:
        work = Path(temporary)
        for name in ("mailfs", "enroll", "respond", "smtpd", "smtpout", "test_seal2"):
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
        for name in ("mailfs.c", "enroll.c", "respond.c", "smtpd.c", "smtpout.c",
                     "test_seal2.c"):
            subprocess.run(["mcopy", "-i", fat, str(work / name),
                            f"::o9mail/{name}"], check=True)
        for name in runtime:
            subprocess.run(["mcopy", "-i", fat, str(O9 / name),
                            f"::o9mail/{name}"], check=True)
        for path in (O9 / "libtab").glob("*.[ch]"):
            subprocess.run(["mcopy", "-i", fat, str(path),
                            f"::o9mlib/{path.name}"], check=True)

        qemu = ["qemu-system-x86_64", "-m", "1024", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-no-reboot",
                "-netdev", "user,id=n0", "-device", "e1000,netdev=n0",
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
                marker = f"MULTI{serial:04d}"
                serial += 1
                proc.stdin.write((command + "; echo " + marker + "\n").encode())
                proc.stdin.flush()
                if console.expect([marker + "\r\nterm% ", marker + "\nterm% "],
                                  timeout) is None:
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
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/smtpd.6 /tmp/o9mail/smtpd.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/smtpout.6 /tmp/o9mail/smtpout.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/test_seal2.6 /tmp/o9mail/test_seal2.c",
                    "6l -o /tmp/mailfs /tmp/o9mail/mailfs.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-enroll /tmp/o9mail/enroll.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-respond /tmp/o9mail/respond.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-smtpd /tmp/o9mail/smtpd.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-smtpout /tmp/o9mail/smtpout.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/seal2 /tmp/o9mail/test_seal2.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "mkdir /tmp/multiuser", "chmod 700 /tmp/multiuser",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail appuser=alice hash=sha256' >/tmp/multi-alice.key",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail appuser=bob hash=sha256' >/tmp/multi-bob.key",
                    "cat /tmp/multi-alice.key >/mnt/factotum/ctl",
                    "n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);print $i}}' /tmp/multi-alice.key}",
                    "e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);print $i}}' /tmp/multi-alice.key}",
                    "bn=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);print $i}}' /tmp/multi-bob.key}",
                    "be=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);print $i}}' /tmp/multi-bob.key}",
                    "/tmp/mail-enroll enroll /tmp/keys-all.tab alice $n $e",
                    "/tmp/mail-enroll enroll /tmp/keys-all.tab bob $bn $be",
                    "/tmp/mail-enroll enroll /tmp/keys-alice.tab alice $n $e",
                    "/tmp/mail-enroll enroll /tmp/keys-bob.tab bob $bn $be",
                    "cat /tmp/keys-all.tab",
                    "mkdir /mnt/factotum-bob",
                    "rc -c 'rfork n; auth/factotum -s factotum-bob &'",
                    "sleep 1",
                    "mount -c /srv/factotum-bob /mnt/factotum-bob",
                    "ls /mnt/factotum-bob/factotum",
                    "cat /tmp/multi-bob.key >/mnt/factotum-bob/factotum/ctl",
                    "ip/ipconfig ether /net/ether0 10.0.2.15 255.255.255.0 10.0.2.2",
                    "echo 'From: sender@cirno' >/tmp/bob-only.eml",
                    "echo 'To: bob@cirno' >>/tmp/bob-only.eml",
                    "echo 'Subject: bob-only' >>/tmp/bob-only.eml",
                    "echo '' >>/tmp/bob-only.eml",
                    "echo 'bob body' >>/tmp/bob-only.eml",
                    "echo 'From: sender@cirno' >/tmp/alice-only.eml",
                    "echo 'To: alice@cirno' >>/tmp/alice-only.eml",
                    "echo 'Subject: alice-only' >>/tmp/alice-only.eml",
                    "echo '' >>/tmp/alice-only.eml",
                    "echo 'alice body' >>/tmp/alice-only.eml",
                    "echo 'From: sender@cirno' >/tmp/both.eml",
                    "echo 'To: alice@cirno, bob@cirno' >>/tmp/both.eml",
                    "echo 'Subject: both-users' >>/tmp/both.eml",
                    "echo '' >>/tmp/both.eml",
                    "echo 'shared body' >>/tmp/both.eml",
                    "/tmp/mail-smtpd smtpd tcp!*!2559 cirno /tmp/keys-all.tab /tmp/multiuser /tmp/multiuser/spool >/tmp/multi-smtpd.log >[2=1] &",
                    "sleep 3",
                    "/tmp/mail-smtpout smtpout -s 10.0.2.15 -p 2559 -d cirno sender@cirno bob@cirno /tmp/bob-only.eml",
                    "/tmp/mail-smtpout smtpout -s 10.0.2.15 -p 2559 -d cirno sender@cirno alice@cirno /tmp/alice-only.eml",
                    "/tmp/mail-smtpout smtpout -s 10.0.2.15 -p 2559 -d cirno sender@cirno alice@cirno,bob@cirno /tmp/both.eml",
                    "sleep 1",
                    "for(d in /net/tcp/[0-9]*) { if(test -e $d/local) { st=`{cat $d/status}; if(~ $st(1) Listen) { l=`{cat $d/local}; if(~ $l *!2559) { echo hangup >$d/ctl } } } }",
                    "cat /tmp/multi-smtpd.log",
                    "ls /tmp/multiuser/spool >[2=1]",
                    "ls /tmp/multiuser/alice/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc >/tmp/alice-files",
                    "ls /tmp/multiuser/bob/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc >/tmp/bob-files",
                    "wc -l /tmp/alice-files /tmp/bob-files",
                    "afile=`{ls /tmp/multiuser/alice/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc | sed -n '1p'}",
                    "bfile=`{ls /tmp/multiuser/bob/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc | sed -n '1p'}",
                    "echo afile $afile bfile $bfile",
                    "/tmp/seal2 testseal2 alice $afile",
                    "rc -c 'rfork n; bind /mnt/factotum-bob/factotum /mnt/factotum; /tmp/seal2 testseal2 bob $bfile'",
                    "/tmp/mailfs alicefs /tmp/multiuser /tmp/keys-alice.tab </dev/null >/tmp/alicefs.log >[2=1] &",
                    "sleep 1", "cat /tmp/alicefs.log", "chmod 666 /srv/alicefs",
                    "rc -c 'rfork n; bind /mnt/factotum-bob/factotum /mnt/factotum; /tmp/mailfs bobfs /tmp/multiuser /tmp/keys-bob.tab </dev/null >/tmp/bobfs.log >[2=1] &'",
                    "sleep 2", "cat /tmp/bobfs.log", "chmod 666 /srv/bobfs",
                    "mkdir /tmp/amnt", "mkdir /tmp/bmnt",
                    "mount /srv/alicefs /tmp/amnt",
                    "mount /srv/bobfs /tmp/bmnt",
                    "cat /tmp/amnt/clone", "cat /tmp/bmnt/clone",
                    "echo auth alice >/tmp/amnt/0/ctl",
                    "/tmp/mail-respond respond alice $n $e /tmp/amnt/0/challenge.tab /tmp/multi-aresp.tab",
                    "cat /tmp/multi-aresp.tab >/tmp/amnt/0/response.tab",
                    "echo auth bob >/tmp/bmnt/0/ctl",
                    "rc -c 'rfork n; bind /mnt/factotum-bob/factotum /mnt/factotum; /tmp/mail-respond respond bob $bn $be /tmp/bmnt/0/challenge.tab /tmp/multi-bresp.tab'",
                    "cat /tmp/multi-bresp.tab >/tmp/bmnt/0/response.tab",
                    "cat /tmp/amnt/0/status.tab", "cat /tmp/bmnt/0/status.tab",
                    "cat /tmp/amnt/0/view/principal", "cat /tmp/bmnt/0/view/principal",
                    "echo alice-passphrase-123 >/tmp/amnt/0/view/unlock",
                    "echo bob-passphrase-456 >/tmp/bmnt/0/view/unlock",
                    "cat /tmp/amnt/0/view/status", "cat /tmp/bmnt/0/view/status",
                    "cat /tmp/amnt/0/view/inbox/index.tab >/tmp/a-index.tab",
                    "cat /tmp/bmnt/0/view/inbox/index.tab >/tmp/b-index.tab",
                    "cat /tmp/a-index.tab", "cat /tmp/b-index.tab",
                    "for(id in `{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/a-index.tab}) { echo $id >/tmp/amnt/0/view/inbox/select; cat /tmp/amnt/0/view/inbox/message }",
                    "for(id in `{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/b-index.tab}) { echo $id >/tmp/bmnt/0/view/inbox/select; cat /tmp/bmnt/0/view/inbox/message }",
                    "ls -ld /tmp/multiuser/alice /tmp/multiuser/bob",
                    "amid=`{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/a-index.tab | sed -n '1p'}",
                    "bmid=`{awk '/^id=/{sub(/^id=/,\"\");print}' /tmp/b-index.tab | sed -n '1p'}",
                    "echo cross-alice-index `{grep -c $bmid /tmp/a-index.tab}",
                    "echo cross-bob-index `{grep -c $amid /tmp/b-index.tab}",
                    "echo $bmid >/tmp/amnt/0/view/inbox/select",
                    "cat /tmp/amnt/0/view/inbox/message >[2=1]",
                    "bab=`{echo $bmid | awk '{print substr($0,1,2)}'}",
                    "bcd=`{echo $bmid | awk '{print substr($0,3,2)}'}",
                    "ls /tmp/multiuser/alice/$bab/$bcd/$bmid^.enc >[2=1]",
                    "cat /tmp/amnt/clone",
                    "echo auth bob >/tmp/amnt/1/ctl",
                    "cat /tmp/amnt/1/status.tab",
                    "cat /tmp/bmnt/clone",
                    "echo auth alice >/tmp/bmnt/1/ctl",
                    "cat /tmp/bmnt/1/status.tab",
                    "echo lock >/tmp/amnt/0/view/lock",
                    "cat /tmp/amnt/0/view/status",
                    "echo bob-passphrase-456 >/tmp/amnt/0/view/unlock >[2=1]",
                    "cat /tmp/amnt/0/view/status",
                    "echo alice-passphrase-123 >/tmp/amnt/0/view/unlock",
                    "cat /tmp/amnt/0/view/status",
                    "cat /tmp/bmnt/0/view/status",
                    "for(f in /tmp/multiuser/alice/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc) { echo alice-vault `{grep -c O9VAULT3 $f} }",
                    "for(f in /tmp/multiuser/bob/[0-9a-f][0-9a-f]/[0-9a-f][0-9a-f]/*.enc) { echo bob-vault `{grep -c O9VAULT3 $f} }",
                    "cat /tmp/alicefs.log", "cat /tmp/bobfs.log",
                    "cat /tmp/multi-smtpd.log",
                ):
                    guest(command, 300 if "mk libo9" in command else
                          120 if "mail-smtpd" in command or "mailfs alicefs" in command else 180)
                log.flush()
                transcript = logpath.read_text(errors="replace")
                files = re.search(
                    r"term% wc -l /tmp/alice-files /tmp/bob-files; echo MULTI\d+\n"
                    r"(.+?)\nMULTI\d+\n", transcript, re.S)
                if files is None:
                    raise AssertionError("sealed file counts unavailable")
                counts = re.findall(r"\b(\d+)\s+/tmp/(?:alice|bob)-files", files.group(1))
                if counts != ["2", "2"]:
                    raise AssertionError(f"unexpected sealed file counts: {counts}")
                if transcript.count("state=verified") < 2:
                    raise AssertionError("both per-user mailfs sessions were not verified")
                if "principal=alice" not in transcript or "principal=bob" not in transcript:
                    raise AssertionError("mailfs principals were not isolated")
                if transcript.count("state=denied") < 2:
                    raise AssertionError("cross-principal authentication was not denied")
                if len(re.findall(r"(?m)^Subject: bob-only\r?$", transcript)) != 1:
                    raise AssertionError("bob-only message was not readable by bob exactly once")
                if len(re.findall(r"(?m)^Subject: alice-only\r?$", transcript)) != 1:
                    raise AssertionError("alice-only message was not readable by alice exactly once")
                if len(re.findall(r"(?m)^Subject: both-users\r?$", transcript)) != 2:
                    raise AssertionError("shared message was not readable by both users")
                if not re.search(r"(?m)^cross-alice-index 0\r?$", transcript):
                    raise AssertionError("alice's index exposed bob's message")
                if not re.search(r"(?m)^cross-bob-index 0\r?$", transcript):
                    raise AssertionError("bob's index exposed alice's message")
                if transcript.count("OK len=") < 2:
                    raise AssertionError("per-user sealed messages did not unseal")
                if transcript.count("alice-vault 1") < 2 or transcript.count("bob-vault 1") < 2:
                    raise AssertionError("per-user mailfs did not convert both sealed sets")
                if not re.search(r"term% cat /tmp/amnt/0/view/status; echo MULTI\d+\n"
                                 r"locked\n.*?term% cat /tmp/amnt/0/view/status; echo MULTI\d+\n"
                                 r"unlocked", transcript, re.S):
                    raise AssertionError("cross password changed Alice's vault state")
                if not re.search(r"term% cat /tmp/bmnt/0/view/status; echo MULTI\d+\n"
                                 r"unlocked", transcript):
                    raise AssertionError("Bob's vault was not independent")
                print("O9MAIL MULTIUSER PASS: per-user factotums, sealed delivery, cross-user denial")
            except Exception:
                log.flush()
                print(logpath.read_text(errors="replace")[-22000:])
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
