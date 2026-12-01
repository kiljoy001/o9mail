#!/usr/bin/env python3
"""P0.5: a backup verifies, and a restored copy is a store mailfs serves.

One disposable 9front boot.  It seeds a small mailbox (three messages in Inbox,
one moved to Archive), backs it up with o9backup, and requires
`o9backup -verify <dest>` to accept the copy and then to fail, naming the file,
after one byte of it is changed.  A clean backup is then restored by copying
its tree into a second root; mailfs runs on that root and the test unlocks it
and compares the index count, the folder counts and one message body with the
source.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
O9 = Path(os.environ.get("O9_ROOT", PROJECT.parent / "o9c-build-latest")).resolve()
HALATHA = Path(os.environ.get("HALATHA_ROOT", PROJECT.parent / "halatha")).resolve()
BUILDER = HALATHA / "extras/9front/kernel/build-kernel.py"

PROGRAMS = ("mailfs", "enroll", "respond", "o9backup")
LIBS = ("/tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a "
        "/amd64/lib/libmp.a /amd64/lib/libsec.a")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_backup_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-bk-") as temporary:
        work = Path(temporary)
        for name in PROGRAMS:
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
        for name in PROGRAMS:
            subprocess.run(["mcopy", "-i", fat, str(work / f"{name}.c"),
                            f"::o9mail/{name}.c"], check=True)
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

            def guest(command, timeout=120):
                nonlocal serial
                marker = f"P9BK{serial:04d}"
                serial += 1
                data = (command + "; echo " + marker + "\n").encode()
                for line in data.splitlines(keepends=True):
                    for off in range(0, len(line), 8):
                        proc.stdin.write(line[off:off + 8])
                        proc.stdin.flush()
                        time.sleep(0.008)
                    if line.endswith(b"\n"):
                        time.sleep(0.05)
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
                    "9fs 9fat", "ramfs",
                    "mkdir /tmp/o9mail", "mkdir /tmp/o9mail/libtab",
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cd /tmp/o9mail; mk libo9.a",
                    *(f"6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail "
                      f"-o /tmp/o9mail/{name}.6 /tmp/o9mail/{name}.c"
                      for name in PROGRAMS),
                    f"6l -o /tmp/mailfs /tmp/o9mail/mailfs.6 {LIBS}",
                    f"6l -o /tmp/mail-enroll /tmp/o9mail/enroll.6 {LIBS}",
                    f"6l -o /tmp/mail-respond /tmp/o9mail/respond.6 {LIBS}",
                    f"6l -o /tmp/o9backup-bin /tmp/o9mail/o9backup.6 {LIBS}",
                ):
                    guest(command, timeout=240)

                # Seed: three in Inbox, one moved to Archive.
                for command in (
                    "mkdir /tmp/store", "chmod 700 /tmp/store",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail "
                    "appuser=alice hash=sha256' >/tmp/alice.key",
                    "cat /tmp/alice.key >/mnt/factotum/ctl",
                    "n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);"
                    "print $i}}' /tmp/alice.key}",
                    "e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);"
                    "print $i}}' /tmp/alice.key}",
                    "/tmp/mail-enroll enroll /tmp/keys-alice.tab alice $n $e",
                    "/tmp/mailfs seed /tmp/store /tmp/keys-alice.tab </dev/null "
                    ">/tmp/seed.log >[2=1] & echo $apid >/tmp/seed.pid",
                    "sleep 2; chmod 666 /srv/seed",
                    "mkdir /tmp/seedmnt",
                    "mount /srv/seed /tmp/seedmnt",
                    "cid=0; cid=`{cat /tmp/seedmnt/clone}; echo P9-SEEDCID $cid",
                    "echo auth alice >/tmp/seedmnt/$cid/ctl",
                    "/tmp/mail-respond respond alice $n $e "
                    "/tmp/seedmnt/$cid/challenge.tab /tmp/seed-resp.tab",
                    "cat /tmp/seed-resp.tab >/tmp/seedmnt/$cid/response.tab",
                    "echo correct-passphrase-123 >/tmp/seedmnt/$cid/view/unlock",
                    "for(i in 1 2 3) { "
                    "echo 'Subject: p9-backup-'^$i "
                    ">/tmp/seedmnt/$cid/view/inbox/append; "
                    "echo body-$i >/tmp/seedmnt/$cid/view/inbox/source; "
                    "echo save >/tmp/seedmnt/$cid/view/inbox/commit }",
                    "cat /tmp/seedmnt/$cid/view/inbox/index.tab >/tmp/seed.idx",
                    "echo P9-SEEDED `{grep -c '^id=' /tmp/seed.idx}",
                    "id=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' /tmp/seed.idx}; "
                    "echo $id >/tmp/seedmnt/$cid/view/inbox/select",
                    "echo Archive >/tmp/seedmnt/$cid/view/inbox/move",
                    "cat /tmp/seedmnt/$cid/view/inbox/index.tab "
                    ">/tmp/seed-after.idx",
                    "echo P9-SEEDIDX2 `{grep -c '^id=' /tmp/seed-after.idx}",
                    "cat /tmp/seedmnt/$cid/view/inbox/counts.tab "
                    ">/tmp/seed.counts",
                    "echo P9-SEEDCOUNTS `{grep '^Inbox ' /tmp/seed.counts} "
                    "`{grep '^Archive ' /tmp/seed.counts}",
                    "unmount /tmp/seedmnt",
                    "kill `{cat /tmp/seed.pid} >[2=1]",
                    "sleep 1",
                ):
                    guest(command)

                # Back up and verify the clean copy.
                guest("/tmp/o9backup-bin o9backup /tmp/store /tmp/bk")
                guest("/tmp/o9backup-bin o9backup -verify /tmp/bk; "
                      "echo P9-VERIFY0")
                # Corrupt one file in the backup: verify must name it.
                guest("f=`{ls /tmp/bk/alice/[0-9a-f][0-9a-f]/"
                      "[0-9a-f][0-9a-f]/*.enc | sed -n '1p'}; "
                      "echo X >>$f; echo P9-CORRUPT $f")
                guest("/tmp/o9backup-bin o9backup -verify /tmp/bk; "
                      "echo P9-VERIFY1")

                # A clean backup, restored by copying the tree.
                guest("/tmp/o9backup-bin o9backup /tmp/store /tmp/bk2")
                guest("mkdir /tmp/restore; chmod 700 /tmp/restore")
                guest("dircp /tmp/bk2 /tmp/restore")
                guest("ls /tmp/restore")
                guest("/tmp/mailfs restored /tmp/restore /tmp/keys-alice.tab "
                      "</dev/null >/tmp/restored.log >[2=1] & "
                      "echo $apid >/tmp/restored.pid")
                guest("sleep 2; chmod 666 /srv/restored")
                guest("mkdir /tmp/rmnt")
                guest("mount /srv/restored /tmp/rmnt; echo P9-RMOUNT $status")
                guest("rc=0; rc=`{cat /tmp/rmnt/clone}; echo P9-RCID $rc")
                guest("echo auth alice >/tmp/rmnt/$rc/ctl")
                guest("/tmp/mail-respond respond alice $n $e "
                      "/tmp/rmnt/$rc/challenge.tab /tmp/restored-resp.tab")
                guest("cat /tmp/restored-resp.tab "
                      ">/tmp/rmnt/$rc/response.tab")
                guest("echo correct-passphrase-123 >/tmp/rmnt/$rc/view/unlock")
                guest("cat /tmp/rmnt/$rc/view/inbox/counts.tab >/tmp/r.counts")
                guest("sleep 1")
                guest("cat /tmp/rmnt/$rc/view/inbox/index.tab >/tmp/r.idx")
                guest("echo P9-RIDX `{grep -c '^id=' /tmp/r.idx}")
                guest("echo P9-RCOUNTS `{grep '^Inbox ' /tmp/r.counts} "
                      "`{grep '^Archive ' /tmp/r.counts}")
                guest("id=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' /tmp/r.idx}; "
                      "echo $id >/tmp/rmnt/$rc/view/inbox/select")
                guest("cat /tmp/rmnt/$rc/view/inbox/message >/tmp/r.msg")
                guest("echo P9-RMSG `{grep -c 'Subject: p9-backup-' /tmp/r.msg}")
                guest("cat /tmp/restored.log")
                guest("unmount /tmp/rmnt >[2=1]")
                guest("kill `{cat /tmp/restored.pid} >[2=1]")
                transcript = logpath.read_text(errors="replace")

                def has_line(text):
                    return re.search(r"(?m)^" + re.escape(text) + r"\r?$",
                                     transcript) is not None

                failures = []
                if not has_line("P9-SEEDED 3"):
                    failures.append("the seed store did not get three messages")
                if not has_line("P9-SEEDCOUNTS Inbox 2 2 Archive 1 1"):
                    failures.append("the seed store did not get the Archive move")
                if not has_line("P9-VERIFY0"):
                    failures.append("the verify run did not finish")
                verify = re.findall(
                    r"(?m)^o9backup: verify checked=(\d+) bad=(\d+)\r?$",
                    transcript)
                if len(verify) != 2:
                    failures.append(
                        "expected two verify summaries, saw %d" % len(verify))
                elif verify[0][1] != "0":
                    failures.append("a clean backup did not verify")
                elif verify[1][1] != "1":
                    failures.append(
                        "a backup with a changed byte still verified")
                if re.search(r"(?m)^P9-CORRUPT \S+\r?$", transcript) is None:
                    failures.append("the test could not corrupt a backup file")
                if not has_line("P9-VERIFY1"):
                    failures.append("a corrupted backup did not fail to verify")
                named = re.search(r"(?m)^o9backup: verify failed (\S+) ",
                                  transcript)
                if named is None:
                    failures.append("verify did not name the corrupted file")
                elif ".enc" not in named.group(1):
                    failures.append(
                        "verify named something other than the corrupted file")
                srcidx = re.search(r"(?m)^P9-SEEDIDX2 (\d+)\r?$", transcript)
                ridx = re.search(r"(?m)^P9-RIDX (\d+)\r?$", transcript)
                if srcidx is None or ridx is None:
                    failures.append("could not compare the message indexes")
                elif srcidx.group(1) != ridx.group(1):
                    failures.append(
                        "the restored store lists %s messages, the source %s"
                        % (ridx.group(1), srcidx.group(1)))
                if not has_line("P9-RCOUNTS Inbox 2 2 Archive 1 1"):
                    failures.append("the restored store lost the folder counts")
                if not has_line("P9-RMSG 1"):
                    failures.append("the restored message body did not match")
                if failures:
                    raise AssertionError("; ".join(failures))
                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if line.startswith("P9-") or line.startswith("o9backup:"):
                        print(line)
                print("O9MAIL P0.5 PASS: backup verifies, a changed file is "
                      "named, and the restored store serves the mailbox")
            except Exception:
                log.flush()
                scratch = PROJECT / ".scratch"
                scratch.mkdir(exist_ok=True)
                (scratch / "backup-last.log").write_text(
                    logpath.read_text(errors="replace"))
                print(logpath.read_text(errors="replace")[-14000:])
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
