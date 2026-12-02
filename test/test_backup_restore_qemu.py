#!/usr/bin/env python3
"""P0.5: an older backup restored over a newer store is reconciled.

`test/test_backup_qemu.py` restores a same-generation copy, which needs no
reconcile.  This test restores an *older* backup over a store that has seen
newer mail and a key rotation, and requires the restore to

  * drop the files the backup manifest does not list (the newer messages),
  * remove counts.tab so mailfs rebuilds the folder counts,
  * remove dedup/ready and the index tables so the vault-keyed dedup index is
    rebuilt at the next unlock,
  * say that the backup's vault material differs and that the old passphrase is
    the one that opens the restored store,
  * leave no ready marker when only the clear step has run.

One disposable 9front boot.  The negative control is the same restore by hand
with `dircp`, which drops nothing and keeps the newer counts: it must show the
documented count/index disagreement, and its unlock must not rebuild the index.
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

OLD_PASS = "correct-passphrase-123"
NEW_PASS = "rotated-passphrase-456"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_backup_restore_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-br-") as temporary:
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

            def guest(command, timeout=180):
                nonlocal serial
                marker = f"P9BR{serial:04d}"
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

            def mailfs_start(name, root, logname):
                guest(f"/tmp/mailfs {name} {root} /tmp/keys-alice.tab "
                      f"</dev/null >/tmp/{logname}.log >[2=1] & "
                      f"echo $apid >/tmp/{name}.pid")
                guest(f"sleep 2; chmod 666 /srv/{name}")
                guest(f"mkdir /tmp/{name}mnt")
                guest(f"mount /srv/{name} /tmp/{name}mnt")

            def mailfs_stop(name):
                guest(f"unmount /tmp/{name}mnt >[2=1]")
                guest(f"kill `{{cat /tmp/{name}.pid}} >[2=1]")
                guest("sleep 1")

            def unlock(name, password):
                guest(f"cid=`{{cat /tmp/{name}mnt/clone}}; echo P9-CID $cid")
                guest(f"echo auth alice >/tmp/{name}mnt/$cid/ctl")
                guest(f"/tmp/mail-respond respond alice $n $e "
                      f"/tmp/{name}mnt/$cid/challenge.tab /tmp/{name}-resp.tab")
                guest(f"cat /tmp/{name}-resp.tab "
                      f">/tmp/{name}mnt/$cid/response.tab")
                guest(f"echo {password} >/tmp/{name}mnt/$cid/view/unlock")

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

                # Store A: three messages, one moved to Archive.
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
                ):
                    guest(command)
                mailfs_start("seed", "/tmp/store", "seed")
                unlock("seed", OLD_PASS)
                for command in (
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
                    "cat /tmp/seedmnt/$cid/view/inbox/counts.tab "
                    ">/tmp/seed.counts",
                    "echo P9-SEEDCOUNTS `{grep '^Inbox ' /tmp/seed.counts} "
                    "`{grep '^Archive ' /tmp/seed.counts}",
                    "echo P9-SEEDFOLDER `{cat "
                    "/tmp/seedmnt/$cid/view/inbox/folder}",
                    "echo $id >/tmp/moved.id",
                ):
                    guest(command)
                mailfs_stop("seed")

                # B1 is the older backup: three messages, Archive move, the
                # vault material and dedup key of that generation.
                guest("/tmp/o9backup-bin o9backup /tmp/store /tmp/bk")
                guest("/tmp/o9backup-bin o9backup -verify /tmp/bk; "
                      "echo P9-B1VERIFY")
                guest("echo P9-B1ENC `{ls /tmp/bk/alice/*/*/ "
                      "| grep -c '\\.enc$'}")
                guest("echo P9-B1META `{ls /tmp/bk/alice/*/*/ "
                      "| grep -c '\\.meta$'}")
                guest("echo P9-B1IDX `{ls /tmp/bk/alice/dedup/*/ "
                      "| grep -c '\\.idx$'}")

                # Advance the live store: rotate the vault key, then add two
                # messages.  The rotation makes the backup's unlock material
                # differ from the live store's, the case a restore must name.
                guest("rm /tmp/store/alice/salt /tmp/store/alice/check.enc "
                      "&& echo P9-ROTATED 0 || echo P9-ROTATED 1")
                mailfs_start("live", "/tmp/store", "live")
                unlock("live", NEW_PASS)
                for i in (4, 5):
                    guest(f"echo 'Subject: p9-newer-{i}' "
                          f">/tmp/livemnt/$cid/view/inbox/append")
                    guest(f"echo newer-{i} >/tmp/livemnt/$cid/view/inbox/source")
                    guest("echo save >/tmp/livemnt/$cid/view/inbox/commit")
                    guest(f"id{i}=`{{awk '{{print $2}}' "
                          f"/tmp/livemnt/$cid/view/inbox/last}}")
                    guest(f"echo P9-ID{i} $id{i}")
                for command in (
                    "cat /tmp/livemnt/$cid/view/inbox/index.tab >/tmp/live.idx",
                    "echo P9-LIVEIDX `{grep -c '^id=' /tmp/live.idx}",
                    "cat /tmp/livemnt/$cid/view/inbox/counts.tab "
                    ">/tmp/live.counts",
                    "echo P9-LIVECOUNTS `{grep '^Inbox ' /tmp/live.counts}",
                    "echo P9-NEWER $id4 $id5",
                    "ls /tmp/store/alice/dedup/ready >[2]/dev/null "
                    "&& echo P9-LIVEREADY 0 || echo P9-LIVEREADY 1",
                ):
                    guest(command)
                mailfs_stop("live")

                # Negative control: the manual dircp restore drops nothing and
                # keeps the newer counts and the stale dedup/ready.
                guest("mkdir /tmp/naive; chmod 700 /tmp/naive")
                guest("dircp /tmp/store /tmp/naive")
                guest("dircp /tmp/bk /tmp/naive")
                guest("ls /tmp/naive/alice/counts.tab >[2]/dev/null "
                      "&& echo P9-NAIVEDIRCP 0 || echo P9-NAIVEDIRCP 1")
                mailfs_start("naive", "/tmp/naive", "naive")
                unlock("naive", OLD_PASS)
                guest("moved=`{cat /tmp/moved.id}; echo $moved "
                      ">/tmp/naivemnt/$cid/view/inbox/select")
                guest("echo P9-NFOLDER `{cat "
                      "/tmp/naivemnt/$cid/view/inbox/folder}")
                guest("cat /tmp/naivemnt/$cid/view/inbox/index.tab >/tmp/n.idx")
                guest("echo P9-NIDX `{grep -c '^id=' /tmp/n.idx}")
                guest("cat /tmp/naivemnt/$cid/view/inbox/counts.tab "
                      ">/tmp/n.counts")
                guest("echo P9-NCOUNTS `{grep '^Inbox ' /tmp/n.counts}")
                guest("ls /tmp/naive/alice/dedup/ready >[2]/dev/null "
                      "&& echo P9-NREADY 0 || echo P9-NREADY 1")
                mailfs_stop("naive")
                guest("echo P9-NAIVELOGBEGIN; cat /tmp/naive.log; "
                      "echo P9-NAIVELOGEND")

                # The clear step alone: this is the state a restore leaves when
                # it stops after step 1.  No ready marker, messages untouched.
                guest("mkdir /tmp/partial; chmod 700 /tmp/partial")
                guest("dircp /tmp/store /tmp/partial")
                guest("/tmp/o9backup-bin o9backup -restore-clear /tmp/partial")
                guest("ls /tmp/partial/alice/dedup/ready >[2]/dev/null "
                      "&& echo P9-PARTREADY 0 || echo P9-PARTREADY 1")
                guest("ls /tmp/partial/alice/counts.tab >[2]/dev/null "
                      "&& echo P9-PARTCOUNT 0 || echo P9-PARTCOUNT 1")
                guest("echo P9-PARTMSG `{ls /tmp/partial/alice/*/*/*.enc "
                      "| wc -l}")

                # The restore this test is about: B1 over the live store.
                guest("/tmp/o9backup-bin o9backup -restore /tmp/bk /tmp/store "
                      "&& echo P9-RESTORE 0 || echo P9-RESTORE 1")
                guest("ls /tmp/store/alice/counts.tab >[2]/dev/null "
                      "&& echo P9-NOCOUNT 0 || echo P9-NOCOUNT 1")
                guest("ls /tmp/store/alice/dedup/ready >[2]/dev/null "
                      "&& echo P9-NOREADY 0 || echo P9-NOREADY 1")
                guest("echo P9-MSGFILES `{ls /tmp/store/alice/*/*/*.enc "
                      "| wc -l}")
                guest("echo P9-GONE4 `{ls /tmp/store/alice/*/*/*.enc "
                      "| grep -c $id4}")
                guest("echo P9-GONE5 `{ls /tmp/store/alice/*/*/*.enc "
                      "| grep -c $id5}")

                mailfs_start("final", "/tmp/store", "final")
                # The rotated passphrase must be refused: the restored store
                # carries the backup's unlock material.
                unlock("final", NEW_PASS)
                guest("cat /tmp/finalmnt/$cid/view/inbox/index.tab >/tmp/f0.idx")
                guest("echo P9-ROTIDX `{grep -c '^id=' /tmp/f0.idx}")
                unlock("final", OLD_PASS)
                guest("sleep 1")
                guest("cat /tmp/finalmnt/$cid/view/inbox/index.tab >/tmp/f.idx")
                guest("echo P9-FIDX `{grep -c '^id=' /tmp/f.idx}")
                guest("cat /tmp/finalmnt/$cid/view/inbox/counts.tab "
                      ">/tmp/f.counts")
                guest("echo P9-FCOUNTS `{grep '^Inbox ' /tmp/f.counts} "
                      "`{grep '^Archive ' /tmp/f.counts}")
                guest("id=`{awk '/^id=/{sub(/^id=/,\"\");print;exit}' "
                      "/tmp/f.idx}; echo $id "
                      ">/tmp/finalmnt/$cid/view/inbox/select")
                guest("cat /tmp/finalmnt/$cid/view/inbox/message >/tmp/f.msg")
                guest("echo P9-FMSG `{grep -c 'Subject: p9-backup-' /tmp/f.msg}")
                guest("moved=`{cat /tmp/moved.id}; echo $moved "
                      ">/tmp/finalmnt/$cid/view/inbox/select")
                guest("echo P9-FFOLDER `{cat "
                      "/tmp/finalmnt/$cid/view/inbox/folder}")
                guest("echo '0 10' >/tmp/finalmnt/$cid/view/inbox/page.ctl")
                guest("cat /tmp/finalmnt/$cid/view/inbox/page.tab >/tmp/f.page")
                guest("echo P9-PAGEBEGIN; sed -n '/folder=/p;"
                      "/subject=/p' /tmp/f.page; echo P9-PAGEEND")
                guest("echo P9-NIDXGONE `{grep -c $id4 /tmp/f.idx}")
                guest("echo P9-NOTEBEGIN; cat /tmp/store/RESTORE; "
                      "echo P9-NOTEEND")
                mailfs_stop("final")

                # The backup is untouched by the restore.
                guest("/tmp/o9backup-bin o9backup -verify /tmp/bk; "
                      "echo P9-B1VERIFY2")
                guest("echo P9-FINALLOGBEGIN; cat /tmp/final.log; "
                      "echo P9-FINALLOGEND")
                transcript = logpath.read_text(errors="replace")

                def has_line(text):
                    return re.search(r"(?m)^" + re.escape(text) + r"\r?$",
                                     transcript) is not None

                def section(begin, end):
                    # The console echoes the command line too, so match whole
                    # marker lines and take the last one (the output).
                    starts = [m.end() for m in re.finditer(
                        r"(?m)^" + re.escape(begin) + r"\r?\n", transcript)]
                    finish = [m.start() for m in re.finditer(
                        r"(?m)^" + re.escape(end) + r"\r?$", transcript)]
                    if not starts or not finish:
                        return ""
                    after = [f for f in finish if f > starts[-1]]
                    if not after:
                        return ""
                    return transcript[starts[-1]:after[0]]

                failures = []
                if not has_line("P9-SEEDED 3"):
                    failures.append("the seed store did not get three messages")
                if not has_line("P9-SEEDCOUNTS Inbox 2 2 Archive 1 1"):
                    failures.append("the seed store did not get the Archive move")
                if len(re.findall(r"(?m)^o9backup: verify checked=\d+ bad=0\r?$",
                                  transcript)) != 2:
                    failures.append(
                        "B1 did not verify both before and after the restore")
                if not has_line("P9-LIVEIDX 5"):
                    failures.append("the live store did not reach five messages")
                if not has_line("P9-ROTATED 0"):
                    failures.append("could not remove the live vault material")

                # Negative control: five messages on disk, counts from B1.
                if not has_line("P9-NIDX 5"):
                    failures.append(
                        "the dircp restore dropped the newer messages too")
                if not has_line("P9-NCOUNTS Inbox 2 2"):
                    failures.append(
                        "the dircp restore did not keep the backup's counts")
                if not has_line("P9-NREADY 0"):
                    failures.append(
                        "the dircp restore did not keep dedup/ready")
                naivelog = section("P9-NAIVELOGBEGIN", "P9-NAIVELOGEND")
                if "mailfs: dedup rebuild" in naivelog:
                    failures.append(
                        "the dircp restore rebuilt an index it still certified")
                if not has_line("P9-RESTORE 0"):
                    failures.append("the restore did not run")

                # A restore stopped after the clear step leaves no marker.
                if not has_line("P9-PARTREADY 1"):
                    failures.append(
                        "restore-clear left dedup/ready in place")
                if not has_line("P9-PARTCOUNT 1"):
                    failures.append(
                        "restore-clear left counts.tab in place")
                if not has_line("P9-PARTMSG 5"):
                    failures.append(
                        "restore-clear touched the messages it should not")

                restore = re.search(
                    r"(?m)^o9backup: restore files=(\d+) dropped=(\d+) "
                    r"dirs=(\d+) bad=(\d+)\r?$", transcript)
                if restore is None:
                    failures.append("the restore did not report a summary")
                else:
                    if restore.group(4) != "0":
                        failures.append(
                            "the restore did not reproduce the backup")
                    if int(restore.group(2)) < 4:
                        failures.append(
                            "the restore dropped fewer than the two newer "
                            "messages and their sidecars")
                if re.search(r"(?m)^o9backup: restore vault alice differs",
                             transcript) is None:
                    failures.append(
                        "the restore did not name the rotated vault material")
                if not has_line("P9-NOCOUNT 1"):
                    failures.append("the restore left counts.tab in place")
                if not has_line("P9-NOREADY 1"):
                    failures.append("the restore left dedup/ready in place")
                if not has_line("P9-MSGFILES 3"):
                    failures.append(
                        "the restored store does not hold exactly three "
                        "message files")
                if not has_line("P9-GONE4 0") or not has_line("P9-GONE5 0"):
                    failures.append(
                        "a message only in the newer store survived")

                # Unlock: the rotated key is refused, the old one rebuilds.
                if not has_line("P9-ROTIDX 0"):
                    failures.append(
                        "the rotated passphrase opened the restored store")
                if not has_line("P9-FIDX 3"):
                    failures.append(
                        "the restored store does not list three messages")
                if not has_line("P9-FCOUNTS Inbox 2 2 Archive 1 1"):
                    failures.append(
                        "the restored store's counts do not match its index")
                if not has_line("P9-FMSG 1"):
                    failures.append("a restored message did not read back")
                if not has_line("P9-NIDXGONE 0"):
                    failures.append(
                        "the restored index still names a newer message")
                finallog = section("P9-FINALLOGBEGIN", "P9-FINALLOGEND")
                if re.search(r"(?m)^mailfs: dedup rebuild messages=3 .*"
                             r"ready=1\r?$", finallog) is None:
                    failures.append(
                        "the unlock did not rebuild the dedup index")
                note = section("P9-NOTEBEGIN", "P9-NOTEEND")
                if "vault alice" not in note:
                    failures.append("the RESTORE note did not record the vault")
                if failures:
                    raise AssertionError("; ".join(failures))
                for line in transcript.splitlines():
                    if line.startswith("term% "):
                        continue
                    if line.startswith("P9-") or line.startswith("o9backup:"):
                        print(line)
                print("O9MAIL P0.5 restore PASS: an older backup restored over "
                      "a newer store drops the newer files, rebuilds counts and "
                      "dedup at unlock, names the old vault, and reads back")
            except Exception:
                log.flush()
                scratch = PROJECT / ".scratch"
                scratch.mkdir(exist_ok=True)
                (scratch / "backup-restore-last.log").write_text(
                    logpath.read_text(errors="replace"))
                print(logpath.read_text(errors="replace")[-16000:])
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
