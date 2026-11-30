#!/usr/bin/env python3
"""In-VM scale benchmark at 1k, 10k, and 50k messages.

One disposable 9front boot.  A C seeder creates valid sharded Vault messages
and the matching dedup buckets; a C benchmark then measures quota, keyset
paging, select+read, zero-unseal dedup, and delivery with nsec() inside the
VM.  At 50k it also walks every page and reads index.tab once.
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


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_scale_qemu.py /path/to/9front.img")
    spec = importlib.util.spec_from_file_location("builder", BUILDER)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    with tempfile.TemporaryDirectory(prefix="o9mail-scale-") as temporary:
        work = Path(temporary)
        for name in ("mailfs", "enroll", "respond"):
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
        for name in ("mailfs.c", "enroll.c", "respond.c"):
            subprocess.run(["mcopy", "-i", fat, str(work / name),
                            f"::o9mail/{name}"], check=True)
        subprocess.run(["mcopy", "-i", fat, str(PROJECT / "test/scale_seed.c"),
                        "::o9mail/scale_seed.c"], check=True)
        for name in runtime:
            subprocess.run(["mcopy", "-i", fat, str(O9 / name),
                            f"::o9mail/{name}"], check=True)
        for path in (O9 / "libtab").glob("*.[ch]"):
            subprocess.run(["mcopy", "-i", fat, str(path),
                            f"::o9mlib/{path.name}"], check=True)

        mem = os.environ.get("O9MAIL_SCALE_MEM", "1024")
        qemu = ["qemu-system-x86_64", "-m", mem, "-display", "none",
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

            def guest(command, timeout=300):
                nonlocal serial
                marker = f"SCALE{serial:05d}"
                serial += 1
                data = (command + "; echo " + marker + "\n").encode()
                for off in range(0, len(data), 16):
                    proc.stdin.write(data[off:off + 16])
                    proc.stdin.flush()
                    time.sleep(0.005)
                if console.expect([marker + "\r\nterm% ", marker + "\nterm% "],
                                  timeout) is None:
                    raise RuntimeError(f"guest command timed out: {command}")

            def timed(command, timeout=300):
                start = time.time()
                guest(command, timeout)
                return (time.time() - start) * 1000.0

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
                    "9fs 9fat", "ramfs", "mkdir /tmp/o9mail",
                    "mkdir /tmp/o9mail/libtab",
                    "cp /n/9fat/o9mail/* /tmp/o9mail",
                    "cp /n/9fat/o9mlib/* /tmp/o9mail/libtab",
                    "cd /tmp/o9mail; mk libo9.a",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/mailfs.6 /tmp/o9mail/mailfs.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/enroll.6 /tmp/o9mail/enroll.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/respond.6 /tmp/o9mail/respond.c",
                    "6c -FV -DO9_HAVE_SRVRELEASE -I/tmp/o9mail -o /tmp/o9mail/scale_seed.6 /tmp/o9mail/scale_seed.c",
                    "6l -o /tmp/mailfs /tmp/o9mail/mailfs.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-enroll /tmp/o9mail/enroll.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/mail-respond /tmp/o9mail/respond.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "6l -o /tmp/scale-seed /tmp/o9mail/scale_seed.6 /tmp/o9mail/libo9.a /amd64/lib/libndb.a /amd64/lib/libauth.a /amd64/lib/libmp.a /amd64/lib/libsec.a",
                    "mkdir /tmp/scalestore", "chmod 700 /tmp/scalestore",
                    "auth/rsagen -b 2048 -t 'service=appuser app=o9mail hash=sha256' >/tmp/scale-alice.key",
                    "cat /tmp/scale-alice.key >/mnt/factotum/ctl",
                    "n=`{awk '{for(i=1;i<=NF;i++)if($i~/^n=/){sub(/^n=/,\"\",$i);print $i}}' /tmp/scale-alice.key}",
                    "e=`{awk '{for(i=1;i<=NF;i++)if($i~/^ek=/){sub(/^ek=/,\"\",$i);print $i}}' /tmp/scale-alice.key}",
                    "/tmp/mail-enroll enroll /tmp/scale-keys.tab alice $n $e",
                ):
                    guest(command, 900 if "mk libo9" in command else 300)

                if os.environ.get("O9MAIL_SCALE_1M") == "1" and \
                   os.environ.get("O9MAIL_SCALE_BIND", "1") == "1":
                    guest("mkdir /usr/glenda/scalestore")
                    guest("chmod 700 /usr/glenda/scalestore")
                    guest("bind -c /usr/glenda/scalestore /tmp/scalestore")

                seed_ms = timed("/tmp/scale-seed init /tmp/scalestore alice "
                                "correct-passphrase-123 1000 /tmp/scale-dedup.hex "
                                "/tmp/scale-samples", 1800)
                print(f"scale-init-ms {seed_ms:.0f}")

                unlock_times = {}

                def start_and_unlock(stage):
                    logname = f"/tmp/scale-mailfs-{stage}.log"
                    guest("/tmp/mailfs scale /tmp/scalestore /tmp/scale-keys.tab "
                          f"</dev/null >{logname} >[2=1] & echo $apid >/tmp/scale-mailfs.pid")
                    guest("sleep 2")
                    guest("chmod 666 /srv/scale")
                    guest("mkdir /tmp/scalemnt")
                    guest("mount /srv/scale /tmp/scalemnt")
                    guest("cat /tmp/scalemnt/clone")
                    guest("echo auth alice >/tmp/scalemnt/0/ctl")
                    guest("/tmp/mail-respond respond alice $n $e "
                          "/tmp/scalemnt/0/challenge.tab /tmp/scale-resp.tab")
                    guest("cat /tmp/scale-resp.tab >/tmp/scalemnt/0/response.tab")
                    guest("cat /tmp/scalemnt/0/status.tab")
                    guest("cat /tmp/scalemnt/0/view/principal")
                    unlock_ms = timed("echo correct-passphrase-123 "
                                      ">/tmp/scalemnt/0/view/unlock")
                    unlock_times[stage] = unlock_ms
                    print(f"scale-unlock-ms-{stage} {unlock_ms:.0f}")
                    guest("cat /tmp/scalemnt/0/view/status")
                    return logname

                def stop_mailfs(stage):
                    guest("unmount /tmp/scalemnt >[2=1]")
                    guest("kill `{cat /tmp/scale-mailfs.pid}")
                    guest("sleep 2")
                    guest("unmount /tmp/scalemnt >[2=1]")
                    guest("rm -f /srv/scale")

                stages = []
                logname = start_and_unlock(1000)
                bench_cmd = ("pid=`{cat /tmp/scale-mailfs.pid}; "
                             "/tmp/scale-seed bench /tmp/scalemnt 1000 "
                             "/tmp/scale-samples $pid 0")
                guest(bench_cmd, 1800)
                guest(f"echo scale-hits-1000 `{{grep -c 'dedup hit mid=.*opens=0 unseals=0' {logname}}}")
                guest(f"echo scale-rebuild-1000 `{{grep -c 'dedup rebuild' {logname}}}")
                guest(f"cat {logname}")
                stop_mailfs(1000)
                stages.append(1000)

                add_ms = timed("/tmp/scale-seed add /tmp/scalestore alice "
                               "correct-passphrase-123 1001 9980 "
                               "/tmp/scale-dedup.hex /tmp/scale-samples", 1800)
                print(f"scale-add-10000-ms {add_ms:.0f}")
                logname = start_and_unlock(10000)
                bench_cmd = ("pid=`{cat /tmp/scale-mailfs.pid}; "
                             "/tmp/scale-seed bench /tmp/scalemnt 10000 "
                             "/tmp/scale-samples $pid 0")
                guest(bench_cmd, 1800)
                guest(f"echo scale-hits-10000 `{{grep -c 'dedup hit mid=.*opens=0 unseals=0' {logname}}}")
                guest(f"echo scale-rebuild-10000 `{{grep -c 'dedup rebuild' {logname}}}")
                guest(f"cat {logname}")
                stop_mailfs(10000)
                stages.append(10000)

                add_ms = timed("/tmp/scale-seed add /tmp/scalestore alice "
                               "correct-passphrase-123 9981 49960 "
                               "/tmp/scale-dedup.hex /tmp/scale-samples", 1800)
                print(f"scale-add-50000-ms {add_ms:.0f}")
                logname = start_and_unlock(50000)
                bench_cmd = ("pid=`{cat /tmp/scale-mailfs.pid}; "
                             "/tmp/scale-seed bench /tmp/scalemnt 50000 "
                             "/tmp/scale-samples $pid 1")
                guest(bench_cmd, 1800)
                guest(f"echo scale-hits-50000 `{{grep -c 'dedup hit mid=.*opens=0 unseals=0' {logname}}}")
                guest(f"echo scale-rebuild-50000 `{{grep -c 'dedup rebuild' {logname}}}")
                guest(f"cat {logname}")
                # A clean lock certifies the bucket set, so the next unlock
                # must not read it.  Every earlier stage is killed instead,
                # which deliberately leaves the crash path (a full scan).
                guest("echo lock >/tmp/scalemnt/0/view/lock")
                stop_mailfs(50000)
                stages.append(50000)

                logname = start_and_unlock("50000-clean")
                stop_mailfs(50000)

                # Remove the mark and unlock the same index again: the
                # difference is exactly the bucket scan the mark skips.
                guest("rm -f /tmp/scalestore/alice/dedup/clean")
                logname = start_and_unlock("50000-scan")
                stop_mailfs(50000)

                if os.environ.get("O9MAIL_SCALE_1M") == "1":
                    add_ms = timed("/tmp/scale-seed add /tmp/scalestore alice "
                                   "correct-passphrase-123 50020 999999 "
                                   "/tmp/scale-dedup.hex /tmp/scale-samples", 3600)
                    print(f"scale-add-1000000-ms {add_ms:.0f}")
                    log.flush()
                    if "scale-seed: messages=949980" not in \
                       logpath.read_text(errors="replace"):
                        raise AssertionError(
                            "1M seed did not store 949980 messages in this "
                            "add; the guest store is too small")
                    logname = start_and_unlock(1000000)
                    bench_cmd = ("pid=`{cat /tmp/scale-mailfs.pid}; "
                                 "/tmp/scale-seed bench /tmp/scalemnt 1000000 "
                                 "/tmp/scale-samples $pid 1")
                    guest(bench_cmd, 3600)
                    guest(f"cat {logname}")
                    stop_mailfs(1000000)

                log.flush()
                transcript = logpath.read_text(errors="replace")

                bench = {}
                for m in re.finditer(
                        r"(?m)^SCALE-BENCH stage=(\d+) "
                        r"deliver_med_ms=([\d.]+) dedup_med_ms=([\d.]+) "
                        r"select_read_med_ms=([\d.]+) page50_med_ms=([\d.]+) "
                        r"quota_med_ms=([\d.]+) "
                        r".*?ok_deliver=(-?\d+) ok_dedup=(-?\d+) "
                        r"ok_select_read=(-?\d+) ok_page50=(-?\d+) "
                        r"ok_quota=(-?\d+) "
                        r"mem_before_kb=(-?\d+) mem_after_kb=(-?\d+)",
                        transcript):
                    bench[int(m.group(1))] = {
                        "deliver": float(m.group(2)),
                        "dedup": float(m.group(3)),
                        "select_read": float(m.group(4)),
                        "page50": float(m.group(5)),
                        "quota": float(m.group(6)),
                        "ok": [int(m.group(i)) for i in range(7, 12)],
                        "mem_before": int(m.group(12)),
                        "mem_after": int(m.group(13)),
                    }
                print("\nstage   deliver   dedup   select_read   page50   quota   "
                      "mem_before mem_after")
                for st in stages:
                    b = bench.get(st)
                    if b is None:
                        raise AssertionError(f"missing SCALE-BENCH for {st}")
                    print(f"{st:<7} {b['deliver']:>7.2f} {b['dedup']:>7.2f} "
                          f"{b['select_read']:>11.2f} {b['page50']:>8.2f} "
                          f"{b['quota']:>7.2f} {b['mem_before']:>10} "
                          f"{b['mem_after']:>9}")
                    if b["ok"] != [20, 20, 20, 20, 20]:
                        raise AssertionError(f"stage {st} operation failures: {b['ok']}")
                    if abs(b["mem_after"] - b["mem_before"]) > 8192:
                        raise AssertionError(
                            f"stage {st} memory moved too far: "
                            f"{b['mem_before']} -> {b['mem_after']} KB")

                for m in re.finditer(
                        r"(?m)^(SCALE-BENCH .*|scale-fullwalk-count .*|"
                        r"scale-index-count .*|scale-hits-\d+ \d+|"
                        r"scale-rebuild-\d+ \d+)$", transcript):
                    print(m.group(1))

                for st in stages:
                    if not re.search(rf"(?m)^scale-hits-{st} 20\r?$", transcript):
                        raise AssertionError(f"stage {st} did not log 20 dedup hits")
                    if not re.search(rf"(?m)^scale-rebuild-{st} 0\r?$", transcript):
                        raise AssertionError(f"stage {st} unexpectedly rebuilt dedup")
                if not re.search(r"(?m)^scale-fullwalk-count stage=50000 count=50020 ",
                                 transcript):
                    raise AssertionError("50k full page walk did not see 50020 messages")
                if not re.search(r"(?m)^scale-index-count stage=50000 count=50020 "
                                 r"index_ms=[\d.]+", transcript):
                    raise AssertionError("50k index.tab did not list 50020 messages")
                for m in re.finditer(r"(?m)^scale-index-count stage=50000 "
                                     r"count=50020 index_ms=([\d.]+)", transcript):
                    print(f"scale-index-50k-ms {float(m.group(1)):.2f}")
                clean_ms = unlock_times.get("50000-clean")
                scan_ms = unlock_times.get("50000-scan")
                if clean_ms is None or scan_ms is None:
                    raise AssertionError("paired 50k unlock was not measured")
                print(f"scale-unlock-scan-delta-ms {scan_ms - clean_ms:.0f}")
                if scan_ms - clean_ms < 300:
                    raise AssertionError(
                        "dedup/clean did not skip the bucket scan: "
                        f"clean={clean_ms:.0f} scan={scan_ms:.0f}")

                # Measured 50k/1k ratios: unloaded runs gave deliver 1.06-1.16,
                # dedup 1.12-1.17, select_read 1.01-1.05, page50 0.74-0.82,
                # quota 1.06; the same measurements taken while a 1M stage ran
                # in the background read deliver 1.70 and dedup 2.35, which is
                # host load, not growth.  Each bound sits above the worst
                # number seen for that operation, with a documentable reason
                # where it is looser.
                limits = {
                    "deliver": 2.5,   # 1.70 under load, 1.16 idle
                    "dedup": 3.0,     # 2.35 under load, 1.17 idle
                    "select_read": 2.0,
                    "page50": 2.0,    # measured below 1.0 at 50k
                    "quota": 2.0,
                }
                walks50 = re.search(
                    r"(?m)^scale-fullwalk-count stage=50000 count=(\d+) "
                    r"pages=(\d+) last=(\d+) short=(\d+) order=(\d+) cap=(\d+)"
                    r".*$", transcript)
                if walks50 is None:
                    raise AssertionError("50k full walk did not report")
                c50, p50 = int(walks50.group(1)), int(walks50.group(2))
                l50, s50 = int(walks50.group(3)), int(walks50.group(4))
                o50, k50 = int(walks50.group(5)), int(walks50.group(6))
                if s50 or o50 or k50 or p50 != (c50 + 49) // 50:
                    raise AssertionError(
                        f"50k full walk page faults: pages={p50} count={c50} "
                        f"short={s50} order={o50} cap={k50}")
                w50 = c50 % 50
                if w50 == 0:
                    w50 = 50
                if l50 != w50:
                    raise AssertionError(
                        f"50k last page held {l50} rows, expected {w50}")
                if 50000 in bench and 1000 in bench:
                    b1, b50 = bench[1000], bench[50000]
                    for op in ("deliver", "dedup", "select_read", "page50", "quota"):
                        if b1[op] > 0:
                            ratio = b50[op] / b1[op]
                            limit = limits[op]
                            print(f"ratio-{op}-50k-over-1k {ratio:.2f} "
                                  f"limit={limit:.2f}")
                            if ratio > limit:
                                raise AssertionError(
                                    f"{op} grew {ratio:.2f}x from 1000 to 50000 "
                                    f"messages (limit {limit:.2f}x)")

                if os.environ.get("O9MAIL_SCALE_1M") == "1":
                    b1m = bench.get(1000000)
                    if b1m is None:
                        raise AssertionError("1M benchmark did not report")
                    if b1m["ok"] != [20, 20, 20, 20, 20]:
                        raise AssertionError(
                            f"1M operation failures: {b1m['ok']}")
                    walks = {}
                    for m in re.finditer(
                            r"(?m)^scale-fullwalk-count stage=(\d+) count=(\d+) "
                            r"pages=(\d+) last=(\d+) short=(\d+) order=(\d+) "
                            r"cap=(\d+) tab_ms=([\d.]+) next_ms=([\d.]+) "
                            r"ms=([\d.]+)\r?$", transcript):
                        walks[int(m.group(1))] = m
                    walk = walks.get(1000000)
                    if walk is None:
                        raise AssertionError("1M full walk did not report")
                    count, pages = int(walk.group(2)), int(walk.group(3))
                    last, short = int(walk.group(4)), int(walk.group(5))
                    order, cap = int(walk.group(6)), int(walk.group(7))
                    index = re.search(
                        r"(?m)^scale-index-count stage=1000000 count=(\d+) "
                        r"index_ms=([\d.]+)\r?$", transcript)
                    if index is None:
                        raise AssertionError("1M index.tab did not report")
                    if int(index.group(1)) != count:
                        raise AssertionError(
                            f"full walk saw {count} messages, index lists "
                            f"{index.group(1)}")
                    if short or order or cap:
                        raise AssertionError(
                            f"full walk page faults: short={short} order={order} "
                            f"cap={cap}")
                    if pages != (count + 49) // 50:
                        raise AssertionError(
                            f"full walk used {pages} pages for {count} messages")
                    want = count % 50
                    if want == 0:
                        want = 50
                    if last != want:
                        raise AssertionError(
                            f"last page held {last} rows, expected {want}")
                    print("O9MAIL SCALE 1M PASS: "
                          f"page50={b1m['page50']:.2f}ms "
                          f"mem={b1m['mem_after']}KB")

                print("O9MAIL SCALE PASS: sizes=" +
                      ",".join(str(st) for st in sorted(stages)) + " messages")
            except Exception:
                log.flush()
                print(logpath.read_text(errors="replace")[-30000:])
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
