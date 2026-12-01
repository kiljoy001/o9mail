#!/usr/bin/env python3
"""Compile every `c { ... }` block of an o9 file as C, with Plan 9 stubs.

The guest compiler (6c) is the only real judge of an o9 file, but it costs a
QEMU boot to ask.  Most of what it rejects in raw blocks is plain C syntax and
names that were never declared -- including the one o9c-specific trap: a raw
block is placed in the same scope as the generated parameter locals, so a
block local that reuses one (`out`, the function's parameters, and the
generated `O9Msg *msg` / `Mux *self`) is a redeclaration.  This script catches
that class of error in a second instead of a boot.

    python3 test/check_raw_c_blocks.py 9pmux.o9 [more.o9 ...]

Exit status is non-zero when gcc rejects a block.  It is a syntax check, not a
substitute for the QEMU test: layout, libc semantics and the o9c runtime are
all still the guest's business.  The stub set covers the Plan 9 names the
mail tools use today; a block that calls something else fails on an unknown
name first, so add that declaration to STUBS."""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

STUBS = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned char uchar;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef unsigned short ushort;
typedef long long vlong;
typedef unsigned long long uintptr;
typedef unsigned long long uvlong;

#define nil NULL
#define GBIT16(p) 0
#define GBIT32(p) 0
#define PBIT16(p, v) do { (p)[0] = (v) & 0xff; (p)[1] = ((v) >> 8) & 0xff; } while(0)
#define GBIT64(p) 0

typedef struct O9String O9String;

typedef struct QLock { int dummy; } QLock;
void qlock(QLock*);
void qunlock(QLock*);

typedef struct TLSconn {
	uchar *cert;
	int certlen;
	uchar *sessionID;
} TLSconn;

enum {
	Tversion=100, Rversion, Tauth, Rauth, Tattach, Rattach,
	Rerror=107, Tflush, Rflush, Twalk, Rwalk, Topen, Ropen,
	Tcreate, Rcreate, Tread, Rread, Twrite, Rwrite,
	Tclunk, Rclunk, Tremove, Rremove, Tstat, Rstat, Twstat, Rwstat
};

typedef struct Fcall {
	uchar type;
	ushort tag;
	uint fid;
	uint afid;
	uint newfid;
	ushort oldtag;
	uint msize;
	char *version;
	char *ename;
	uchar *data;
	uint count;
} Fcall;

#define NOFID 0xffffffff
#define NOTAG 0xffff
#define OREAD 0
#define OWRITE 1
#define ORDWR 2
#define OEXCL 0x1000
#define OTRUNC 0x10
#define DMDIR 0x80000000
#define DMEXCL 0x20000000

typedef struct Dir Dir;
struct Dir {
	ushort mode;
	ulong qid;
	uvlong length;
	char *name;
	char *uid;
};

typedef struct DigestState DigestState;
int print(char*, ...);
int dirreadall(int, Dir**);

#define RFPROC 1
#define RFFDG 2
#define RFNOTEG 0x800
#define RFNOWAIT 0x40000

int announce(char*, char*);
int accept(int, char*);
int listen(char*, char*);
int dial(char*, char*, char*, int*);
int fprint(int, char*, ...);
int rfork(int);
int pipe(int*);
int mount(int, int, char*, int, char*);
int postnote(int, int, char*);
#define PNPROC 1
#define MREPL 0
#define MCREATE 4
void exits(char*);
char *smprint(char*, ...);
int open(char*, int);
int close(int);
int create(char*, int, ulong);
Dir *dirstat(char*);
int dirread(int, Dir**);
char *getuser(void);
uchar *readcert(char*, int*);
void genrandom(void*, ulong);
void *mallocz(unsigned long, int);
int snprint(char*, int, char*, ...);
uint convM2S(uchar*, uint, Fcall*);
uint convS2M(Fcall*, uchar*, uint);
int sha2_256(uchar*, ulong, uchar*, void*);
int tlsServer(int, TLSconn*);
int tlsClient(int, TLSconn*);
char *strchr(const char*, int);
char *o9_string_data(O9String*);
vlong o9_string_len(O9String*);
char *o9_string_cstr(O9String*);
O9String *o9_string_from_c(char*);
O9String *o9_string_new(char*, vlong);
void o9_string_release(O9String*);
'''

CTYPE = {"int64": "vlong", "string": "O9String*", "bool": "int"}


def blocks_of(body):
    """(start, end, indent) of each `c { ... }` block in a function body."""
    found = []
    for m in re.finditer(r"\n(\s*)c \{", body):
        indent = m.group(1)
        close = re.compile(r"\n" + indent + r"\}", re.M).search(body, m.end())
        if close is None:
            raise SystemExit("unterminated c block near offset %d" % m.start())
        found.append((m.end(), close.start()))
    return found


def functions(src):
    """(name, params, body) for each top-level function."""
    out = []
    for m in re.finditer(r"(?m)^function (\w+)\(([^)]*)\)", src):
        start = src.index("{", m.end())
        depth = 0
        for i in range(start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    break
        out.append((m.group(1), m.group(2).strip(), src[start:i + 1]))
    return out


def check(path, pieces, tag):
    """Append one C function per raw block in `path`; return how many."""
    src = Path(path).read_text()
    count = 0
    for name, params, body in functions(src):
        spans = blocks_of(body)
        if not spans:
            continue
        # o9 locals declared outside the blocks share the block's C scope
        outside, pos = [], 0
        for start, end in spans:
            outside.append(body[pos:start])
            pos = end
        outside.append(body[pos:])
        declared = {}
        for chunk in outside:
            for m in re.finditer(r"(?m)^\s*(int64|string|bool)\s+(\w+);", chunk):
                declared[m.group(2)] = CTYPE[m.group(1)]
        for start, end in spans:
            count += 1
            sig, seen = [], set()
            for part in [p.strip() for p in params.split(",") if p.strip()]:
                bits = part.split()
                sig.append("%s %s" % (CTYPE.get(bits[0], bits[0]), bits[-1]))
                seen.add(bits[-1])
            for var, typ in declared.items():
                if var not in seen:
                    sig.append("%s %s" % (typ, var))
                    seen.add(var)
            pieces.append("void %s_b%d(%s)\n{%s\n}\n"
                          % (tag, count, ", ".join(sig) or "void", body[start:end]))
    return count


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__.splitlines()[0])
    pieces, total = [STUBS], 0
    for index, path in enumerate(sys.argv[1:]):
        total += check(path, pieces, "f%d" % index)
    with tempfile.TemporaryDirectory(prefix="o9rawc-") as temporary:
        source = Path(temporary) / "blocks.c"
        source.write_text("\n".join(pieces))
        run = subprocess.run(
            ["gcc", "-fsyntax-only", "-Wall", "-Wno-unused-variable",
             "-Wno-unused-but-set-variable", "-Wno-unused-parameter",
             "-Wno-array-parameter", str(source)],
            capture_output=True, text=True)
    if run.returncode != 0:
        print(run.stderr, file=sys.stderr)
    print("%d raw C block(s) in %d file(s): %s"
          % (total, len(sys.argv) - 1, "ok" if run.returncode == 0 else "FAILED"))
    return run.returncode


if __name__ == "__main__":
    sys.exit(main())
