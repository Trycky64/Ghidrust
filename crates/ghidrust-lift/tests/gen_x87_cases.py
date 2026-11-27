#!/usr/bin/env python3
"""Generate tests/fixtures/x87_cases.tsv: '#PRE'/'#SUF' stub lines, then hex, nasm source, kind."""
import subprocess, sys, os, tempfile

out = sys.argv[1]
work = tempfile.mkdtemp()


def asm(src):
    p = os.path.join(work, "a.asm")
    b = os.path.join(work, "a.bin")
    open(p, "w").write("bits 64\n" + src + "\n")
    r = subprocess.run(["nasm", "-f", "bin", p, "-o", b], capture_output=True, text=True)
    if r.returncode:
        return None
    return open(b, "rb").read().hex()


PRE = """mov r10, rcx
mov r8, r10
fninit
fld tword [r8+0x30]
fld tword [r8+0x20]
fld tword [r8+0x10]
fld tword [r8]
xor eax, eax
push qword [r10+0xC0]
popfq"""
SUF = """pushfq
pop qword [r10+0xC8]
mov [r10+0xD0], rax
fnsave [r10+0xE0]
ret"""
cases = []


def add(src, kind="rand"):
    cases.append((src, kind))


M32, M64, M80, I16, I32, I64 = "[r8+0x48]", "[r8+0x40]", "[r8+0x50]", "[r8+0x5A]", "[r8+0x4C]", "[r8+0x5C]"
D32, D64, D80, D16, DI32, DI64 = "[r8+0x80]", "[r8+0x88]", "[r8+0x90]", "[r8+0x9C]", "[r8+0xA0]", "[r8+0xA8]"
for k in ("int", "frac", "rand"):
    add(f"fld dword {M32}", k); add(f"fld qword {M64}", k); add(f"fld tword {M80}", k)
    for i in (0, 1, 3):
        add(f"fld st{i}", k)
    add(f"fild word {I16}", k); add(f"fild dword {I32}", k); add(f"fild qword {I64}", k)
    for n in ("fldz", "fld1", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"):
        add(n, k)
    add(f"fst dword {D32}", k); add(f"fstp dword {D32}", k)
    add(f"fst qword {D64}", k); add(f"fstp qword {D64}", k); add(f"fstp tword {D80}", k)
    for i in (1, 2, 3):
        add(f"fst st{i}", k); add(f"fstp st{i}", k)
    for op in ("fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr"):
        add(f"{op} dword {M32}", k); add(f"{op} qword {M64}", k)
        for i in (1, 3):
            add(f"{op} st0, st{i}", k)
        for i in (1, 2, 3):
            add(f"{op} st{i}, st0", k)
            add(f"{op}p st{i}, st0", k)
        i1 = {"fadd": "fiadd", "fsub": "fisub", "fsubr": "fisubr", "fmul": "fimul", "fdiv": "fidiv", "fdivr": "fidivr"}[op]
        add(f"{i1} word {I16}", k); add(f"{i1} dword {I32}", k)
    for i in (1, 2, 3):
        add(f"fxch st{i}", k)
    for n in ("fchs", "fabs", "fsqrt", "frndint", "ftst", "fincstp", "fdecstp", "fnop", "fnstsw ax"):
        add(n, k)
    add(f"fnstsw word [r8+0xB0]", k)
    for i in (1, 2):
        add(f"fcom st{i}", k); add(f"fcomp st{i}", k); add(f"fucom st{i}", k); add(f"fucomp st{i}", k)
    add("fcompp", k); add("fucompp", k)
    add(f"fcom dword {M32}", k); add(f"fcomp qword {M64}", k)
    add(f"ficom word {I16}", k); add(f"ficomp dword {I32}", k)
    for n in ("fcomi", "fcomip", "fucomi", "fucomip"):
        for i in (1, 2):
            add(f"{n} st0, st{i}", k)
    for cc in ("b", "e", "be", "u", "nb", "ne", "nbe", "nu"):
        add(f"fcmov{cc} st0, st2", k)
    for s, d in (("word", D16), ("dword", DI32), ("qword", DI64)):
        if s != "qword":
            add(f"fist {s} {d}", k)
        add(f"fistp {s} {d}", k); add(f"fisttp {s} {d}", k)
for n in ("fcom st1", "fucom st1", "fcomi st0, st1", "fucomip st0, st1", "fcompp", "ftst"):
    add(n, "eq"); add(n, "nan")

lines = []
for tag, s in (("#PRE", PRE), ("#SUF", SUF)):
    h = asm(s)
    assert h, tag
    lines.append(f"{tag}\t{h}")
bad = 0
for src, kind in cases:
    h = asm(src)
    if h is None:
        bad += 1
        continue
    lines.append(f"{h}\t{src}\t{kind}")
open(out, "w").write("\n".join(lines) + "\n")
print(len(lines) - 2, "cases;", bad, "rejected by nasm", file=sys.stderr)
