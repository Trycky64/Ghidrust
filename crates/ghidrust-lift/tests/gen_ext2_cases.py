#!/usr/bin/env python3
"""Generate tests/fixtures/ext2_cases.tsv: '#PRE'/'#SUF' stubs, then hex, nasm source, feature, kind (AES/CLMUL/SHA/BMI)."""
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
lea r8, [r10+0x80]
vmovdqu ymm0, [r10]
vmovdqu ymm1, [r10+0x20]
vmovdqu ymm2, [r10+0x40]
vmovdqu ymm3, [r10+0x60]
mov rax, [r10+0xC0]
mov rcx, [r10+0xC8]
mov rdx, [r10+0xD0]
mov r9, [r10+0xD8]
mov r11, [r10+0xE0]
push qword [r10+0xE8]
popfq"""
SUF = """pushfq
pop qword [r10+0xF0]
mov [r10+0xF8], rax
mov [r10+0x100], rcx
mov [r10+0x108], rdx
mov [r10+0x110], r9
mov [r10+0x118], r11
vmovdqu [r10], ymm0
vmovdqu [r10+0x20], ymm1
vmovdqu [r10+0x40], ymm2
vmovdqu [r10+0x60], ymm3
ret"""
cases = []


def add(src, feat, kind):
    cases.append((src, feat, kind))


for n in ("aesenc", "aesenclast", "aesdec", "aesdeclast"):
    add(f"{n} xmm0, xmm1", "aes", "vec"); add(f"{n} xmm2, [r8+0x10]", "aes", "vec")
    add(f"v{n} xmm0, xmm1, xmm2", "aesavx", "vec"); add(f"v{n} xmm3, xmm1, [r8+0x20]", "aesavx", "vec")
    add(f"v{n} ymm0, ymm1, ymm2", "vaes", "vec"); add(f"v{n} ymm3, ymm2, [r8+0x20]", "vaes", "vec")
add("aesimc xmm0, xmm1", "aes", "vec"); add("aesimc xmm2, [r8]", "aes", "vec"); add("vaesimc xmm0, xmm1", "aesavx", "vec")
for imm in (0x00, 0x01, 0x1b, 0x36, 0xff):
    add(f"aeskeygenassist xmm0, xmm1, {imm}", "aes", "vec")
    add(f"aeskeygenassist xmm2, [r8+0x10], {imm}", "aes", "vec")
    add(f"vaeskeygenassist xmm0, xmm1, {imm}", "aesavx", "vec")
for imm in (0x00, 0x01, 0x10, 0x11, 0x2a, 0xff):
    add(f"pclmulqdq xmm0, xmm1, {imm}", "pclmul", "vec")
    add(f"pclmulqdq xmm2, [r8+0x10], {imm}", "pclmul", "vec")
    add(f"vpclmulqdq xmm0, xmm1, xmm2, {imm}", "pclmulavx", "vec")
    add(f"vpclmulqdq ymm0, ymm1, ymm2, {imm}", "vpclmul", "vec")
    add(f"vpclmulqdq ymm3, ymm2, [r8+0x20], {imm}", "vpclmul", "vec")
for n in ("pclmullqlqdq", "pclmulhqlqdq", "pclmullqhqdq", "pclmulhqhqdq"):
    add(f"{n} xmm0, xmm1", "pclmul", "vec")
for i in range(4):
    add(f"sha1rnds4 xmm0, xmm1, {i}", "sha", "vec"); add(f"sha1rnds4 xmm2, [r8+0x10], {i}", "sha", "vec")
for n in ("sha1nexte", "sha1msg1", "sha1msg2", "sha256msg1", "sha256msg2"):
    add(f"{n} xmm0, xmm1", "sha", "vec"); add(f"{n} xmm3, [r8+0x20]", "sha", "vec")
add("sha256rnds2 xmm1, xmm2, xmm0", "sha", "vec"); add("sha256rnds2 xmm3, [r8], xmm0", "sha", "vec")
for kind in ("zx", "sx"):
    for pair in ("bw", "bd", "bq", "wd", "wq", "dq"):
        add(f"pmov{kind}{pair} xmm0, xmm1", "sse4.1", "vec"); add(f"pmov{kind}{pair} xmm2, [r8+8]", "sse4.1", "vec")
        add(f"vpmov{kind}{pair} xmm0, xmm1", "avx", "vec")
        add(f"vpmov{kind}{pair} ymm0, xmm1", "avx2", "vec"); add(f"vpmov{kind}{pair} ymm3, [r8+8]", "avx2", "vec")
R32 = ["eax", "ecx", "edx", "r9d", "r11d"]
R64 = ["rax", "rcx", "rdx", "r9", "r11"]
for R, M in ((R32, "dword"), (R64, "qword")):
    d, a, b = R[3], R[1], R[2]
    for n in ("andn",):
        add(f"{n} {d}, {a}, {b}", "bmi1", "bmi"); add(f"{n} {R[4]}, {R[0]}, {M} [r8+8]", "bmi1", "bmi")
    for n in ("blsr", "blsmsk", "blsi"):
        add(f"{n} {d}, {a}", "bmi1", "bmi"); add(f"{n} {R[4]}, {M} [r8+8]", "bmi1", "bmi"); add(f"{n} {R[0]}, {R[0]}", "bmi1", "bmi")
    for n in ("bextr",):
        add(f"{n} {d}, {a}, {b}", "bmi1", "bmi"); add(f"{n} {R[4]}, {M} [r8], {R[0]}", "bmi1", "bmi")
    for n in ("bzhi",):
        add(f"{n} {d}, {a}, {b}", "bmi2", "bmi"); add(f"{n} {R[4]}, {M} [r8], {R[0]}", "bmi2", "bmi")
    for n in ("pdep", "pext", "shlx", "shrx", "sarx"):
        f = "bmi2"
        if n in ("shlx", "shrx", "sarx"):
            add(f"{n} {d}, {a}, {b}", f, "bmi"); add(f"{n} {R[4]}, {M} [r8+8], {R[0]}", f, "bmi")
        else:
            add(f"{n} {d}, {a}, {b}", f, "bmi"); add(f"{n} {R[4]}, {R[0]}, {M} [r8+8]", f, "bmi")
    for imm in (0, 1, 5, 31):
        add(f"rorx {d}, {a}, {imm}", "bmi2", "bmi")
    add(f"rorx {R[4]}, {M} [r8], 13", "bmi2", "bmi")
    add(f"mulx {d}, {R[4]}, {a}", "bmi2", "bmi"); add(f"mulx {R[0]}, {R[4]}, {M} [r8]", "bmi2", "bmi")
lines = []
for tag, s in (("#PRE", PRE), ("#SUF", SUF)):
    h = asm(s)
    assert h, tag
    lines.append(f"{tag}\t{h}")
bad = []
for src, feat, kind in cases:
    h = asm(src)
    if h is None:
        bad.append(src); continue
    lines.append(f"{h}\t{src}\t{feat}\t{kind}")
open(out, "w").write("\n".join(lines) + "\n")
print(len(lines) - 2, "cases; rejected:", bad, file=sys.stderr)
