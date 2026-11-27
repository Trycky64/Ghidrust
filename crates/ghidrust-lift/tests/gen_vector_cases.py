#!/usr/bin/env python3
"""Generate tests/fixtures/vector_cases.tsv (hex, nasm source, cpu feature, kind) with nasm."""
import subprocess, sys, os, tempfile

out = sys.argv[1]
work = tempfile.mkdtemp()
cases = []  # (source, feature, kind)


def add(src, feat, kind="int"):
    cases.append((src, feat, kind))


R = ["xmm0", "xmm1", "xmm2", "xmm3"]
Y = ["ymm0", "ymm1", "ymm2", "ymm3"]
MEMS = ["[r8]", "[r8+0x10]", "[r8+0x20]"]
intbin = {
    "paddb": "sse2", "paddw": "sse2", "paddd": "sse2", "paddq": "sse2",
    "psubb": "sse2", "psubw": "sse2", "psubd": "sse2", "psubq": "sse2",
    "pmullw": "sse2", "pmulld": "sse4.1", "pand": "sse2", "pandn": "sse2", "por": "sse2", "pxor": "sse2",
    "pcmpeqb": "sse2", "pcmpeqw": "sse2", "pcmpeqd": "sse2", "pcmpeqq": "sse4.1",
    "pcmpgtb": "sse2", "pcmpgtw": "sse2", "pcmpgtd": "sse2", "pcmpgtq": "sse4.2",
    "pmaxub": "sse2", "pminub": "sse2", "pmaxsw": "sse2", "pminsw": "sse2",
    "pmaxsb": "sse4.1", "pminsb": "sse4.1", "pmaxuw": "sse4.1", "pminuw": "sse4.1",
    "pmaxsd": "sse4.1", "pminsd": "sse4.1", "pmaxud": "sse4.1", "pminud": "sse4.1",
    "andps": "sse", "andnps": "sse", "orps": "sse", "xorps": "sse",
    "andpd": "sse2", "andnpd": "sse2", "orpd": "sse2", "xorpd": "sse2",
    "punpcklbw": "sse2", "punpcklwd": "sse2", "punpckldq": "sse2", "punpcklqdq": "sse2",
    "punpckhbw": "sse2", "punpckhwd": "sse2", "punpckhdq": "sse2", "punpckhqdq": "sse2",
    "unpcklps": "sse", "unpcklpd": "sse2", "unpckhps": "sse", "unpckhpd": "sse2",
}
for n, f in intbin.items():
    add(f"{n} xmm0, xmm1", f)
    add(f"{n} xmm2, [r8+0x10]", f)
    add(f"v{n} xmm0, xmm1, xmm2", "avx")
    add(f"v{n} xmm3, xmm1, [r8+0x20]", "avx")
    if n not in ("pmulld",) or True:
        add(f"v{n} ymm0, ymm1, ymm2", "avx2" if not n.endswith(("ps", "pd")) and n not in ("unpcklps", "unpcklpd", "unpckhps", "unpckhpd") else "avx")
        add(f"v{n} ymm3, ymm2, [r8+0x20]", "avx2" if not n.endswith(("ps", "pd")) and n not in ("unpcklps", "unpcklpd", "unpckhps", "unpckhpd") else "avx")
fp = {"addps": "ps", "addpd": "pd", "subps": "ps", "subpd": "pd", "mulps": "ps", "mulpd": "pd", "divps": "ps", "divpd": "pd",
      "addss": "ps", "addsd": "pd", "subss": "ps", "subsd": "pd", "mulss": "ps", "mulsd": "pd", "divss": "ps", "divsd": "pd"}
for n in fp:
    k = "fp" + fp[n]
    add(f"{n} xmm0, xmm1", "sse2", k)
    add(f"{n} xmm1, [r8+0x10]", "sse2", k)
    add(f"v{n} xmm0, xmm1, xmm2", "avx", k)
    add(f"v{n} xmm3, xmm2, [r8]", "avx", k)
    if n[-2] == "p":
        add(f"v{n} ymm0, ymm1, ymm2", "avx", k)
for n, k in (("sqrtps", "fpps"), ("sqrtpd", "fppd")):
    add(f"{n} xmm0, xmm1", "sse2", k)
    add(f"v{n} xmm0, xmm1", "avx", k)
    add(f"v{n} ymm0, ymm1", "avx", k)
for n, k in (("sqrtss", "fpps"), ("sqrtsd", "fppd")):
    add(f"{n} xmm0, xmm1", "sse2", k)
    add(f"v{n} xmm0, xmm1, xmm2", "avx", k)
for imm in (0x1B, 0xE4, 0x4E, 0x00, 0xAA, 0x39):
    add(f"pshufd xmm0, xmm1, {imm}", "sse2")
    add(f"pshufd xmm2, [r8+0x10], {imm}", "sse2")
    add(f"vpshufd xmm0, xmm1, {imm}", "avx")
    add(f"vpshufd ymm0, ymm1, {imm}", "avx2")
    add(f"shufps xmm0, xmm1, {imm}", "sse")
    add(f"vshufps ymm0, ymm1, ymm2, {imm}", "avx")
    add(f"vshufps xmm0, xmm1, xmm2, {imm}", "avx")
for imm in range(4):
    add(f"shufpd xmm0, xmm1, {imm}", "sse2")
    add(f"vshufpd ymm0, ymm1, ymm2, {imm}", "avx")
    add(f"vpermq ymm0, ymm1, {imm * 0x55 ^ 0x1b}", "avx2")
    add(f"vpermpd ymm0, ymm1, {imm * 0x41 ^ 0xe4}", "avx2")
for imm in (0, 3, 8, 15, 17, 31, 40):
    add(f"palignr xmm0, xmm1, {imm}", "ssse3")
    add(f"vpalignr ymm0, ymm1, ymm2, {imm}", "avx2")
for imm in (0, 1, 5, 8, 15, 16, 20):
    add(f"pslldq xmm0, {imm}", "sse2")
    add(f"psrldq xmm0, {imm}", "sse2")
    add(f"vpslldq ymm0, ymm1, {imm}", "avx2")
    add(f"vpsrldq ymm0, ymm1, {imm}", "avx2")
for n in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad"):
    for imm in (0, 1, 7, 15, 16, 31, 32, 63, 64, 200):
        add(f"{n} xmm1, {imm}", "sse2")
        add(f"v{n} ymm0, ymm1, {imm}", "avx2")
        if imm in (1, 33):
            add(f"v{n} xmm0, xmm1, {imm}", "avx")
for n in ("movaps", "movups", "movdqa", "movdqu", "movapd", "movupd"):
    add(f"{n} xmm0, xmm1", "sse2")
    add(f"{n} xmm2, [r8+0x10]", "sse2")
    add(f"{n} [r8+0x20], xmm3", "sse2")
    add(f"v{n} xmm0, xmm1", "avx")
    add(f"v{n} ymm0, ymm1", "avx")
    add(f"v{n} ymm2, [r8+0x20]", "avx")
    add(f"v{n} [r8], ymm3", "avx")
    add(f"v{n} xmm2, [r8+0x10]", "avx")
add("movd xmm0, eax", "sse2"); add("movd eax, xmm1", "sse2"); add("movq xmm0, rax", "sse2"); add("movq rdx, xmm2", "sse2")
add("vmovd xmm0, eax", "avx"); add("vmovq xmm1, rcx", "avx"); add("vmovq rax, xmm3", "avx")
add("movd xmm0, [r8]", "sse2"); add("movd [r8+8], xmm1", "sse2"); add("movq xmm0, [r8+8]", "sse2")
for n in ("movmskps", "movmskpd", "pmovmskb"):
    add(f"{n} eax, xmm1", "sse2")
    add(f"v{n} eax, xmm1", "avx")
    add(f"v{n} edx, ymm2", "avx2" if n == "pmovmskb" else "avx")
add("movhlps xmm0, xmm1", "sse"); add("movlhps xmm0, xmm1", "sse"); add("vmovhlps xmm0, xmm1, xmm2", "avx"); add("vmovlhps xmm0, xmm1, xmm2", "avx")
for n, a in (("vbroadcastss", "ss"), ("vbroadcastsd", "sd")):
    add(f"{n} ymm0, xmm1", "avx2"); add(f"{n} xmm0, xmm1", "avx2") if a == "ss" else None
    add(f"{n} ymm2, [r8+0x10]", "avx")
for n in ("vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq"):
    add(f"{n} xmm0, xmm1", "avx2"); add(f"{n} ymm0, xmm1", "avx2")
    add(f"{n} ymm2, [r8+0x10]", "avx2"); add(f"{n} xmm2, [r8+0x10]", "avx2")
for i in (0, 1):
    add(f"vextracti128 xmm0, ymm1, {i}", "avx2"); add(f"vextractf128 xmm2, ymm3, {i}", "avx")
    add(f"vinserti128 ymm0, ymm1, xmm2, {i}", "avx2"); add(f"vinsertf128 ymm0, ymm1, xmm2, {i}", "avx")
add("vzeroupper", "avx")
# BMI
for w, regs in ((32, ("eax", "ecx", "edx", "r11d")), (64, ("rax", "rcx", "rdx", "r11"))):
    a, c, d, r = regs
    for n in ("blsr", "blsmsk", "blsi"):
        add(f"{n} {a}, {c}", "bmi1"); add(f"{n} {r}, {d}", "bmi1")
    add(f"andn {a}, {c}, {d}", "bmi1"); add(f"andn {r}, {a}, {c}", "bmi1")
    for n in ("bzhi", "shlx", "shrx", "sarx"):
        add(f"{n} {a}, {c}, {d}", "bmi2" if n != "bzhi" else "bmi2"); add(f"{n} {r}, {d}, {c}", "bmi2")
    for imm in (0, 1, 13, w - 1):
        add(f"rorx {a}, {c}, {imm}", "bmi2")
    add(f"mulx {a}, {c}, {d}" if w == 32 else f"mulx {a}, {c}, {d}", "bmi2"); add(f"mulx {r}, {a}, {c}", "bmi2")
    add(f"andn {a}, {c}, [r8]" if False else f"blsr {a}, {w == 32 and 'dword' or 'qword'} [r8]", "bmi1")

rows = []
for src, feat, kind in cases:
    p = os.path.join(work, "c.asm")
    open(p, "w").write("bits 64\n" + src + "\n")
    r = subprocess.run(["nasm", "-f", "bin", "-o", os.path.join(work, "c.bin"), p], capture_output=True, text=True)
    if r.returncode:
        print("skip", src, r.stderr.strip().splitlines()[-1][:80], file=sys.stderr)
        continue
    rows.append((open(os.path.join(work, "c.bin"), "rb").read().hex(), src, feat, kind))
open(out, "w", newline="\n").write("".join("\t".join(r) + "\n" for r in rows))
print(len(rows), "cases", file=sys.stderr)
