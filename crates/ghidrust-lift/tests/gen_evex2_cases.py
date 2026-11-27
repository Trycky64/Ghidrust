#!/usr/bin/env python3
"""Generate tests/fixtures/evex2_cases.tsv (hex, nasm source): EVEX rounding forms, vpternlog, vpmovzx/sx."""
import subprocess, sys, os, tempfile
out = sys.argv[1]
w = tempfile.mkdtemp()
src = []
modes = ["rn", "rd", "ru", "rz"]
for mn in ("vaddps", "vaddpd", "vsubps", "vsubpd", "vmulps", "vmulpd", "vdivps", "vdivpd"):
    for m in modes:
        src.append(f"{mn} zmm1, zmm2, zmm3, {{{m}-sae}}")
        src.append(f"{mn} zmm4{{k1}}{{z}}, zmm5, zmm6, {{{m}-sae}}")
        src.append(f"{mn} zmm1{{k2}}, zmm2, zmm3, {{{m}-sae}}")
for mn in ("vaddss", "vaddsd", "vsubss", "vsubsd", "vmulss", "vmulsd", "vdivss", "vdivsd", "vsqrtss", "vsqrtsd"):
    for m in modes:
        src.append(f"{mn} xmm1, xmm2, xmm3, {{{m}-sae}}")
for mn in ("vsqrtps", "vsqrtpd"):
    for m in modes:
        src.append(f"{mn} zmm1, zmm2, {{{m}-sae}}")
        src.append(f"{mn} zmm1{{k1}}{{z}}, zmm2, {{{m}-sae}}")
for mn, bc in (("vpternlogd", "dword [r8]{1to%d}"), ("vpternlogq", "qword [r8]{1to%d}")):
    for imm in (0x96, 0xE8, 0xCA, 0x80, 0x01, 0xF0, 0x3C, 0xAA, 0x55, 0xFF, 0x00, 0x69, 0x1B, 0xD2):
        for r, n in (("zmm", 16), ("ymm", 8), ("xmm", 4)):
            nn = n if mn.endswith("d") else n // 2
            src.append(f"{mn} {r}1, {r}2, {r}3, {imm}")
            src.append(f"{mn} {r}1{{k1}}, {r}2, {r}3, {imm}")
            src.append(f"{mn} {r}1{{k1}}{{z}}, {r}2, {r}3, {imm}")
            src.append(f"{mn} {r}1{{k2}}, {r}2, [r8+0x10], {imm}")
            src.append(f"{mn} {r}1{{k2}}{{z}}, {r}2, {bc % nn}, {imm}")
for kind in ("zx", "sx"):
    for pair, se, de in (("bw", 1, 2), ("bd", 1, 4), ("bq", 1, 8), ("wd", 2, 4), ("wq", 2, 8), ("dq", 4, 8)):
        for r, db in (("zmm", 64), ("ymm", 32), ("xmm", 16)):
            sb = db // de * se
            s = "ymm" if sb == 32 else "xmm"
            src.append(f"vpmov{kind}{pair} {r}1, {s}2")
            src.append(f"vpmov{kind}{pair} {r}1{{k1}}, {s}2")
            src.append(f"vpmov{kind}{pair} {r}1{{k1}}{{z}}, {s}2")
            src.append(f"vpmov{kind}{pair} {r}1{{k3}}, [r8+0x8]")
rows = []
for line in src:
    p = os.path.join(w, "c.asm")
    open(p, "w").write("bits 64\n" + line + "\n")
    r = subprocess.run(["nasm", "-f", "bin", "-o", os.path.join(w, "c.bin"), p], capture_output=True, text=True)
    if r.returncode:
        print("skip", line, r.stderr.strip()[-80:], file=sys.stderr); continue
    rows.append((open(os.path.join(w, "c.bin"), "rb").read().hex(), line))
open(out, "w", newline="\n").write("".join("\t".join(r) + "\n" for r in rows))
print(len(rows), "of", len(src), file=sys.stderr)
