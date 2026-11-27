#!/usr/bin/env python3
"""Generate tests/fixtures/evex_cases.tsv (hex, nasm source) with nasm."""
import subprocess, sys, os, tempfile
out = sys.argv[1]
w = tempfile.mkdtemp()
src = """vpaddd zmm1{k1}, zmm2, zmm3
vpaddd zmm1{k1}{z}, zmm2, zmm3
vpaddq zmm1{k1}, zmm2, [r8]
vpaddd zmm1, zmm2, dword [r8]{1to16}
vpaddd zmm1{k1}, zmm2, dword [r8+4]{1to16}
vpaddq ymm1{k1}{z}, ymm2, qword [r8]{1to4}
vpaddd xmm17{k3}, xmm18, xmm19
vpsubb zmm1{k1}, zmm2, zmm3
vpsubw zmm1{k1}{z}, zmm2, zmm3
vpandd zmm1{k1}, zmm2, zmm3
vpxorq zmm1{k2}{z}, zmm2, zmm3
vpord zmm1, zmm2, zmm3
vpandnq zmm1{k1}, zmm2, zmm3
vpcmpeqd k1, zmm2, zmm3
vpcmpeqb k2, zmm2, zmm3
vpcmpeqq k1{k3}, zmm2, zmm3
vpcmpgtd k4, zmm2, zmm3
vpcmpgtw k5, ymm2, ymm3
vmovdqu8 zmm1{k1}{z}, zmm2
vmovdqu8 zmm1{k1}, zmm2
vmovdqu32 zmm1{k1}, [r8]
vmovdqu64 [r8]{k1}, zmm2
vmovdqa32 zmm1, zmm2
vpslld zmm1{k1}, zmm2, 5
vpsrad zmm1{k1}{z}, zmm2, 3
vpsllq zmm1, zmm2, 65
vpbroadcastd zmm1{k1}, xmm2
vpbroadcastq zmm1, [r8]
vpbroadcastb zmm1{k1}{z}, xmm2
vaddps zmm1{k1}, zmm2, zmm3
vmulpd zmm1{k1}{z}, zmm2, zmm3
vsubps zmm1, zmm2, dword [r8]{1to16}
vpermq zmm1, zmm2, 0x1b
vpshufd zmm1{k1}, zmm2, 0x4e
vpunpckldq zmm1{k1}, zmm2, zmm3
vaddps zmm1, zmm2, zmm3, {rn-sae}
vpternlogd zmm1, zmm2, zmm3, 0x96
vpmovzxbd zmm1, xmm2
"""
rows = []
for line in src.strip().splitlines():
    p = os.path.join(w, "c.asm")
    open(p, "w").write("bits 64\n" + line + "\n")
    r = subprocess.run(["nasm", "-f", "bin", "-o", os.path.join(w, "c.bin"), p], capture_output=True, text=True)
    if r.returncode:
        print("skip", line, r.stderr.strip()[-80:], file=sys.stderr); continue
    rows.append((open(os.path.join(w, "c.bin"), "rb").read().hex(), line))
open(out, "w", newline="\n").write("".join("\t".join(r) + "\n" for r in rows))
print(len(rows), file=sys.stderr)
