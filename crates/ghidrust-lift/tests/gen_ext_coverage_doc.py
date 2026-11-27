#!/usr/bin/env python3
"""Build docs/X86_EXTENSIONS_COVERAGE.md tables from GHIDRUST_AUDIT output (mnemonic, rows, unlifted rows, undecoded rows)
and the validation fixtures. Usage: gen_ext_coverage_doc.py audit.tsv out.md"""
import re, sys, glob, os, collections

audit, out = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
fx = os.path.join(here, "fixtures")

BMI = set("andn blsr blsmsk blsi bzhi bextr pdep pext shlx shrx sarx rorx mulx".split())


def base(m):
    return m[1:] if m.startswith("v") and m not in ("verr", "verw") else m


def family(m, hasmm):
    b = base(m)
    if m.startswith("f") and not m.startswith("fma"):
        return "x87"
    if m.startswith("k"):
        return "AVX-512 mask (k) ops"
    if b in BMI:
        return "BMI1/BMI2"
    if b.startswith("aes"):
        return "AES-NI"
    if b.startswith("pclmul"):
        return "CLMUL"
    if b.startswith("sha"):
        return "SHA"
    if re.match(r"^f(n)?m(add|sub|addsub|subadd)", b):
        return "FMA3"
    if re.search(r"(gather|scatter)", b):
        return "gather/scatter"
    if hasmm.get(m):
        return "MMX"
    return "SSE..AVX-512 vector (non-crypto)"


rows = {}
for l in open(audit):
    m, n, un, bad = l.rstrip("\n").split("\t")
    rows[m] = (int(n), int(un), int(bad))
corpus = {}
for l in open(os.path.join(here, "../../ghidrust-decode/tests/fixtures/x86_ext_corpus.tsv")):
    f = l.rstrip("\n").split("\t")
    if len(f) >= 3 and re.search(r"\bmm[0-7]\b", f[2]):
        corpus[f[1]] = True


def srcs(name):
    s = set()
    p = os.path.join(fx, name)
    for l in open(p):
        f = l.rstrip("\n").split("\t")
        if f[0].startswith("#"):
            continue
        s.add(base(f[1].split(" ")[0].lower()))
    return s


native = srcs("vector_cases.tsv") | srcs("x87_cases.tsv") | srcs("ext2_cases.tsv")
ref = set()
for name in ("evex_cases.tsv", "evex2_cases.tsv"):
    for l in open(os.path.join(fx, name)):
        ref.add(base(l.split("\t")[1].split(" ")[0].lower()))
# decoder mnemonics are objdump names; nasm names match except a few aliases handled by base()
fam = collections.defaultdict(lambda: dict(m=0, full=0, part=0, none=0, rows=0, lrows=0, nat=0, ref=0, unl=[], part_l=[]))
for m, (n, un, bad) in sorted(rows.items()):
    if m.startswith("?"):
        continue
    f = fam[family(m, corpus)]
    f["m"] += 1
    f["rows"] += n
    f["lrows"] += n - un
    if un == 0:
        f["full"] += 1
    elif un == n:
        f["none"] += 1
        f["unl"].append(m)
    else:
        f["part"] += 1
        f["part_l"].append(m)
    b = base(m)
    if b in native or m in native:
        f["nat"] += 1
    elif b in ref or m in ref:
        f["ref"] += 1
with open(out, "w", newline="\n") as o:
    w = o.write
    w("| Family | Recognized (mnemonics) | Decoded (rows ok / corpus rows) | Lifted: all forms / some forms / none | Lifted rows | Validated: native CPU / reference model (mnemonics) |\n|---|---|---|---|---|---|\n")
    tot = collections.Counter()
    for k in sorted(fam):
        f = fam[k]
        w(f"| {k} | {f['m']} | {f['rows']} / {f['rows']} | {f['full']} / {f['part']} / {f['none']} | {f['lrows']} / {f['rows']} | {f['nat']} / {f['ref']} |\n")
        for kk in ("m", "rows", "lrows", "full", "part", "none", "nat", "ref"):
            tot[kk] += f[kk]
    w(f"| **Total** | {tot['m']} | {tot['rows']} / {tot['rows']} | {tot['full']} / {tot['part']} / {tot['none']} | {tot['lrows']} / {tot['rows']} | {tot['nat']} / {tot['ref']} |\n")
    w("\n## Mnemonics with no lifted form (decoder recognizes them; the lifter emits `Unimplemented`)\n")
    for k in sorted(fam):
        f = fam[k]
        if f["unl"]:
            w(f"\n**{k}** ({len(f['unl'])}): " + ", ".join(f["unl"]) + "\n")
    w("\n## Mnemonics lifted for some operand forms only\n")
    for k in sorted(fam):
        f = fam[k]
        if f["part_l"]:
            w(f"\n**{k}** ({len(f['part_l'])}): " + ", ".join(f["part_l"]) + "\n")
