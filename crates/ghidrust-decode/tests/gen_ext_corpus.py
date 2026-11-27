#!/usr/bin/env python3
"""Build tests/fixtures/x86_ext_corpus.tsv with nasm (encoder) + objdump (reference decoder).

usage: gen_ext_corpus.py <ext_tab.tsv> <out.tsv> [workdir]
ext_tab.tsv comes from `GHIDRUST_DUMP_EXT_TAB=<file> cargo test dump_table -- --ignored`.
Each output row: hex bytes, objdump mnemonic, objdump operands, nasm source line.
"""
import re, subprocess, sys, os, tempfile

tab, out = sys.argv[1], sys.argv[2]
work = sys.argv[3] if len(sys.argv) > 3 else tempfile.mkdtemp()
os.makedirs(work, exist_ok=True)

LEG, VEX, EVX = 1, 2, 4
LOW = [0, 1, 2, 3]
HIGH = [9, 10, 11, 12]
UPPER = [17, 18, 19, 25]
MEMS = ["[rax]", "[rbx+rcx*4+0x10]", "[r9+0x40]", "[r13+r12*8+0x1000]", "[rsp+0x80]"]


def vec(size, i):
    return {16: "xmm", 32: "ymm", 64: "zmm"}[size] + str(i)


def tok_regs(kind, sc, L, w, mode, regs, mem, dest_first, evex_ext):
    """returns (text, is_mem)"""
    def szof(c):
        return {
            "l": (L, L), "x": (16, 16), "m": (16, 16), "y": (32, 32), "z": (64, 64),
            "h": (16 if L <= 32 else 32, L // 2), "q": (16, L // 4), "o": (16, L // 8),
            "s": (16, 4), "d": (16, 8), "w": (16, 2), "b": (16, 1),
            "u": (L, 8 if L == 16 else L),
        }[c]
    return szof


KW = {1: "byte", 2: "word", 4: "dword", 8: "qword", 10: "tword", 16: "oword", 32: "yword", 64: "zword"}


def gen():
    lines = []
    rows = [l.rstrip("\n").split("\t") for l in open(tab)]
    for r in rows:
        map_, pp, op, name, ops, modes, w, evw, m3, grp, l, e, rnd, cmp_ = r
        modes = int(modes)
        e = int(e); rnd = int(rnd); cmp_ = int(cmp_)
        names = name.split("|")
        wvars = [None]
        if "|" in name:
            wvars = [False, True]
        elif w != "-":
            wvars = [w == "1"]
        elif evw != "-":
            wvars = [evw == "1"]
        for mode in (LEG, VEX, EVX):
            if not modes & mode:
                continue
            for wv in wvars:
                nm = names[1 if (wv and len(names) > 1) else 0]
                if mode != LEG and not nm.startswith(("v", "k")):
                    nm = "v" + nm
                if not nm:
                    continue
                if not ops:
                    if mode == VEX:
                        lines.append(nm)
                    elif mode == LEG:
                        lines.append(nm)
                    continue
                Ls = [16] if mode == LEG else ([16, 32] if mode == VEX else [16, 32, 64])
                if l != "-":
                    Ls = [16 if l == "0" else 32]
                for L in Ls:
                    for variant in range(6 if mode != EVX else 9):
                        s = fmt(nm, ops, mode, L, bool(wv), variant, m3, cmp_, rnd, e, grp)
                        if s:
                            lines.append(s)
    lines += x87_lines()
    return sorted(set(lines), key=lines.index)


def x87_lines():
    L = []
    arith = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"]
    iar = ["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"]
    for m in ("[rax]", "[rbx+rcx*8+0x20]", "[r9]", "[rsp+0x100]"):
        for a in arith:
            L += [f"{a} dword {m}", f"{a} qword {m}"]
        for a in iar:
            L += [f"{a} word {m}", f"{a} dword {m}"]
        L += [f"fld dword {m}", f"fld qword {m}", f"fld tword {m}", f"fst dword {m}", f"fst qword {m}",
              f"fstp dword {m}", f"fstp qword {m}", f"fstp tword {m}", f"fild word {m}", f"fild dword {m}",
              f"fild qword {m}", f"fist word {m}", f"fist dword {m}", f"fistp word {m}", f"fistp dword {m}",
              f"fistp qword {m}", f"fisttp word {m}", f"fisttp dword {m}", f"fisttp qword {m}",
              f"fbld tword {m}", f"fbstp tword {m}", f"fldcw word {m}", f"fnstcw word {m}", f"fnstsw word {m}",
              f"fldenv {m}", f"fnstenv {m}", f"frstor {m}", f"fnsave {m}"]
    for i in range(8):
        st = f"st{i}"
        for a in ("fadd", "fmul", "fsub", "fsubr", "fdiv", "fdivr"):
            L += [f"{a} st0, {st}", f"{a} {st}, st0"]
        L += [f"fcom {st}", f"fcomp {st}", f"fld {st}", f"fxch {st}", f"ffree {st}", f"fst {st}", f"fstp {st}",
              f"fucom {st}", f"fucomp {st}", f"fucomi st0, {st}", f"fcomi st0, {st}", f"fucomip st0, {st}",
              f"fcomip st0, {st}", f"faddp {st}, st0", f"fmulp {st}, st0", f"fsubp {st}, st0", f"fsubrp {st}, st0",
              f"fdivp {st}, st0", f"fdivrp {st}, st0"]
        for c in ("b", "e", "be", "u", "nb", "ne", "nbe", "nu"):
            L.append(f"fcmov{c} st0, {st}")
    L += [x for x in ("fnop fchs fabs ftst fxam fld1 fldl2t fldl2e fldpi fldlg2 fldln2 fldz f2xm1 fyl2x fptan "
                      "fpatan fxtract fprem1 fdecstp fincstp fprem fyl2xp1 fsqrt fsincos frndint fscale fsin fcos "
                      "fucompp fcompp fnclex fninit").split()]
    L += ["fnstsw ax"]
    return L


def fmt(nm, ops, mode, L, w, variant, m3, cmp_, rnd, e, grp):
    toks = ops.split()
    if mode == LEG:
        toks = [t for t in toks if t[0] not in "HJ"]
    use_mem = variant % 2 == 1
    if m3 == "1":
        use_mem = False
    if m3 == "0":
        use_mem = True
    # tokens that force register or memory
    if any(t[0] in "UNRS" and t[0] != "S" for t in toks if t[0] in "UNR"):
        use_mem = False
    if any(t[0] == "M" for t in toks):
        use_mem = True
    regset = [LOW, HIGH, UPPER][min(variant // 3, 2) if mode == EVX else min(variant // 2, 1)]
    if mode != EVX and regset is UPPER:
        regset = HIGH
    mem = MEMS[(variant // 2) % len(MEMS)] if mode != EVX else MEMS[variant % len(MEMS)]
    evex_mask = mode == EVX and variant in (4, 5, 8)
    bcst = mode == EVX and variant in (6, 7) and use_mem and e
    rr = mode == EVX and variant in (6, 7) and not bcst and rnd
    if mode == EVX and variant == 6 and e:
        use_mem = True
        bcst = True
    if mode == EVX and variant == 7 and rnd:
        use_mem = False
        bcst = False
        rr = True
    ri = 0
    out = []
    regs = list(regset)

    def nextreg():
        nonlocal ri
        r = regs[ri % len(regs)]
        ri += 1
        return r

    def sizes(c):
        return {
            "l": (L, L), "x": (16, 16), "m": (16, 16), "y": (32, 32), "z": (64, 64),
            "h": (16 if L <= 32 else 32, L // 2), "q": (16, max(L // 4, 1)), "o": (16, max(L // 8, 1)),
            "s": (16, 4), "d": (16, 8), "w": (16, 2), "b": (16, 1),
            "u": (L, 8 if L == 16 else L),
        }[c]

    mem_used = False
    if rr:
        L = 64
    for t in toks:
        k, c = t[0], t[1] if len(t) > 1 else "l"
        if k in "VHW U M".replace(" ", ""):
            if k == "H":
                out.append(vec(sizes(c)[0], nextreg()))
                continue
            if k == "V":
                out.append(vec(sizes(c)[0], nextreg()))
                continue
            rsz, msz = sizes(c) if c != "k" else (16, 16)
            if c == "k":
                out.append("k" + str(nextreg() % 8))
                continue
            if k == "M" or (k == "W" and use_mem):
                if bcst:
                    mtxt = f"{KW[e]} {mem}"
                    n = (msz if True else 0) // e
                    out.append(f"{mtxt}{{1to{n}}}")
                else:
                    out.append(f"{KW.get(msz, '')} {mem}".strip())
                mem_used = True
            else:
                out.append(vec(rsz, nextreg()))
        elif k == "G":
            by = 8 if (c == "q" or (c == "r" and w)) else 4
            out.append(["rax", "rcx", "rdx", "rbx", "rsi", "rdi", "r8", "r9"][nextreg() % 8] if by == 8 else ["eax", "ecx", "edx", "ebx", "esi", "edi", "r8d", "r9d"][nextreg() % 8])
        elif k == "B":
            by = 8 if (c == "r" and w) else 4
            out.append(["rcx", "rdx", "rbx", "rsi"][nextreg() % 4] if by == 8 else ["ecx", "edx", "ebx", "esi"][nextreg() % 4])
        elif k in "ER":
            by = 8 if (c == "q" or (c == "r" and w)) else 4
            if k == "E" and use_mem:
                msz = {"r": 8 if w else 4, "q": 8, "b": 1, "w": 2}.get(c, 4)
                out.append(f"{KW[msz]} {mem}")
                mem_used = True
            else:
                out.append(["rax", "rcx", "rdx", "rbx", "rsi", "rdi"][nextreg() % 6] if by == 8 else ["eax", "ecx", "edx", "ebx", "esi", "edi"][nextreg() % 6])
        elif k == "P":
            out.append("mm" + str(nextreg() % 8))
        elif k in "NQ":
            if k == "Q" and use_mem:
                out.append(f"qword {mem}")
                mem_used = True
            else:
                out.append("mm" + str(nextreg() % 8))
        elif k == "K":
            out.append("k" + str(1 + nextreg() % 7))
        elif k == "J":
            out.append("k" + str(nextreg() % 8))
        elif k == "k":
            if use_mem:
                out.append(f"{KW[{'b':1,'w':2,'d':4,'q':8}[c]]} {mem}")
            else:
                out.append("k" + str(nextreg() % 8))
        elif k == "Z":
            out.append("xmm0")
        elif k == "S":
            out.append(vec(L, 4 + nextreg() % 4))
        elif k == "I":
            pass
    # EVEX mask decoration on destination
    if mode == EVX and evex_mask and out and not toks[0].startswith("K"):
        out[0] += "{k1}" + ("{z}" if variant in (5, 8) and not mem_used_dest(toks) else "")
    elif mode == EVX and evex_mask and toks[0].startswith("K"):
        out[0] += "{k2}"
    if rr:
        out.append("{rn-sae}" if rnd == 1 else "{sae}")
    imm = [t for t in toks if t[0] == "I"]
    if imm:
        v = {1: ["0", "2", "9"], 2: ["0", "1", "5"], 3: ["0", "17", "1"]}.get(cmp_, ["0x1b", "7", "0x80"])
        out.append(v[variant % 3])
    if grp != "-" and len(toks) > 0:
        pass
    if grp != "-" and toks and toks[0][0] in "NH" and not imm:
        pass
    return nm + " " + ", ".join(out)


def mem_used_dest(toks):
    return toks[0][0] in "WM" or (toks[0][0] == "k")


def main():
    lines = gen()
    cur = list(lines)
    good = []
    for attempt in range(8):
        src = "bits 64\ndefault abs\n" + "".join(f"{x}\nalign 16, db 0xcc\n" for x in cur)
        # line numbers: header 2 lines, each insn 2 lines
        p = os.path.join(work, "c.asm")
        open(p, "w").write(src)
        r = subprocess.run(["nasm", "-f", "bin", "-o", os.path.join(work, "c.bin"), "-l", os.path.join(work, "c.lst"), p],
                           capture_output=True, text=True)
        errs = set(int(m.group(1)) for m in re.finditer(r"c\.asm:(\d+): error", r.stderr))
        if not errs:
            break
        bad = set((n - 3) // 2 for n in errs)
        cur = [x for i, x in enumerate(cur) if i not in bad]
        print("dropped", len(bad), "lines nasm rejected", file=sys.stderr)
    data = open(os.path.join(work, "c.bin"), "rb").read()
    lst = open(os.path.join(work, "c.lst")).read().splitlines()
    start, end = {}, {}
    for ln in lst:
        m = re.match(r"\s*(\d+)\s+([0-9A-F]{8})\s", ln)
        if not m:
            continue
        lineno = int(m.group(1))
        if lineno < 3:
            continue
        d = start if (lineno - 3) % 2 == 0 else end
        d.setdefault(lineno, int(m.group(2), 16))
    slots = []
    for lineno in sorted(start):
        e_ = end.get(lineno + 1)
        if e_ is not None:
            slots.append((start[lineno], e_ - start[lineno], lineno))
    dis = subprocess.run(["objdump", "-D", "-b", "binary", "-mi386:x86-64", "-M", "intel", os.path.join(work, "c.bin")],
                         capture_output=True, text=True).stdout
    od = {}
    for ln in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.*)$", ln)
        if m:
            od[int(m.group(1), 16)] = m.group(3)
    rows = []
    for idx, (off, ln_, lineno) in enumerate(slots):
        src = cur[idx] if idx < len(cur) else None
        if src is None:
            continue
        ob = data[off:off + ln_]
        d = od.get(off, "")
        d = re.sub(r"\s+#.*$", "", d).strip()
        d = d.replace("{evex} ", "", 1)
        parts = d.split(None, 1)
        mn = parts[0] if parts else ""
        opr = parts[1] if len(parts) > 1 else ""
        if mn.endswith("lddqu"):
            opr = opr.replace("[", ("YMMWORD" if "ymm" in opr else "XMMWORD") + " PTR [")
        rows.append((ob.hex(), mn, opr, src))
    with open(out, "w", newline="\n") as f:
        for r in rows:
            f.write("\t".join(r) + "\n")
    print(len(rows), "rows", file=sys.stderr)


main()
