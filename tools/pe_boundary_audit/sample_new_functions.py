#!/usr/bin/env python3
"""Audit functions that a campaign run found but a baseline run did not.

usage: sample_new_functions.py --pe X.exe --campaign new.jsonl --baseline old.jsonl
                               [--n 40] [--seed 7] [--objdump PATH] [--nm PATH] [--out out.json]

new = addresses in campaign jsonl and not in baseline jsonl. For a seeded random
sample of n (all of them if n<=0) the script gathers independent evidence
(pefile + objdump, not the analyzer) and classifies each as:
  legitimate_thunk     first insn is jmp [rip+d] and the slot is an import-table slot
  legitimate_function  nm symbol, or direct call/jmp reference(s) and entry on an
                       instruction boundary right after ret/jmp/int3/padding
  duplicate_overlap    entry strictly inside a .pdata range
  discovery_error      entry is not on a linear-disassembly instruction boundary
  false_positive       no references and no symbol, entry not after a terminator/padding
  unproven             refs exist but previous instruction is not a terminator/padding
"""
import argparse, bisect, collections, json, random, re, subprocess, sys
import pefile

ap = argparse.ArgumentParser()
ap.add_argument('--pe', required=True); ap.add_argument('--campaign', required=True)
ap.add_argument('--baseline', required=True); ap.add_argument('--n', type=int, default=40)
ap.add_argument('--seed', type=int, default=7)
ap.add_argument('--objdump', default='C:/Tools/mingw64/bin/objdump.exe')
ap.add_argument('--nm', default='C:/Tools/mingw64/bin/nm.exe'); ap.add_argument('--out')
a = ap.parse_args()

def addrs(p):
    return {int(json.loads(l)['address'], 16) for l in open(p, encoding='utf8') if l.strip()}
new = sorted(addrs(a.campaign) - addrs(a.baseline))

pe = pefile.PE(a.pe); base = pe.OPTIONAL_HEADER.ImageBase
pd = sorted((base + r.struct.BeginAddress, base + r.struct.EndAddress) for r in
            pe.DIRECTORY_ENTRY_EXCEPTION) if hasattr(pe, 'DIRECTORY_ENTRY_EXCEPTION') else []
pds = [p[0] for p in pd]
iat = set()
for d in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    for i in d.imports: iat.add(i.address)

dis = subprocess.run([a.objdump, '-d', '-M', 'intel', '--no-show-raw-insn', a.pe],
                     capture_output=True, text=True, errors='replace').stdout
rx = re.compile(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$')
ins = {}; calls = collections.Counter(); jmps = collections.Counter()
for l in dis.splitlines():
    m = rx.match(l)
    if not m: continue
    ad = int(m.group(1), 16); mn = m.group(2); ops = m.group(3).split('#')[0].strip()
    ins[ad] = (mn, ops)
    if mn in ('call', 'jmp') or mn.startswith('j'):
        mm = re.match(r'^(?:0x)?([0-9a-f]+)\b', ops)
        if mm and not ops.startswith(('QWORD', '[', 'DWORD')):
            (calls if mn == 'call' else jmps)[int(mm.group(1), 16)] += 1
order = sorted(ins)
syms = {}
for l in subprocess.run([a.nm, '-n', a.pe], capture_output=True, text=True).stdout.splitlines():
    p = l.split()
    if len(p) == 3 and p[1] in 'Tt': syms[int(p[0], 16)] = p[2]
newset = set(new)

def pdata_inside(e):
    i = bisect.bisect_right(pds, e) - 1
    return 0 <= i < len(pd) and pd[i][0] < e < pd[i][1]

def prev_kind(e):
    i = bisect.bisect_left(order, e)
    if i == 0: return 'none'
    mn = ins[order[i - 1]][0]
    if mn in ('ret', 'jmp', 'int3', 'ud2'): return 'terminator'
    if mn.startswith('nop') or mn in ('xchg', 'data16', 'cs') or mn.startswith('nop'): return 'padding'
    return 'other:' + mn

def classify(e):
    f = ins.get(e)
    ev = dict(addr=hex(e), first=f, calls=calls.get(e, 0), jmps=jmps.get(e, 0),
              prev=prev_kind(e) if f else None, sym=syms.get(e))
    if f is None: return 'discovery_error', ev
    if pdata_inside(e): return 'duplicate_overlap', ev
    j = bisect.bisect_left(order, e)
    if f[0] == 'rex.W' and f[1].startswith('jmp'): f = ('jmp', f[1][3:].strip())
    if f[0] == 'jmp' and 'rip' in f[1]:
        m = re.search(r'\[rip\+0x([0-9a-f]+)\]', f[1])
        nxt = order[j + 1] if j + 1 < len(order) else None
        slot = (nxt + int(m.group(1), 16)) if (m and nxt) else None
        ev['iat_slot'] = hex(slot) if slot else None
        if slot in {base + (x - base) for x in iat}: return 'legitimate_thunk', ev
    if e in syms: return 'legitimate_function', ev
    refs = ev['calls'] + ev['jmps']
    if refs and ev['prev'] in ('terminator', 'padding'): return 'legitimate_function', ev
    if refs: return 'unproven', ev
    return 'false_positive', ev

rnd = random.Random(a.seed)
sample = new if a.n <= 0 or a.n >= len(new) else sorted(rnd.sample(new, a.n))
res = collections.Counter(); rows = []
for e in sample:
    c, ev = classify(e); res[c] += 1; rows.append(dict(cls=c, **ev))
print(f'pe={a.pe}\nnew_total={len(new)} sample={len(sample)} seed={a.seed}')
for k, v in sorted(res.items()): print(f'  {k}: {v}')
for r in rows:
    if r['cls'] not in ('legitimate_thunk', 'legitimate_function'): print('  REVIEW', r)
if a.out: json.dump(dict(new_total=len(new), sample=len(sample), counts=res, rows=rows), open(a.out, 'w'), indent=1)
