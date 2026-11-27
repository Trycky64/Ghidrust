import json,re,bisect,sys,subprocess,collections
name=sys.argv[1]
j=json.load(open(name+'.json'))['results'][0]['functions']
ins={}
calls=collections.Counter(); jmps=collections.Counter()
rx=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
for l in open(name+'.dis',errors='replace'):
    m=rx.match(l)
    if not m: continue
    a=int(m.group(1),16); mn=m.group(2); ops=m.group(3).strip()
    ins[a]=(mn,ops)
    if mn=='call':
        mm=re.match(r'^0x([0-9a-f]+)',ops)
        if mm: calls[int(mm.group(1),16)]+=1
    elif mn.startswith('j'):
        mm=re.match(r'^0x([0-9a-f]+)',ops)
        if mm: jmps[int(mm.group(1),16)]+=1
addrs=sorted(ins)
pd=sorted((f['entry'],f['end']) for f in j if f['seed_kind']=='pdata')
pds=[p[0] for p in pd]
allf=sorted((f['entry'],f['end'],f['seed_kind']) for f in j)
truth={}
if name.startswith('sqlite'):
    out=subprocess.run(['C:/Tools/mingw64/bin/nm.exe','-n',name],capture_output=True,text=True).stdout
    for l in out.splitlines():
        p=l.split()
        if len(p)==3 and p[1] in 'Tt': truth.setdefault(int(p[0],16),p[2])
def overlaps_pdata(e,end):
    i=bisect.bisect_right(pds,e)-1
    for k in (i,i+1):
        if 0<=k<len(pd) and pd[k][0]!=e and pd[k][0]<end and e<pd[k][1]: return pd[k]
    return None
PAD={'int3','nop','ud2','ret','jmp','xchg','data16','cs','lea'}
def prev_ok(e):
    i=bisect.bisect_left(addrs,e)
    if i==0: return 'no-prev'
    p=addrs[i-1]
    if i<len(addrs) and addrs[i]!=e: return 'not-insn-boundary'
    mn=ins[p][0]
    if mn in ('ret','jmp','int3','ud2'): return 'after-terminator'
    if mn.startswith('nop') or mn=='xchg' or mn=='data16' or (mn=='lea' and 'rsi' in ins[p][1] and '[rsi' in ins[p][1]) or (mn.startswith('cs')): return 'after-padding'
    return 'after-'+mn
cat=collections.Counter(); samples=collections.defaultdict(list)
rows=[]
for f in j:
    if f['seed_kind']=='pdata': continue
    e,end,k=f['entry'],f['end'],f['seed_kind']
    ov=overlaps_pdata(e,end)
    # overlap with other non-pdata
    ovn=[x for x in allf if x[0]!=e and x[0]<end and e<x[1] and x[2]!='pdata']
    pv=prev_ok(e)
    first=ins.get(e,('?',''))
    # last insn in range
    i=bisect.bisect_left(addrs,end)
    last=ins[addrs[i-1]][0] if i>0 else '?'
    nc=calls.get(e,0); nj=jmps.get(e,0)
    sym=truth.get(e)
    if k=='import_thunk':
        ok = first[0]=='jmp' and ('rip' in first[1] or '*' in first[1] or 'QWORD' in first[1].upper() or True)
        c='true: IAT thunk' if first[0]=='jmp' and not ov and not ovn else 'check thunk'
    else:
        if ov: c='overlap: inside/over pdata function'
        elif ovn: c='duplicate/overlap with other discovered entry'
        elif sym: c='true: matches symbol table'
        elif (nc+nj)>=1 and pv in ('after-terminator','after-padding'): c='true (evidence: direct refs + boundary after terminator/padding)'
        elif (nc+nj)>=1: c='weak: refs but prev='+pv
        else: c='probable FP: no refs, prev='+pv
    cat[(k,c)]+=1
    rows.append((e,end,k,c,pv,first,last,nc,nj,sym))
    if len(samples[(k,c)])<4: samples[(k,c)].append((hex(e),hex(end-e),pv,first,last,nc,nj,sym))
for (k,c),n in sorted(cat.items()): print(f'{n:5} {k:13} {c}')
print('total non-pdata',sum(cat.values()))
for key,v in samples.items():
    print(key)
    for s in v: print('   ',s)
json.dump(rows,open(name+'.audit.json','w'))
