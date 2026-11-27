import pefile,re,bisect,collections,struct,json
pe=pefile.PE('python311.dll'); base=pe.OPTIONAL_HEADER.ImageBase
data=pe.get_memory_mapped_image()
exc=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
rf=[]
for o in range(0,exc.Size,12):
    b,e,u=struct.unpack_from('<III',data,exc.VirtualAddress+o)
    if b==0: continue
    fl=data[u]>>3 if u<len(data) else 0
    rf.append((base+b,base+e,fl&4!=0))
rf.sort(); begins=[r[0] for r in rf]; bset=set(begins)
ins={}; refs=collections.defaultdict(list)  # target -> [(src,kind)]
rx=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
cur_owner=None
for l in open('python311.dll.dis',errors='replace'):
    m=rx.match(l)
    if not m: continue
    a=int(m.group(1),16); mn=m.group(2); ops=m.group(3).strip()
    ins[a]=(mn,ops)
addrs=sorted(ins)
def owner(a):
    i=bisect.bisect_right(begins,a)-1
    if i>=0 and rf[i][0]<=a<rf[i][1]: return rf[i]
    # overlapping earlier ranges
    return None
for a in addrs:
    mn,ops=ins[a]
    if mn=='call' or mn=='jmp':
        mm=re.match(r'^0x([0-9a-f]+)$',ops.split()[0]) if ops else None
        if mm:
            t=int(mm.group(1),16); refs[t].append((a,mn))
inside={t:v for t,v in refs.items() if t not in bset and owner(t) and owner(t)[0]!=t}
# call/tail refs from *other* pdata functions, mimic: calls (+tail jmps leaving owner)
cat=collections.defaultdict(list); nref=0
for t,v in inside.items():
    o=owner(t)
    callers=[(s,k) for s,k in v if not (o[0]<=s<o[1])]  # sources outside the owner => real inter-function refs
    internal=[(s,k) for s,k in v if (o[0]<=s<o[1])]
    calls_out=[x for x in callers if x[1]=='call']
    jmps_out=[x for x in callers if x[1]=='jmp']
    if not callers: continue   # jmp/call inside owner only = internal label, not a discovery candidate unless call
    nref+=len(callers)
    bnd=t in ins
    i=bisect.bisect_left(addrs,t); prev=ins[addrs[i-1]][0] if i>0 else ''
    if not bnd: c='target not an instruction boundary in linear sweep'
    elif calls_out and (prev in('ret','jmp','int3','ud2')): c='CALLed from other function, after ret/jmp/int3 inside pdata range (candidate separate entry)'
    elif calls_out: c='CALLed from other function, mid-body (prev=%s)'%('flow' )
    elif prev in('ret','jmp','int3','ud2'): c='jmp-only from other function, after terminator (cold/hot split or shared tail)'
    else: c='jmp-only from other function, mid-body (shared tail/ label)'
    cat[(c,o[2])].append(t)
print('pdata entries',len(rf),'chained',sum(1 for r in rf if r[2]))
print('unique targets strictly inside a pdata range, referenced from outside owner:',sum(len(v) for v in cat.values()),'refs',nref)
for (c,ch),v in sorted(cat.items(),key=lambda x:-len(x[1])): print(f'{len(v):6} owner_chained={ch} {c}')
json.dump({f'{c}|{ch}':[hex(x) for x in v[:20]] for (c,ch),v in cat.items()},open('py311_cat.json','w'),indent=1)
