import subprocess, json, sys, glob, os
nm='C:/Tools/mingw64/bin/nm.exe'
# usage: boundary_vs_symbols.py <ghidrust.exe> <fixture-dir>   (fixtures from build_fixtures.sh)
G=sys.argv[1] if len(sys.argv)>1 else './ghidrust.exe'
FX=sys.argv[2] if len(sys.argv)>2 else 'fx'
def truth(exe):
    out=subprocess.run([nm,'-n',exe],capture_output=True,text=True).stdout
    s={}
    for l in out.splitlines():
        p=l.split()
        if len(p)==3 and p[1] in 'Tt' and (p[2]!='.text' and not p[2].startswith('.l_')):
            s.setdefault(int(p[0],16),p[2])
    return s
rows=[]
for exe in sorted(glob.glob(FX+'/z_*.exe')):
    t=truth(exe)
    r=subprocess.run([G,'analyze',exe,'--analyzer','Function Start Search','--json'],capture_output=True,text=True)
    j=json.loads(r.stdout)
    fs=j['results'][0]['functions']
    found={f['entry']:f for f in fs}
    miss=sorted(set(t)-set(found)); extra=sorted(set(found)-set(t))
    kinds={}
    for e in extra: kinds[found[e]['seed_kind']]=kinds.get(found[e]['seed_kind'],0)+1
    print(f"{os.path.basename(exe)}: truth={len(t)} found={len(found)} hit={len(set(t)&set(found))} missing={len(miss)} extra={len(extra)} extra_kinds={kinds}")
    near=0
    for e in extra:
        if any(0<e-m<=0x40 for m in miss): near+=1
    ex_not_near=[e for e in extra if not any(0<e-m<=0x40 for m in miss)]
    print(f"   extras within 0x40 after a missing true start (misaligned prologue seeds): {near}; other extras: {[(hex(e),found[e]['seed_kind'],t.get(e)) for e in ex_not_near][:5]}")
