#!/usr/bin/env python3
"""Compile fixtures.c with mingw gcc at several -O levels and dump one raw
.bin per function (exact section bytes) plus a manifest, for semantic_cf."""
import struct, subprocess, sys, os, pathlib
src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
gcc = sys.argv[3] if len(sys.argv) > 3 else "gcc"
out.mkdir(parents=True, exist_ok=True)
variants = {}
for o in ["-O0", "-O1", "-O2", "-O3", "-Os"]:
    variants[o[1:]] = [o]
    variants[o[1:] + "nj"] = [o, "-fno-jump-tables"]
man = []
for tag, fl in variants.items():
    obj = out / f"fx_{tag}.o"
    subprocess.check_call([gcc, "-c", "-m64", "-ffunction-sections", "-fno-asynchronous-unwind-tables",
        "-fno-reorder-blocks-and-partition", "-fno-ident", *fl, str(src), "-o", str(obj)])
    d = obj.read_bytes()
    nsec = struct.unpack_from("<H", d, 2)[0]
    optsz = struct.unpack_from("<H", d, 16)[0]
    symptr, nsym = struct.unpack_from("<II", d, 8)
    strtab = symptr + 18 * nsym
    for i in range(nsec):
        o = 20 + optsz + 40 * i
        name = d[o:o+8].rstrip(b"\0").decode()
        if name.startswith("/"):
            so = strtab + int(name[1:])
            name = d[so:d.index(bytes(1), so)].decode()
        size, ptr = struct.unpack_from("<II", d, o + 16)
        if name.startswith(".text"):
            fn = name[6:]
            if fn.startswith("f_") and size:
                p = out / f"{tag}__{fn}.bin"
                p.write_bytes(d[ptr:ptr+size])
                man.append(f"{tag}__{fn}")
(out / "manifest.txt").write_text("\n".join(man) + "\n")
print(len(man), "functions")
