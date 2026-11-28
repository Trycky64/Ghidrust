#!/bin/sh
# Build the zlib+zpipe mingw fixtures used by docs/PE_FUNCTION_BOUNDARY_AUDIT.md.
# Usage: build_fixtures.sh <zlib-source-dir> <out-dir>   (needs mingw gcc, nm on PATH)
S="$1"; F="$2"; mkdir -p "$F"
SRC="$S/adler32.c $S/compress.c $S/crc32.c $S/deflate.c $S/gzclose.c $S/gzlib.c $S/gzread.c $S/gzwrite.c $S/infback.c $S/inffast.c $S/inflate.c $S/inftrees.c $S/trees.c $S/uncompr.c $S/zutil.c $S/examples/zpipe.c"
for O in O0 O1 O2 O3 Os; do
  gcc -$O -w -I"$S" -o "$F/z_${O}_pdata.exe" $SRC
  gcc -$O -w -I"$S" -fno-asynchronous-unwind-tables -fno-unwind-tables -o "$F/z_${O}_nopdata.exe" $SRC
done
# Truth: T/t symbols excluding the .text section symbol and assembler labels (.l_*).
# `.weak.*` stubs are real functions and stay in the truth set.
for f in "$F"/z_*.exe; do
  nm -n "$f" | awk '($2=="T"||$2=="t") && $3!=".text" && $3 !~ /^\.l_/ {print $1}' | sort -u > "${f%.exe}.truth"
done
# Record the exact toolchain and flags next to the binaries.
{ gcc --version | head -1
  echo "flags (pdata):   -\$O -w -I<zlib>   O in O0 O1 O2 O3 Os"
  echo "flags (nopdata): -\$O -w -I<zlib> -fno-asynchronous-unwind-tables -fno-unwind-tables"
  echo "sources: $SRC"; } > "$F/BUILD_FLAGS.txt"
