# CLI reference

Moved from the README. Run `ghidrust --help` for the authoritative usage text.

```bash
ghidrust load sample.exe --json                 # format, sections, entry point
ghidrust analyzers                              # list analyzers
ghidrust analyze sample.exe --json              # run Auto Analysis
ghidrust imports sample.exe --dll kernel32.dll
ghidrust strings sample.exe --filter http --limit 20
ghidrust xrefs sample.exe --string "error"
ghidrust disasm sample.exe --addr 0x140001000 --count 40 --pretty
ghidrust function-at sample.exe --addr 0x140001000
ghidrust list-functions sample.exe --json            # JSONL manifest, one function per line
ghidrust decompile sample.exe --addr 0x140001000     # typed pseudo-C
```

Projects keep imported files and analysis results:

```bash
ghidrust project create ./proj --name demo
ghidrust project import ./proj sample.exe
ghidrust project analyze ./proj
ghidrust project export ./proj
```

Add `--json` to most commands for machine-readable output.

`ghidrust list-functions <path> [-out FILE] [-json]` prints every function found by the `Function Start Search` analyzer (the same discovery used by `analyze` and `function-at`), sorted by entry address. With `-json` the output is JSONL, one object per line, with fields `entry` and `end` (hex strings), `name` and `size` (bytes):

```json
{"entry":"0x140001000","end":"0x140001008","name":"FUN_140001000","size":8}
```

Without `-json` it prints `functions: N` followed by one line per function. `-out FILE` also writes the same text to a file. Exit code 2 for a missing argument, 1 for an unreadable binary.
