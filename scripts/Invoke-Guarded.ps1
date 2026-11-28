<#
Run one command under memory_guard.py (4 GiB job cap) while holding the
machine-wide mutex Global\RustStudioGhidrustMemTest, so only one protected job
runs at a time across agents. Exit code = guard exit code (non-zero on
MEMORY_CAP_HIT / timeout). Usage:
  Invoke-Guarded.ps1 [-Timeout 900] [-Cwd dir] [-Log file] cmd args...  (PowerShell eats a bare "--")
#>
# Options (leading): -Timeout N, -Cwd dir, -Log file, -MemoryGiB N. Parsed by hand
# so the guarded command's own arguments are never bound to script parameters.
$Timeout = 900; $Cwd = (Get-Location).Path; $Log = ''; $MemoryGiB = 4
$i = 0
while ($i -lt $args.Count -and $args[$i] -in '-Timeout','-Cwd','-Log','-MemoryGiB') {
  switch ($args[$i]) {
    '-Timeout' { $Timeout = [int]$args[$i+1] } '-Cwd' { $Cwd = $args[$i+1] }
    '-Log' { $Log = $args[$i+1] } '-MemoryGiB' { $MemoryGiB = [int]$args[$i+1] }
  }
  $i += 2
}
$Cmd = @($args[$i..($args.Count-1)])
$guard = 'C:\Tools\Reverse\Ghidrust-w-mem\tools\memory_guard.py'
if ($Cmd.Count -eq 0) { throw 'no command' }
$m = New-Object System.Threading.Mutex($false, 'Global\RustStudioGhidrustMemTest')
try { [void]$m.WaitOne() } catch [System.Threading.AbandonedMutexException] {}
try {
  $a = @($guard, '--memory-gib', $MemoryGiB, '--timeout', $Timeout, '--cwd', $Cwd)
  if ($Log) { $a += @('--log', $Log) }
  & python @a -- @Cmd
  $rc = $LASTEXITCODE
} finally { $m.ReleaseMutex() }
exit $rc
