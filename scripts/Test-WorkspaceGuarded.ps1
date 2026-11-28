<#
Workspace tests, strictly sequential: for each crate build its test
binaries under the build mutex (outside the guard), then run that crate's tests
as its own guarded job (single protected job at a time via
Invoke-Guarded.ps1). Fails (exit 1) if any crate fails or hits the cap.
#>
param([string]$Root = (Split-Path $PSScriptRoot -Parent), [string]$LogDir = "$env:TEMP\ghidrust-ws-tests", [int]$Timeout = 900)
New-Item -ItemType Directory -Force $LogDir | Out-Null
function Invoke-Build([string]$pkg) {
  $b = New-Object System.Threading.Mutex($false, 'Global\RustStudioGhidrustBuild')
  try { [void]$b.WaitOne() } catch [System.Threading.AbandonedMutexException] {}
  try { Push-Location $Root; cargo test -j 4 -p $pkg --no-run; $rc = $LASTEXITCODE; Pop-Location } finally { $b.ReleaseMutex() }
  return $rc
}
$crates = (cargo metadata --no-deps --format-version 1 --manifest-path "$Root\Cargo.toml" | ConvertFrom-Json).packages.name | Sort-Object
$fail = 0
foreach ($c in $crates) {
  # `cargo test -p X` unifies features differently from `--workspace`, so build
  # exactly what the guarded run will execute; otherwise rustc runs inside the
  # 4 GiB job (measured 3.4-3.7 GiB for cli/batch) instead of the tests.
  $brc = Invoke-Build $c
  if ($brc -ne 0) { Write-Host "BUILD_FAIL $c $brc"; $fail = 1; continue }
  $log = "$LogDir\$c.guard.jsonl"
  & "$PSScriptRoot\Invoke-Guarded.ps1" -Timeout $Timeout -Cwd $Root -Log $log cargo test -j 4 -p $c
  $rc = $LASTEXITCODE
  Write-Host "CRATE $c rc=$rc"
  if ($rc -ne 0) { $fail = 1 }
}
exit $fail
