# Runs inside the gsudo Medium child (via run-at-medium.ps1): starts one program the way a double-click does, without
# waiting for it, and records the started process's id and creation time (a FILETIME, UTC), for a parent that cannot
# read a de-elevated child's output directly. The creation time tells the process from a later one given its id.
#
# The parent names the program in HOLE_START_DETACHED_EXE and the record in HOLE_START_DETACHED_RESULT. This writes the
# record as UTF-8 JSON and exits 0; any other exit is this script's own failure, and there is then no record.
$ErrorActionPreference = 'Stop'
foreach ($name in 'HOLE_START_DETACHED_EXE', 'HOLE_START_DETACHED_RESULT') {
  if ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($name))) {
    throw "$name not set in the de-elevated child (env did not forward)"
  }
}
# The shell's launch, as Explorer's is: the process is not tied to this script's console or lifetime.
$process = Start-Process -FilePath $env:HOLE_START_DETACHED_EXE -PassThru
$record = [ordered]@{ pid = $process.Id; created = $process.StartTime.ToFileTimeUtc() }
[IO.File]::WriteAllText($env:HOLE_START_DETACHED_RESULT, ($record | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
exit 0
