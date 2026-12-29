<#
Rackhand dispatcher for Windows (design 7.3.7, D53, D91). sshd runs it as the forced command of the `rackhand` account, so the only
thing a hub's key can do on the machine is what this accepts: `<script-name> <json-args>`, for a script that ships in
`scripts\` and has a schema in `schemas\`. The arguments must be exactly the schema's parameters, each of its type and matching
its pattern as a whole; a string starting with `-` is refused, as on Linux (E51). Nothing is run through a shell.

  rackhand dispatch exit codes: 126 not a request, 127 no such script, 2 arguments refused, 1 the script failed,
  otherwise the script's own.

Built-ins, taking JSON too: `job-start`, `job-status` and `job-clean` run a script as a scheduled task of its own, so that a
dropped connection doesn't stop it (detached steps), and report on it the way the Linux wrapper does: `starting` until the
task's runner has recorded itself, `running` while that process lives, `exited` with the code it wrote, `lost` when it went
away without writing one (a reboot, the task ended, a crash; D231), and `not_started` when no runner came in time (D233).

Dot-sourced (`. dispatch.ps1`), it only defines its functions, for the tests.
#>
param(
    [string]$Root = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Rackhand'),
    [string]$Command = $env:SSH_ORIGINAL_COMMAND,
    # where detached jobs keep their files
    [string]$JobsDir = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Rackhand\jobs')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-Dispatch([int]$Code, [string]$Message) {
    [Console]::Error.WriteLine("rackhand dispatch: $Message")
    exit $Code
}

# A schema's value for one argument, converted to what the script is given, or a reason it is refused.
function Test-Argument([string]$Name, $Spec, $Value) {
    $text = $null
    switch ($Spec.type) {
        'string' {
            if ($Value -isnot [string]) { return @{ Error = "'$Name' must be a string" } }
            $text = $Value
        }
        'int' {
            if ($Value -is [string]) {
                if ($Value -notmatch '^[0-9]{1,9}$') { return @{ Error = "'$Name' must be a whole number" } }
                $text = $Value
            } elseif ($Value -is [int] -or $Value -is [long]) {
                if ($Value -lt 0) { return @{ Error = "'$Name' must not be negative" } }
                $text = [string]$Value
            } else {
                return @{ Error = "'$Name' must be a whole number" }
            }
        }
        'bool' {
            if ($Value -isnot [bool]) { return @{ Error = "'$Name' must be true or false" } }
            return @{ Value = $Value }
        }
        default { return @{ Error = "'$Name' has a type this dispatcher doesn't know" } }
    }
    if ($text.Length -gt 4096) { return @{ Error = "'$Name' is too long" } }
    if ($text -match '[\x00-\x1f\x7f]') { return @{ Error = "'$Name' holds a control character" } }
    if ($text.StartsWith('-')) { return @{ Error = "'$Name' may not start with -" } }
    if (-not [regex]::IsMatch($text, "^(?:$($Spec.pattern))$")) { return @{ Error = "'$Name' doesn't match what the script accepts" } }
    if ($Spec.type -eq 'int') { return @{ Value = [int]$text } }
    return @{ Value = $text }
}

# Checks a script name and its JSON arguments against the schema; returns the script's path and the validated arguments.
function Get-Call([string]$Name, [string]$Json) {
    if ($Name -notmatch '^[a-z][a-z0-9-]{0,63}$') { Stop-Dispatch 126 'not a script name' }
    $script = Join-Path $Root "scripts/$Name.ps1"
    $schemaPath = Join-Path $Root "schemas/$Name.json"
    if (-not (Test-Path -LiteralPath $script -PathType Leaf) -or -not (Test-Path -LiteralPath $schemaPath -PathType Leaf)) {
        Stop-Dispatch 127 "no such script: $Name"
    }
    try { $schema = Get-Content -LiteralPath $schemaPath -Raw | ConvertFrom-Json } catch { Stop-Dispatch 127 "the schema of $Name can't be read" }
    $given = [ordered]@{}
    if ($Json.Trim().Length -gt 0) {
        try { $parsed = $Json | ConvertFrom-Json } catch { Stop-Dispatch 2 'the arguments are not JSON' }
        if ($parsed -isnot [System.Management.Automation.PSCustomObject]) { Stop-Dispatch 2 'the arguments are not a JSON object' }
        foreach ($p in $parsed.PSObject.Properties) { $given[$p.Name] = $p.Value }
    }
    $wanted = @($schema.params.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($key in $given.Keys) {
        if ($wanted -notcontains $key) { Stop-Dispatch 2 "no such argument: $key" }
    }
    $call = [ordered]@{}
    # not `$name`: names are case-blind, and that would be `$Name`, the script's (D231)
    foreach ($param in $wanted) {
        if (-not $given.Contains($param)) { Stop-Dispatch 2 "missing argument: $param" }
        $checked = Test-Argument $param $schema.params.$param $given[$param]
        if ($checked.ContainsKey('Error')) { Stop-Dispatch 2 $checked.Error }
        $call[$param] = $checked.Value
    }
    return @{ Script = $script; Arguments = $call; Name = $Name }
}

function Invoke-Call($Call) {
    $arguments = $Call.Arguments
    $global:LASTEXITCODE = 0
    try {
        $output = & $Call.Script @arguments 2>&1 | Out-String -Width 220
    } catch {
        [Console]::Error.WriteLine("rackhand dispatch: $($Call.Name) failed: $($_.Exception.Message)")
        exit 1
    }
    [Console]::Out.Write($output)
    if ($global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }
    exit 0
}

# ---- detached jobs ---------------------------------------------------------------------------------------------------------

# How long a job waits for its runner, in seconds, before `job-status` gives it up, as on Linux (D233). Far longer than a busy
# machine takes to start one; giving up is safe in any case, since a runner that comes later runs nothing.
$StartLimit = 120

# Seconds since the machine started. Not the time of day, which may be set while a job waits.
function Get-UptimeSeconds { return [long][Math]::Floor([Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency) }

function Get-TaskName([string]$Job) { return 'Rackhand-' + ($Job -replace '/', '_') }

function Get-JobDirectory([string]$Job) {
    if ($Job -notmatch '^[A-Za-z0-9-]{1,64}/[A-Za-z0-9-]{1,64}$') { Stop-Dispatch 2 'not a job reference' }
    return Join-Path $JobsDir ($Job -replace '/', '_')
}

function Read-JobJson([string]$Json) {
    try { $body = $Json | ConvertFrom-Json } catch { Stop-Dispatch 2 'the arguments are not JSON' }
    if ($body -isnot [System.Management.Automation.PSCustomObject]) { Stop-Dispatch 2 'the arguments are not a JSON object' }
    return $body
}

function Quote-Single([string]$Text) { return "'" + $Text.Replace("'", "''") + "'" }

function Start-Job-Detached([string]$Json) {
    $body = Read-JobJson $Json
    $dir = Get-JobDirectory ([string]$body.job)
    $argsJson = if ($body.PSObject.Properties.Name -contains 'args') { $body.args | ConvertTo-Json -Compress } else { '{}' }
    $call = Get-Call ([string]$body.script) $argsJson
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $line = "$($call.Name) $argsJson"
    $file = { param($Name) Quote-Single (Join-Path $dir $Name) }
    # The runner first records which process it is (its pid and start time, as UTC ticks), so that `job-status` can tell
    # it still runs; then the step; then its exit code. Both records are written whole and renamed into place, so a poll
    # never reads half of one (D231). Its own record never replaces another: when there is one already, the job was given up
    # (D233) or has run, and it runs nothing. The move is tried again for a while, in case something else (a virus scanner)
    # holds the new file. This runs in Windows PowerShell 5.1 as SYSTEM.
    $runner = @(
        "Set-Content -LiteralPath $(& $file 'runner.tmp') -Value (`"`$PID `" + (Get-Process -Id `$PID).StartTime.ToUniversalTime().Ticks)"
        "`$claimed = `$false"
        "for (`$i = 0; -not `$claimed -and `$i -lt 25 -and -not (Test-Path -LiteralPath $(& $file 'runner.txt')); `$i++) {"
        "    try { [IO.File]::Move($(& $file 'runner.tmp'), $(& $file 'runner.txt')); `$claimed = `$true } catch { Start-Sleep -Milliseconds 200 }"
        "}"
        "if (-not `$claimed) { exit 1 }"
        "& $(Quote-Single $PSCommandPath) -Root $(Quote-Single $Root) -JobsDir $(Quote-Single $JobsDir) -Command $(Quote-Single $line) *> $(& $file 'out.txt')"
        "Set-Content -LiteralPath $(& $file 'exit.tmp') -Value `$LASTEXITCODE"
        "Move-Item -LiteralPath $(& $file 'exit.tmp') -Destination $(& $file 'exit.txt') -Force"
    ) -join "`r`n"
    Set-Content -LiteralPath (Join-Path $dir 'run.ps1') -Value $runner
    # Says this job's runner records itself, and since when it is waited for: until it has, the step is `starting`, not one
    # from an older dispatcher.
    Set-Content -LiteralPath (Join-Path $dir 'dispatched.txt') -Value (Get-UptimeSeconds)
    $name = Get-TaskName ([string]$body.job)
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $dir 'run.ps1') + '"')
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $name
    exit 0
}

# When a process started, as UTC ticks; $null when there is no such process, -1 when it lives but its start can't be read.
function Get-ProcessStart([int]$Id) {
    try { $process = Get-Process -Id $Id -ErrorAction Stop } catch { return $null }
    try { $start = $process.StartTime } catch { $start = $null }
    if ($null -eq $start) { return [long]-1 }
    return $start.ToUniversalTime().Ticks
}

# Whether the runner recorded in `runner.txt` ("<pid> <start ticks>") is still that process: the same pid with the same
# start time, so a pid taken by another process since (after a reboot) is not taken for it. Two reads of one process's
# start may differ by up to a second: exact on Windows, a few milliseconds apart on Linux, where .NET works it out from
# the boot time.
function Test-Runner([string]$Record) {
    $parts = @("$Record".Trim() -split '\s+')
    $id = 0; $ticks = [long]0
    if ($parts.Count -ne 2 -or -not [int]::TryParse($parts[0], [ref]$id) -or -not [long]::TryParse($parts[1], [ref]$ticks)) { return $false }
    $now = Get-ProcessStart $id
    if ($null -eq $now) { return $false }
    # it lives, and whether it is the same process can't be told: running, as before D231
    if ($now -eq -1) { return $true }
    return [Math]::Abs($now - $ticks) -le [long]10000000
}

# A file's whole text, or $null when it isn't there or can't be read just now.
function Read-JobFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return [IO.File]::ReadAllText($Path) } catch { return $null }
}

# The recorded exit code: @{ Code = <int or $null> } once the file holds one, $null while it isn't there (or, written by
# an older runner, is still being written).
function Read-JobExit([string]$Dir) {
    $text = Read-JobFile (Join-Path $Dir 'exit.txt')
    if ($null -eq $text) { return $null }
    $code = 0
    if ([int]::TryParse($text.Trim(), [ref]$code)) { return @{ Code = $code } }
    return @{ Code = $null; Partial = $true }
}

# The state of a job whose runner hasn't recorded itself: `starting` for $StartLimit after `job-start`, then `not_started`,
# recorded in the runner's place so that a runner that comes after all runs nothing (D233).
function Get-AwaitedState([string]$Dir) {
    $stamp = Join-Path $Dir 'dispatched.txt'
    $since = Read-JobFile $stamp
    if ($null -eq $since) { return 'starting' }
    $now = Get-UptimeSeconds
    $at = [long]0
    if (-not [long]::TryParse($since.Trim(), [ref]$at)) {
        # an older dispatcher's time of day: the wait counts from this poll
        try { [IO.File]::WriteAllText($stamp, [string]$now) } catch { }
        return 'starting'
    }
    # Up for less long than at the start: the machine has restarted, and the task to come went with it.
    if ($now -ge $at -and $now - $at -lt $StartLimit) { return 'starting' }
    $record = Join-Path $Dir 'runner.txt'
    $own = Join-Path $Dir "given-up-$PID.tmp"
    try {
        [IO.File]::WriteAllText($own, 'none')
        [IO.File]::Move($own, $record)
    } catch {
        Remove-Item -LiteralPath $own -Force -ErrorAction SilentlyContinue
        # The runner was first: the next poll judges it. Otherwise a disk that can't take this can't take its record either.
        if (Test-Path -LiteralPath $record) { return 'starting' }
    }
    return 'not_started'
}

# Why a job never started, for its output, with what the Task Scheduler says of the task.
function Get-NotStartedReason([string]$Job) {
    $said = ''
    try { $said = ' (the task''s last result: 0x{0:X8})' -f (Get-ScheduledTaskInfo -TaskName (Get-TaskName $Job)).LastTaskResult } catch { }
    return "rackhand dispatch: the step's runner didn't start within $StartLimit s, or the machine restarted first; the script never ran$said`n"
}

# A started job's state and exit code (D231), the way the Linux wrapper judges it by its supervisor (D229).
function Get-JobState([string]$Dir) {
    $exit = Read-JobExit $Dir
    if ($null -ne $exit -and -not $exit.ContainsKey('Partial')) { return @{ State = 'exited'; Exit = $exit.Code } }
    $record = Read-JobFile (Join-Path $Dir 'runner.txt')
    if ($null -eq $record) {
        # Not recorded yet: this dispatcher's runner hasn't started, or the job is an older dispatcher's, which has no
        # record and is running until its exit code is there.
        if (Test-Path -LiteralPath (Join-Path $Dir 'dispatched.txt')) { return @{ State = (Get-AwaitedState $Dir); Exit = $null } }
        return @{ State = 'running'; Exit = $null }
    }
    if ($record.Trim() -eq 'none') { return @{ State = 'not_started'; Exit = $null } }
    if (Test-Runner $record) { return @{ State = 'running'; Exit = $null } }
    # Gone: it may have written the exit code since the first look, or went away without (rebooted, ended, crashed).
    $exit = Read-JobExit $Dir
    if ($null -ne $exit) { return @{ State = 'exited'; Exit = $exit.Code } }
    return @{ State = 'lost'; Exit = $null }
}

function Get-JobStatus([string]$Json) {
    $body = Read-JobJson $Json
    $dir = Get-JobDirectory ([string]$body.job)
    $offset = [long]$body.offset
    $state = 'unknown'; $exit = $null; $text = ''; $next = $offset
    if (Test-Path -LiteralPath $dir) {
        $outFile = Join-Path $dir 'out.txt'
        $judged = Get-JobState $dir
        $state = $judged.State; $exit = $judged.Exit
        if ($state -eq 'not_started') {
            $text = Get-NotStartedReason ([string]$body.job)
        } elseif (Test-Path -LiteralPath $outFile) {
            $bytes = [IO.File]::ReadAllBytes($outFile)
            if ($offset -lt $bytes.Length) {
                $take = [Math]::Min(65536, $bytes.Length - $offset)
                $text = [Text.Encoding]::UTF8.GetString($bytes, [int]$offset, [int]$take)
                $next = $offset + $take
            }
        }
    }
    [Console]::Out.Write((@{ state = $state; exit_code = $exit; output = $text; next_offset = $next } | ConvertTo-Json -Compress))
    exit 0
}

function Remove-Job-Detached([string]$Json) {
    $body = Read-JobJson $Json
    $dir = Get-JobDirectory ([string]$body.job)
    $name = Get-TaskName ([string]$body.job)
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    exit 0
}

# ---- the request -------------------------------------------------------------------------------------------------------------

if ($MyInvocation.InvocationName -ne '.') {
    if ([string]::IsNullOrWhiteSpace($Command)) { Stop-Dispatch 126 'no command' }
    if ($Command.Length -gt 8192 -or $Command -match '[\x00-\x08\x0a-\x1f\x7f]') { Stop-Dispatch 126 'not a request' }
    if ($Command.Trim() -notmatch '^(?<name>[a-z][a-z0-9-]{0,63})(?:\s+(?<json>\{.*\}))?$') { Stop-Dispatch 126 'expected <script-name> <json-args>' }
    $requestedName = $Matches['name']
    $requestedJson = if ($Matches.ContainsKey('json')) { $Matches['json'] } else { '' }

    switch ($requestedName) {
        'job-start' { Start-Job-Detached $requestedJson }
        'job-status' { Get-JobStatus $requestedJson }
        'job-clean' { Remove-Job-Detached $requestedJson }
        default { Invoke-Call (Get-Call $requestedName $requestedJson) }
    }
}
