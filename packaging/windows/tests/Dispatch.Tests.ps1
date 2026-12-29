BeforeAll {
    $script:Dispatch = Join-Path $PSScriptRoot '..' 'dispatch.ps1'
    $script:Pwsh = (Get-Process -Id $PID).Path

    # a scripts folder of its own, with one script that leaves a mark when it runs
    $script:Root = Join-Path ([IO.Path]::GetTempPath()) ("rackhand-dispatch-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path (Join-Path $Root 'scripts'), (Join-Path $Root 'schemas') | Out-Null
    $script:Mark = Join-Path $Root 'ran.txt'
    Set-Content -LiteralPath (Join-Path $Root 'scripts/echo-args.ps1') -Value @'
param([string]$name, [int]$count, [bool]$loud)
Add-Content -LiteralPath (Join-Path $PSScriptRoot '../ran.txt') -Value "name=$name count=$count loud=$loud"
"name=$name count=$count loud=$loud"
if ($name -eq 'fail') { exit 7 }
'@
    Set-Content -LiteralPath (Join-Path $Root 'schemas/echo-args.json') -Value (@{
            script = 'echo-args'
            params = [ordered]@{
                count = @{ type = 'int'; pattern = '[1-9][0-9]{0,2}|1[0-9]{3}|2000' }
                loud  = @{ type = 'bool'; pattern = '.*' }
                name  = @{ type = 'string'; pattern = '[A-Za-z0-9@._:-]{1,16}' }
            }
        } | ConvertTo-Json -Depth 5)
    # a script without a schema is not a script the dispatcher knows
    Set-Content -LiteralPath (Join-Path $Root 'scripts/no-schema.ps1') -Value 'Add-Content -LiteralPath (Join-Path $PSScriptRoot "../ran.txt") -Value "no-schema"'

    # a script that runs until it is stopped, for a runner that dies in the middle of a step
    Set-Content -LiteralPath (Join-Path $Root 'scripts/wait-long.ps1') -Value 'param([int]$secs) "waiting"; Start-Sleep $secs'
    Set-Content -LiteralPath (Join-Path $Root 'schemas/wait-long.json') -Value '{"script":"wait-long","params":{"secs":{"type":"int","pattern":"[0-9]{1,3}"}}}'
    # detached jobs keep their files here
    $script:Jobs = Join-Path $Root 'jobs'
    New-Item -ItemType Directory -Path $Jobs | Out-Null

    function script:Invoke-Dispatch([string]$Command) {
        $out = & $Pwsh -NoProfile -File $Dispatch -Root $Root -JobsDir $Jobs -Command $Command 2>&1 | Out-String
        [pscustomobject]@{ Code = $LASTEXITCODE; Output = $out }
    }
    function script:Mark-Count { if (Test-Path -LiteralPath $Mark) { @(Get-Content -LiteralPath $Mark).Count } else { 0 } }

    # `job-status` of one job, as the hub reads it
    function script:Get-Status([string]$Job) {
        $r = Invoke-Dispatch ('job-status {"job":"' + $Job + '","offset":0}')
        $r.Code | Should -Be 0 -Because $r.Output
        $r.Output | ConvertFrom-Json
    }
    # A job's folder as a dispatcher would leave it: the runner script and the given files, nothing else.
    function script:New-JobFolder([string]$Job, [hashtable]$Files = @{}) {
        $dir = Join-Path $Jobs ($Job -replace '/', '_')
        New-Item -ItemType Directory -Path $dir | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'run.ps1') -Value '# the runner'
        foreach ($name in $Files.Keys) { [IO.File]::WriteAllText((Join-Path $dir $name), $Files[$name]) }
        $dir
    }
    # `<pid> <start ticks>` as a runner records itself
    function script:Get-RunnerRecord([System.Diagnostics.Process]$Process, [long]$Shift = 0) {
        "$($Process.Id) $($Process.StartTime.ToUniversalTime().Ticks + $Shift)"
    }
    # the record of a runner that has gone: a process started, recorded and stopped
    function script:Get-GoneRecord {
        $p = Start-Process -FilePath $Pwsh -ArgumentList '-NoProfile', '-c', 'Start-Sleep 60' -PassThru
        $record = Get-RunnerRecord $p
        Stop-Process -Id $p.Id -Force
        $p.WaitForExit()
        $record
    }
    # `job-start` with the Task Scheduler stubbed: leaves the job's folder and runner, starts nothing
    function script:Start-DetachedStub([string]$Body) {
        $stub = @"
function New-ScheduledTaskAction { param(`$Execute, `$Argument) }
function New-ScheduledTaskPrincipal { param(`$UserId, `$RunLevel) }
function Register-ScheduledTask { param(`$TaskName, `$Action, `$Principal, [switch]`$Force) }
function Start-ScheduledTask { param(`$TaskName) }
. '$($Dispatch.Replace("'", "''"))' -Root '$($Root.Replace("'", "''"))' -JobsDir '$($Jobs.Replace("'", "''"))'
Start-Job-Detached '$($Body.Replace("'", "''"))'
"@
        $out = & $Pwsh -NoProfile -c $stub 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0 -Because $out
    }
}

AfterAll {
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Dispatch.Tests' {
    It 'refuses unknown script and extra arguments' {
        $good = '{"name":"alice","count":3,"loud":true}'
        # unknown scripts, names that are not names, and a script that has no schema: non-zero, nothing run
        foreach ($bad in @('rm-everything {}', 'echo-args2 {}', 'no-schema {}', '../echo-args {}', 'echo-args;calc {}', 'Echo-Args {}', '..\echo-args {}', 'powershell -c calc')) {
            $r = Invoke-Dispatch $bad
            $r.Code | Should -Not -Be 0 -Because $bad
        }
        Mark-Count | Should -Be 0
        (Invoke-Dispatch 'rm-everything {}').Code | Should -Be 127
        (Invoke-Dispatch '').Code | Should -Be 126
        (Invoke-Dispatch 'echo-args {"name":"a"} && calc').Code | Should -Be 126
        # an argument the schema doesn't have, or one missing
        (Invoke-Dispatch 'echo-args {"name":"alice","count":3,"loud":true,"extra":"x"}').Code | Should -Be 2
        (Invoke-Dispatch 'echo-args {"name":"alice","count":3}').Code | Should -Be 2
        (Invoke-Dispatch 'echo-args').Code | Should -Be 2
        Mark-Count | Should -Be 0
        # the same script with exactly its arguments runs, once
        $ok = Invoke-Dispatch "echo-args $good"
        $ok.Code | Should -Be 0
        $ok.Output | Should -Match 'name=alice count=3'
        Mark-Count | Should -Be 1
        # and its own exit code comes back
        (Invoke-Dispatch 'echo-args {"name":"fail","count":1,"loud":false}').Code | Should -Be 7
    }

    It 'validates args against schema' {
        $before = Mark-Count
        $cases = @(
            '{"name":"alice","count":"abc","loud":true}',   # not a number
            '{"name":"alice","count":2001,"loud":true}',    # over the pattern's limit
            '{"name":"alice","count":-1,"loud":true}',      # negative
            '{"name":"alice","count":1.5,"loud":true}',     # not whole
            '{"name":"alice","count":3,"loud":"yes"}',      # not a bool
            '{"name":42,"count":3,"loud":true}',            # not a string
            '{"name":"bad name!","count":3,"loud":true}',   # off the pattern
            '{"name":"-rf","count":3,"loud":true}',         # a leading dash, whatever the pattern says
            '{"name":"--help","count":3,"loud":true}',
            '{"name":"abcdefghijklmnopq","count":3,"loud":true}',  # one too long for the pattern
            '{"name":"a`nb","count":3,"loud":true}',        # a control character
            '{"name":null,"count":3,"loud":true}'
        )
        foreach ($c in $cases) {
            (Invoke-Dispatch "echo-args $c").Code | Should -Be 2 -Because $c
        }
        # not an object, or not JSON at all: not a request, so refused before any schema is read
        foreach ($c in @('["name"]', '"name"', '{"name":"alice","count":3,"loud":true')) {
            (Invoke-Dispatch "echo-args $c").Code | Should -Be 126 -Because $c
        }
        Mark-Count | Should -Be $before
        # values at the limits are accepted, a number can be sent as text, and a name can have what the pattern allows
        (Invoke-Dispatch 'echo-args {"name":"abcdefghijklmnop","count":2000,"loud":false}').Code | Should -Be 0
        (Invoke-Dispatch 'echo-args {"name":"a@b.c_d:e-f","count":"7","loud":true}').Code | Should -Be 0
        Mark-Count | Should -Be ($before + 2)
    }

    It 'refuses job references that are not the hub''s own' {
        foreach ($bad in @('job-status {"job":"../x/y","offset":0}', 'job-status {"job":"a/b/c","offset":0}', 'job-clean {"job":"a b/c"}', 'job-start {"job":"j/s","script":"rm-everything","args":{}}', 'job-start {"job":"x","script":"echo-args","args":{}}', 'job-status', 'job-clean not-json')) {
            (Invoke-Dispatch $bad).Code | Should -Not -Be 0 -Because $bad
        }
        # a job nobody started is `unknown`, not an error
        $r = Invoke-Dispatch 'job-status {"job":"j1/s1","offset":0}'
        $r.Code | Should -Be 0
        ($r.Output | ConvertFrom-Json).state | Should -Be 'unknown'
    }

    It 'a job whose runner lives is running' {
        $null = New-JobFolder 'j-alive/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = (Get-RunnerRecord (Get-Process -Id $PID)) }
        $s = Get-Status 'j-alive/s1'
        $s.state | Should -Be 'running'
        $s.exit_code | Should -BeNullOrEmpty
    }

    It 'a job whose runner went away without an exit code is lost' {
        $null = New-JobFolder 'j-gone/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = (Get-GoneRecord) }
        (Get-Status 'j-gone/s1').state | Should -Be 'lost'
    }

    It 'a pid taken by another process since is not the runner' {
        # this process's pid, with a start three hours before its own: the runner had it before a reboot
        $null = New-JobFolder 'j-reused/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = (Get-RunnerRecord (Get-Process -Id $PID) -Shift ([TimeSpan]::FromHours(-3).Ticks)) }
        (Get-Status 'j-reused/s1').state | Should -Be 'lost'
        # a record that isn't one says nothing lives
        $null = New-JobFolder 'j-garbled/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = 'not a record' }
        (Get-Status 'j-garbled/s1').state | Should -Be 'lost'
    }

    It 'a job whose runner wrote its exit code and ended is exited' {
        $null = New-JobFolder 'j-done/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = (Get-GoneRecord); 'exit.txt' = "3`r`n" }
        $s = Get-Status 'j-done/s1'
        $s.state | Should -Be 'exited'
        $s.exit_code | Should -Be 3
    }

    It 'a runner that writes its exit code just before it goes is exited, not lost' {
        . $Dispatch -Root $Root -JobsDir $Jobs
        $dir = New-JobFolder 'j-race/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = '4242 1' }
        # between the first look at exit.txt and the look at the process, the runner writes its code and ends
        Mock Get-ProcessStart { [IO.File]::WriteAllText((Join-Path $dir 'exit.txt'), "0`r`n"); $null }.GetNewClosure()
        $s = Get-JobState $dir
        $s.State | Should -Be 'exited'
        $s.Exit | Should -Be 0
        Should -Invoke Get-ProcessStart -Times 1 -Exactly
    }

    It 'a runner whose start time can''t be read is taken as running' {
        . $Dispatch -Root $Root -JobsDir $Jobs
        $dir = New-JobFolder 'j-denied/s1' @{ 'dispatched.txt' = 'x'; 'runner.txt' = '4242 1' }
        Mock Get-ProcessStart { [long]-1 }
        (Get-JobState $dir).State | Should -Be 'running'
    }

    It 'a job whose runner hasn''t started yet is starting' {
        $null = New-JobFolder 'j-starting/s1' @{ 'dispatched.txt' = 'x' }
        $s = Get-Status 'j-starting/s1'
        $s.state | Should -Be 'starting'
        $s.exit_code | Should -BeNullOrEmpty
    }

    It 'a runner is waited for, for a bounded time, and one that comes later runs nothing' {
        Start-DetachedStub '{"job":"j-never/s1","script":"echo-args","args":{"name":"late","count":1,"loud":false}}'
        $dir = Join-Path $Jobs 'j-never_s1'
        [IO.File]::WriteAllText((Join-Path $dir 'dispatched.txt'), '1000')
        . $Dispatch -Root $Root -JobsDir $Jobs
        foreach ($now in 1000, 1005, (1000 + $StartLimit - 1)) {
            Mock Get-UptimeSeconds { [long]$now }.GetNewClosure()
            (Get-JobState $dir).State | Should -Be 'starting' -Because "uptime $now"
        }
        Mock Get-UptimeSeconds { [long](1000 + $StartLimit) }
        (Get-JobState $dir).State | Should -Be 'not_started'
        # the runner comes after all: the step was given up, so it runs nothing
        $before = Mark-Count
        & $Pwsh -NoProfile -File (Join-Path $dir 'run.ps1') | Out-Null
        Mark-Count | Should -Be $before
        (Get-JobState $dir).State | Should -Be 'not_started'
    }

    It 'a job whose machine restarted before its runner started says it never ran' {
        # up for less long than when the job was dispatched
        $null = New-JobFolder 'j-restarted/s1' @{ 'dispatched.txt' = '999999999999' }
        $s = Get-Status 'j-restarted/s1'
        $s.state | Should -Be 'not_started'
        $s.exit_code | Should -BeNullOrEmpty
        $s.output | Should -Match 'never ran'
        (Get-Status 'j-restarted/s1').state | Should -Be 'not_started'
    }

    It 'a runner that starts late, on a busy machine, still runs its step' {
        Start-DetachedStub '{"job":"j-slow/s1","script":"echo-args","args":{"name":"fail","count":1,"loud":false}}'
        $dir = Join-Path $Jobs 'j-slow_s1'
        [IO.File]::WriteAllText((Join-Path $dir 'dispatched.txt'), '1000')
        . $Dispatch -Root $Root -JobsDir $Jobs
        Mock Get-UptimeSeconds { [long](1000 + $StartLimit - 1) }
        (Get-JobState $dir).State | Should -Be 'starting'
        & $Pwsh -NoProfile -File (Join-Path $dir 'run.ps1') | Out-Null
        # judged by its runner from here on, whatever the time
        Mock Get-UptimeSeconds { [long](1000 + 10 * $StartLimit) }
        $s = Get-JobState $dir
        $s.State | Should -Be 'exited'
        $s.Exit | Should -Be 7
    }

    It 'a runner that records itself while the job is given up keeps it' {
        $dir = New-JobFolder 'j-first/s1' @{ 'dispatched.txt' = '1000' }
        $record = Get-RunnerRecord (Get-Process -Id $PID)
        . $Dispatch -Root $Root -JobsDir $Jobs
        # between the look at runner.txt and the giving up, the runner records itself
        Mock Get-UptimeSeconds { [IO.File]::WriteAllText((Join-Path $dir 'runner.txt'), $record); [long]5000 }.GetNewClosure()
        (Get-JobState $dir).State | Should -Be 'starting'
        (Get-JobState $dir).State | Should -Be 'running'
    }

    It 'a job started by an older dispatcher keeps the old rule' {
        # no record of its runner and none expected: running until its exit code is there
        $null = New-JobFolder 'j-old/s1'
        (Get-Status 'j-old/s1').state | Should -Be 'running'
        $null = New-JobFolder 'j-old/s2' @{ 'exit.txt' = "0`r`n" }
        $s = Get-Status 'j-old/s2'
        $s.state | Should -Be 'exited'
        $s.exit_code | Should -Be 0
    }

    It 'an exit code still being written never reads as one' {
        # an older runner's exit.txt, opened and not yet written: still running, not exit 0 and not an error
        $null = New-JobFolder 'j-empty/s1' @{ 'exit.txt' = '' }
        (Get-Status 'j-empty/s1').state | Should -Be 'running'
        $null = New-JobFolder 'j-empty/s2' @{ 'dispatched.txt' = 'x'; 'runner.txt' = (Get-RunnerRecord (Get-Process -Id $PID)); 'exit.txt' = ' ' }
        (Get-Status 'j-empty/s2').state | Should -Be 'running'
        # the runner gone and the file still not a number: it ended without a code the hub can use
        $null = New-JobFolder 'j-empty/s3' @{ 'dispatched.txt' = 'x'; 'runner.txt' = (Get-GoneRecord); 'exit.txt' = '' }
        $s = Get-Status 'j-empty/s3'
        $s.state | Should -Be 'exited'
        $s.exit_code | Should -BeNullOrEmpty
    }

    It 'job-start''s runner records itself, runs the named script and writes its exit code whole' {
        Start-DetachedStub '{"job":"j-run/s1","script":"echo-args","args":{"name":"fail","count":2,"loud":false}}'
        $dir = Join-Path $Jobs 'j-run_s1'
        (Get-Status 'j-run/s1').state | Should -Be 'starting'
        $runner = Get-Content -LiteralPath (Join-Path $dir 'run.ps1') -Raw
        # the script by its own name (not an argument's), and both records renamed into place
        $runner | Should -Match ([regex]::Escape("-Command 'echo-args "))
        $runner | Should -Match "\[IO\.File\]::Move\('[^']*runner\.tmp', '[^']*runner\.txt'\)"
        $runner | Should -Match "Move-Item -LiteralPath '[^']*exit\.tmp' -Destination '[^']*exit\.txt' -Force"
        # pwsh standing in for powershell.exe
        & $Pwsh -NoProfile -File (Join-Path $dir 'run.ps1') | Out-Null
        Get-Content -LiteralPath (Join-Path $dir 'runner.txt') | Should -Match '^[0-9]+ [0-9]+$'
        $s = Get-Status 'j-run/s1'
        $s.state | Should -Be 'exited'
        $s.exit_code | Should -Be 7
        Test-Path -LiteralPath (Join-Path $dir 'exit.tmp') | Should -BeFalse
    }

    It 'a runner stopped in the middle of a step ends lost' {
        Start-DetachedStub '{"job":"j-kill/s1","script":"wait-long","args":{"secs":120}}'
        $dir = Join-Path $Jobs 'j-kill_s1'
        $p = Start-Process -FilePath $Pwsh -ArgumentList '-NoProfile', '-File', (Join-Path $dir 'run.ps1') -PassThru
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(30)
            while (-not (Test-Path -LiteralPath (Join-Path $dir 'runner.txt')) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
            (Get-Status 'j-kill/s1').state | Should -Be 'running'
        } finally {
            # as a reboot or an ended task would: the runner goes, with nothing written
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            $p.WaitForExit()
        }
        (Get-Status 'j-kill/s1').state | Should -Be 'lost'
    }
}
