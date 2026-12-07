 function Search-TextFiles {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Pattern,
        [switch]$Recurse,
        [string]$Extension = '*.txt'
    )
    Get-ChildItem -Path $Path -Filter *.txt -Recurse:$Recurse |
        Select-String -Pattern $Pattern
} 

function Get-LargeProcess {
 param([int]$ThresholdMB = 200)
 Get-Process | Where-Object {$_.WS -gt ($ThresholdMB *1MB) } | Sort-Object WS -Descending | Select-Object Name, Id, @{Name='MemoryMB'; Expression={[math]::Round($_.WS / 1MB, 1)}}
 }


<#function Get-ProcessTriage { 
param([string]$Name = '*')

$all = Get-CimInstance Win32_Process

 $names = @{}

foreach ($p in $all) {$names[$p.ProcessId] = $p.Name}

$all | Where-Object { $_.Name -like $Name} | Sort-Object CreationDate -Descending | Select-Object @{n='ComputerName'; e={$env:COMPUTERNAME}}, ProcessId, ParentProcessId, @{n='ParentName'; e={ if ($names.ContainsKey($_.ParentProcessId)) { $names[$_.ParentProcessId] } else { 'exited' } }}, Name, ExecutablePath, CommandLine, @{n='StartTime'; e={$_.CreationDate}} | Export-Csv .\Procs_w_Parent.csv -NoTypeInformation


<#Get-CimInstance Win32_Process | Where-Object {$_.Name -like $Name} | Sort-Object CreationDate -Descending | Select-Object @{n='ComputerName'; e={$env:COMPUTERNAME}}, ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, @{n='StartTime'; e={$_.CreationDate}} | Export-Csv .\Processes_w_Parent.csv -NoTypeInformation #>
#>

function Get-ProcessTriage {
    param(
    [string]$Name = '*',
    [switch]$FlaggedOnly
    )


    # --- Rules---
    $writablePathRx = '\\(AppData|Temp|Users\\Public)\\'
    $encodedRx = '\s-e(nc\w*|c)?\s+[A-Za-z0-9+/=]{20,}'
    $riskyParents  = 'winword.exe','excel.exe','powerpnt.exe','outlook.exe','wmiprvse.exe'
    $shellChildren = 'cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe'
   

    $all = Get-CimInstance Win32_Process
    $names = @{}
    foreach ($p in $all) { $names[$p.ProcessId] = $p.Name } 

    $results = foreach ($p in $all) {
        if ($p.Name -notlike $Name) { continue }

        $parentName = if ($names.ContainsKey($p.ParentProcessId)) { $names[$p.ParentProcessId] } else { '<exited>' }

        $flags = @()
        # rules go here
        if ($p.ExecutablePath -match $writablePathRx) { $flags += 'UserWritablePath' }
        if ($p.CommandLine -match $encodedRx) { $flags += 'EncodedCommand'}
        if ( $parentName -contains $riskyParents -and $Name -contains $shellChildren ) { $flags += 'SuspiciousParentChild' }
        
       [pscustomobject]@{
            ComputerName    = $env:COMPUTERNAME
            ProcessId       = $p.ProcessId
            ParentProcessId = $p.ParentProcessId
            ParentName      = $parentName
            Name            = $p.Name
            ExecutablePath  = $p.ExecutablePath
            CommandLine     = $p.CommandLine
            StartTime       = $p.CreationDate
            Flags           = $flags -join '; '
        }
    }
    $rows = $results
    if ($FlaggedOnly) {$rows = $rows | Where-Object {$_.Flags } }

    $rows | Sort-Object StartTime -Descending | Export-Csv .\triage_results.csv -NoTypeInformation 
}






function Get-ProcessName {
 param([Parameter(Mandatory)][int]$Id)
 Get-Process | Where-Object { $_.Id -eq $Id} | Select-Object Name
 }