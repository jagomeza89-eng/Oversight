
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$StationId,
    [Parameter(Mandatory)][guid]$EndpointId,
    [ValidateRange(1, 1440)][int]$Minutes = 15,
    [ValidateRange(1, 5000)][int]$MaxEventsPerChannel = 500,
    [ValidateRange(0, 300)][int]$PollSeconds = 0,
    [string]$Receiver,
    [string]$ReceiverUser,
    [ValidateRange(1, 65535)][int]$SshPort = 22,
    [string]$Identity,
    [string]$KnownHosts,
    [string]$Spool,
    [switch]$ScheduledTaskXml
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:MaxSpoolReports = 2048
$script:DeliveryBatch = 6
if ($StationId -eq [guid]::Empty -or $EndpointId -eq [guid]::Empty) {
    throw 'StationId y EndpointId deben ser identificadores asignados al sitio y al equipo.'
}
if ($PollSeconds -ne 0 -and ($PollSeconds -lt 5 -or $PollSeconds -ge $Minutes * 60)) {
    throw 'PollSeconds debe ser al menos 5 segundos y menor que la ventana de consulta.'
}

$deliveryValues = @($Receiver, $ReceiverUser, $Identity, $KnownHosts, $Spool)
$deliverySet = @($deliveryValues | Where-Object { $_ }).Count
if ($deliverySet -ne 0 -and $deliverySet -ne $deliveryValues.Count) {
    throw 'La entrega requiere Receiver, ReceiverUser, Identity, KnownHosts y Spool juntos.'
}
$delivery = $deliverySet -eq $deliveryValues.Count
if ($delivery) {
    if ($Receiver -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]{0,253}$') { throw 'Direccion del receptor SSH invalida.' }
    if ($ReceiverUser -notmatch '^[a-z_][a-z0-9_-]{0,31}$') { throw 'Usuario del receptor SSH invalido.' }
    foreach ($path in @($Identity, $KnownHosts, $Spool)) {
        if ($path -notmatch '^[A-Za-z]:\\[A-Za-z0-9_.\\-]+$') {
            throw 'Usar rutas locales absolutas sin espacios para Identity, KnownHosts y Spool.'
        }
    }
}
if ($ScheduledTaskXml) {
    if (-not $delivery) { throw 'La tarea programada requiere los parametros de entrega.' }
    if ($PollSeconds -ne 0) { throw 'La tarea programada no usa PollSeconds.' }
    if ($Minutes -lt 10) { throw 'La tarea programada requiere al menos 10 minutos de ventana solapada.' }
    if ($PSCommandPath -match '\s') {
        throw 'Instalar el recolector en una ruta local sin espacios antes de generar la tarea.'
    }
}

$catalog = [ordered]@{
    'System' = [ordered]@{
        'Service Control Manager' = @{ 7045 = 'service_installed' }
        'Microsoft-Windows-Eventlog' = @{ 104 = 'event_log_cleared' }
    }
    'Security' = [ordered]@{
        'Microsoft-Windows-Eventlog' = @{ 1102 = 'security_log_cleared' }
        'Microsoft-Windows-Security-Auditing' = @{
            4625 = 'logon_failed'
            4697 = 'service_installed'
            4719 = 'audit_policy_changed'
            6416 = 'external_device_connected'
        }
    }
    'Microsoft-Windows-Windows Defender/Operational' = [ordered]@{
        'Microsoft-Windows-Windows Defender' = @{
            1116 = 'antivirus_detection'
            1117 = 'antivirus_action'
            1118 = 'antivirus_action_failed'
            1119 = 'antivirus_action_critical_failure'
            1123 = 'protected_folder_write_blocked'
            1124 = 'protected_folder_write_audited'
            1127 = 'protected_sector_write_blocked'
            1128 = 'protected_sector_write_audited'
            5001 = 'antivirus_realtime_protection_disabled'
            5007 = 'antivirus_configuration_changed'
            5013 = 'antivirus_tampering_blocked'
        }
    }
}

function Get-EventQuery {
    param($Channel, $Providers, $StartUtc, $EndUtc)

    $predicates = foreach ($provider in $Providers.Keys) {
        $ids = ($Providers[$provider].Keys | Sort-Object | ForEach-Object { 'EventID={0}' -f $_ }) -join ' or '
        "(Provider[@Name='$provider'] and ($ids))"
    }

    $format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $start = $StartUtc.ToString($format, $culture)
    $end = $EndUtc.ToString($format, $culture)
    $xpath = "*[System[TimeCreated[@SystemTime >= '$start' and @SystemTime < '$end'] and ($($predicates -join ' or '))]]"
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
        $Channel, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath
    )
    $query.ReverseDirection = $true
    return $query
}

function Get-ChannelReport {
    param($Channel, $Providers, $StartUtc, $EndUtc, $Limit)

    $events = [Collections.Generic.List[object]]::new()
    $result = [ordered]@{
        channel = $Channel
        status = 'readable'
        error_type = $null
        error_code = $null
        retained_since_utc = $null
        event_count = 0
    }
    $reader = $null
    $configuration = $null
    $oldestReader = $null
    $oldestRecord = $null
    try {
        $configuration = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($Channel)
        if (-not $configuration.IsEnabled) {
            $result.status = 'disabled'
        } else {
            $oldestQuery = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
                $Channel, [System.Diagnostics.Eventing.Reader.PathType]::LogName, '*'
            )
            $oldestReader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($oldestQuery)
            $oldestRecord = $oldestReader.ReadEvent()
            if ($null -eq $oldestRecord) {
                $result.status = 'empty'
            } else {
                $earliest = $oldestRecord.TimeCreated.ToUniversalTime()
                $result.retained_since_utc = $earliest.ToString('o')
                if ($earliest -gt $StartUtc) {
                    $result.status = 'retention_unconfirmed'
                }
            }

            $query = Get-EventQuery $Channel $Providers $StartUtc $EndUtc
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            while ($null -ne ($record = $reader.ReadEvent())) {
                try {
                    if ($events.Count -eq $Limit) {
                        $result.status = 'truncated'
                        break
                    }
                    $events.Add([pscustomobject][ordered]@{
                        channel = $Channel
                        provider = $record.ProviderName
                        event_id = $record.Id
                        record_id = $record.RecordId
                        timestamp_utc = $record.TimeCreated.ToUniversalTime().ToString('o')
                        signal = $Providers[$record.ProviderName][$record.Id]
                    })
                } finally {
                    $record.Dispose()
                }
            }
        }
    } catch {
        $failure = $_.Exception.GetBaseException()
        $result.status = 'unavailable'
        $result.error_type = $failure.GetType().Name
        $result.error_code = $failure.HResult
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $oldestRecord) { $oldestRecord.Dispose() }
        if ($null -ne $oldestReader) { $oldestReader.Dispose() }
        if ($null -ne $configuration) { $configuration.Dispose() }
    }

    $result.event_count = $events.Count
    return [pscustomobject]@{ coverage = [pscustomobject]$result; events = $events.ToArray() }
}

function Get-DefenderSnapshot {
    $endUtc = [datetime]::UtcNow
    $startUtc = $endUtc.AddMinutes(-$Minutes)
    $channels = foreach ($channel in $catalog.Keys) {
        Get-ChannelReport $channel $catalog[$channel] $startUtc $endUtc $MaxEventsPerChannel
    }
    $coverage = @($channels | ForEach-Object { $_.coverage })
    $events = @($channels | ForEach-Object { $_.events } | Sort-Object -Property timestamp_utc, channel, record_id)
    $degraded = @($coverage | Where-Object status -ne 'readable').Count -ne 0
    return [pscustomobject][ordered]@{
        schema_version = 1
        station_id = $StationId.ToString()
        endpoint_id = $EndpointId.ToString()
        window_start_utc = $startUtc.ToString('o')
        window_end_utc = $endUtc.ToString('o')
        coverage_status = $(if ($degraded) { 'degraded' } else { 'readable' })
        channels = $coverage
        events = $events
    }
}

function Get-SshArguments {
    $sshExe = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
    if (-not (Test-Path -LiteralPath $sshExe -PathType Leaf)) {
        throw 'Instalar el cliente OpenSSH de Windows antes de habilitar la entrega.'
    }
    return @($sshExe, '-F', 'NUL', '-T', '-l', $ReceiverUser, '-p', "$SshPort", '-i', $Identity,
        '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=NUL',
        '-o', "UserKnownHostsFile=$KnownHosts", '-o', 'ConnectTimeout=5', '--', $Receiver)
}

function Send-SpooledReport {
    param($File, $Command)
    $executable = $Command[0]
    $arguments = $Command[1..($Command.Count - 1)]
    $output = Get-Content -LiteralPath $File.FullName -Raw -Encoding Ascii | & $executable @arguments
    if ($LASTEXITCODE -ne 0) {
        throw 'El receptor SSH no acepto el informe. Se conserva en la cola local.'
    }
    $ack = "$output" | ConvertFrom-Json
    if ($ack.source -ne 'windows' -or $ack.endpoint -ne $EndpointId.ToString()) {
        throw 'Confirmacion de recepcion invalida. Se conserva el informe.'
    }
}

function Invoke-SpoolDelivery {
    param($Snapshot)
    if (-not (Test-Path -LiteralPath $Spool -PathType Container)) {
        throw 'Crear la cola local como un directorio restringido del usuario de la tarea.'
    }
    $command = Get-SshArguments
    $waiting = @(Get-ChildItem -LiteralPath $Spool -File -Filter 'report-*.json' | Sort-Object Name)
    if ($waiting.Count -ge $script:MaxSpoolReports) {
        Send-SpooledReport $waiting[0] $command
        Remove-Item -LiteralPath $waiting[0].FullName
        $waiting = $waiting[1..($waiting.Count - 1)]
    }
    Get-ChildItem -LiteralPath $Spool -File -Filter '.pending-*' | Remove-Item
    $name = 'report-{0:yyyyMMddHHmmssfffffff}.json' -f [datetime]::UtcNow
    $pending = Join-Path $Spool ".pending-$name"
    [IO.File]::WriteAllText($pending, ($Snapshot | ConvertTo-Json -Depth 5 -Compress), [Text.Encoding]::ASCII)
    Move-Item -LiteralPath $pending -Destination (Join-Path $Spool $name)
    $waiting = @(Get-ChildItem -LiteralPath $Spool -File -Filter 'report-*.json' | Sort-Object Name)
    $sent = 0
    foreach ($file in $waiting[0..([Math]::Min($script:DeliveryBatch, $waiting.Count) - 1)]) {
        Send-SpooledReport $file $command
        Remove-Item -LiteralPath $file.FullName
        $sent += 1
    }
    return [pscustomobject][ordered]@{
        sent = $sent
        waiting = $waiting.Count - $sent
        coverage_status = $Snapshot.coverage_status
    }
}

function Get-TaskXml {
    $escape = { param($Value) [Security.SecurityElement]::Escape($Value) }
    $arguments = @(
        '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-File', $PSCommandPath,
        '-StationId', $StationId.ToString(), '-EndpointId', $EndpointId.ToString(),
        '-Minutes', $Minutes, '-MaxEventsPerChannel', $MaxEventsPerChannel,
        '-Receiver', $Receiver, '-ReceiverUser', $ReceiverUser, '-SshPort', $SshPort,
        '-Identity', $Identity, '-KnownHosts', $KnownHosts, '-Spool', $Spool
    ) -join ' '
    $start = [datetime]::Now.ToString("yyyy-MM-dd'T'HH:mm:ss")
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Defender: informes de seguridad de Windows hacia el servidor de la estacion.</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>$(& $escape $start)</StartBoundary>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT4M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$(& $escape (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))</Command>
      <Arguments>$(& $escape $arguments)</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

if ($ScheduledTaskXml) {
    Get-TaskXml
    exit 0
}

if ($PollSeconds -eq 0) {
    $snapshot = Get-DefenderSnapshot
    if ($delivery) {
        try {
            $summary = Invoke-SpoolDelivery $snapshot
        } catch {
            Write-Error -ErrorAction Continue -Message $_.Exception.Message
            exit 2
        }
        $summary | ConvertTo-Json -Compress
        if ($summary.waiting -gt 0 -or $snapshot.coverage_status -eq 'degraded') { exit 2 }
        exit 0
    }
    $snapshot | ConvertTo-Json -Depth 5
    if ($snapshot.coverage_status -eq 'degraded') { exit 2 }
    exit 0
}

$previousEnd = $null
while ($true) {
    $snapshot = Get-DefenderSnapshot
    $currentStart = [datetimeoffset]$snapshot.window_start_utc
    if ($null -ne $previousEnd -and $currentStart -gt $previousEnd) {
        $snapshot.coverage_status = 'degraded'
        $snapshot | Add-Member -NotePropertyName 'poll_gap' -NotePropertyValue ([ordered]@{
            start_utc = $previousEnd.ToString('o')
            end_utc = $currentStart.ToString('o')
        })
    }
    if ($delivery) {
        try {
            Invoke-SpoolDelivery $snapshot | ConvertTo-Json -Compress
        } catch {
            Write-Error -ErrorAction Continue -Message $_.Exception.Message
        }
    } else {
        $snapshot | ConvertTo-Json -Depth 5 -Compress
    }
    $previousEnd = [datetimeoffset]$snapshot.window_end_utc
    Start-Sleep -Seconds $PollSeconds
}
