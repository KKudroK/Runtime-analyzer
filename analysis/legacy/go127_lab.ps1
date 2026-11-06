param(
    [ValidateSet('Overview', 'Find', 'Function', 'Bytes')]
    [string]$Step = 'Overview',
    [string]$Query = '',
    [ValidateRange(1, 4096)]
    [int]$Length = 32,
    [string]$Session = ''
)

$ErrorActionPreference = 'Stop'
if (-not $Session) {
    $Session = Join-Path $PSScriptRoot '../captures/real-k3s-walkthrough-20261102'
}
$Session = (Resolve-Path -LiteralPath $Session).Path
$manifestPath = Join-Path $Session 'capture/manifest.json'
$recoveryPath = Join-Path $Session 'inspection/recovery.json'
$manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
$recovery = Get-Content -Raw -LiteralPath $recoveryPath | ConvertFrom-Json
$targets = @($manifest.processes | Where-Object { $_.details.executable -eq '/experiment/go127_case' })
if ($targets.Count -ne 1) { throw "Expected one Go target in manifest; found $($targets.Count)" }
$corePath = Join-Path (Join-Path $Session 'capture') $targets[0].file
if ($recovery.status -ne 'ok') { throw "Recovery status: $($recovery.status)" }

function Read-CoreOffset {
    param([long]$Offset, [int]$Count)
    if ($Offset -lt 0 -or $Count -lt 0 -or $Offset + $Count -gt $script:CoreStream.Length) {
        throw "Core file offset out of range: $Offset + $Count"
    }
    $bytes = [byte[]]::new($Count)
    $null = $script:CoreStream.Seek($Offset, [System.IO.SeekOrigin]::Begin)
    $read = $script:CoreStream.Read($bytes, 0, $Count)
    if ($read -ne $Count) { throw "Short read at Core file offset $Offset" }
    return ,$bytes
}

function HexValue {
    param([long]$Value)
    return ('0x{0:x}' -f $Value)
}

function Find-Load {
    param([long]$Va)
    foreach ($segment in $script:Loads) {
        if ($Va -ge $segment.Va -and $Va -lt $segment.Va + $segment.MemSize) {
            return $segment
        }
    }
    return $null
}

function Read-CoreVa {
    param([long]$Va, [int]$Count)
    $segment = Find-Load $Va
    if ($null -eq $segment) { throw "VA $(HexValue $Va) is not mapped in a PT_LOAD" }
    $delta = $Va - $segment.Va
    if ($delta + $Count -gt $segment.FileSize) {
        throw "VA $(HexValue $Va) is mapped but requested bytes are not stored"
    }
    $offset = $segment.Offset + $delta
    return [pscustomobject]@{
        Bytes = Read-CoreOffset $offset $Count
        Offset = $offset
        Segment = $segment
    }
}

function Check-Evidence {
    param($Evidence)
    $offset = [long]$Evidence.file_offset
    $length = [int]$Evidence.length
    $bytes = Read-CoreOffset $offset $length
    $digest = [Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    $mapped = Read-CoreVa ([long]$Evidence.va) $length
    $sameOffset = $mapped.Offset -eq $offset
    $sameHash = $digest -eq $Evidence.sha256
    return [pscustomobject]@{
        Kind = $Evidence.kind
        VA = HexValue ([long]$Evidence.va)
        CoreOffset = HexValue $offset
        Length = $length
        RawFirst16 = [Convert]::ToHexString($bytes[0..([Math]::Min(15, $length - 1))])
        State = if ($sameOffset -and $sameHash) { 'validated' } else { 'mismatch' }
    }
}

$script:CoreStream = [System.IO.File]::OpenRead($corePath)
try {
    $header = Read-CoreOffset 0 64
    if ($header[0] -ne 0x7f -or $header[1] -ne 0x45 -or
        $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
        $header[4] -ne 2 -or $header[5] -ne 1 -or
        [BitConverter]::ToUInt16($header, 16) -ne 4 -or
        [BitConverter]::ToUInt16($header, 18) -ne 62) {
        throw 'Expected a little-endian Linux/amd64 ELF64 Core'
    }
    $phoff = [long][BitConverter]::ToUInt64($header, 32)
    $phsize = [BitConverter]::ToUInt16($header, 54)
    $phcount = [BitConverter]::ToUInt16($header, 56)
    if ($phsize -lt 56 -or $phcount -gt 4096) { throw 'Invalid ELF program headers' }
    $script:Loads = @()
    for ($i = 0; $i -lt $phcount; $i++) {
        $ph = Read-CoreOffset ($phoff + $i * $phsize) 56
        if ([BitConverter]::ToUInt32($ph, 0) -ne 1) { continue }
        $script:Loads += [pscustomobject]@{
            Index = $i
            Flags = [BitConverter]::ToUInt32($ph, 4)
            Offset = [long][BitConverter]::ToUInt64($ph, 8)
            Va = [long][BitConverter]::ToUInt64($ph, 16)
            FileSize = [long][BitConverter]::ToUInt64($ph, 32)
            MemSize = [long][BitConverter]::ToUInt64($ph, 40)
        }
    }

    switch ($Step) {
        'Overview' {
            [pscustomobject]@{
                Core = $corePath
                PodUid = $manifest.pod_uid
                CaptureState = $targets[0].status
                GoVersion = ($recovery.build_info.version -join ', ')
                ProgramHeaders = $phcount
                LoadSegments = $script:Loads.Count
                PcHeaderVA = HexValue ([long]$recovery.pc_headers[0].address)
                ModuledataVA = HexValue ([long]$recovery.modules[0].address)
                FtabRows = $recovery.functions.Count
                NamesWithSourcePath = @($recovery.functions | Where-Object { $_.file }).Count
                CodeRangesStored = @($recovery.functions | Where-Object { $_.code_range_stored }).Count
            } | Format-List
        }
        'Find' {
            if (-not $Query) { $Query = '*' }
            $matches = @($recovery.functions | Where-Object {
                $_.name -like $Query -or $_.file -like $Query
            })
            "Matches: $($matches.Count); showing first 30"
            $matches | Select-Object -First 30 | ForEach-Object {
                [pscustomobject]@{
                    Index = $_.index
                    Name = $_.name
                    EntryVA = HexValue ([long]$_.entry)
                    Source = if ($_.file) { Split-Path $_.file -Leaf } else { '(unavailable)' }
                    Stored = $_.code_range_stored
                }
            } | Format-Table -AutoSize
        }
        'Function' {
            if (-not $Query) { throw 'Use -Query with an exact function name' }
            $matches = @($recovery.functions | Where-Object { $_.name -eq $Query })
            if ($matches.Count -ne 1) {
                throw "Expected one exact function name '$Query'; found $($matches.Count)"
            }
            $row = $matches[0]
            $module = $recovery.modules | Where-Object {
                [long]$_.minpc -le [long]$row.entry -and [long]$row.entry -lt [long]$_.maxpc
            } | Select-Object -First 1
            if ($null -eq $module) { throw 'No validated module contains this function' }
            $tableBytes = (Read-CoreVa ([long]$row.ftab_entry_va) 8).Bytes
            $entryOffset = [BitConverter]::ToUInt32($tableBytes, 0)
            $descriptorOffset = [BitConverter]::ToUInt32($tableBytes, 4)
            $tableEntryValid = ([long]$module.text + $entryOffset -eq [long]$row.entry)
            $descriptorValid = ([long]$module.pc_header.pcln_base + $descriptorOffset -eq [long]$row.descriptor_va)
            $span = [long]$row.upper_bound_bytes
            $code = $null
            $codeState = 'zero-sized ftab entry'
            if ($span -gt 0 -and $span -le 1048576 -and $row.code_range_stored) {
                $code = Read-CoreVa ([long]$row.entry) ([int]$span)
                $allInt3 = @($code.Bytes | Where-Object { $_ -ne 0xcc }).Count -eq 0
                $codeState = if ($allInt3) {
                    'all 0xCC in ftab interval; marker or padding candidate'
                } else { 'stored bytes; execution not established' }
            } elseif ($span -gt 1048576) {
                $codeState = 'interval exceeds 1 MiB inspection limit'
            } elseif (-not $row.code_range_stored) {
                $codeState = 'code bytes unavailable in Core'
            }
            [pscustomobject]@{
                Name = $row.name
                EntryVA = HexValue ([long]$row.entry)
                EndVA = HexValue ([long]$row.end)
                EndMeaning = 'next ftab entry; upper bound, may include padding'
                SourcePath = if ($row.file) { $row.file } else { '(unavailable)' }
                SourceMeaning = if ($row.file) {
                    'compiler-recorded path, not proof of current file contents'
                } else { 'source path unavailable' }
                Category = $row.category
                CategoryState = 'heuristic'
                FtabEntryOffset = HexValue ([long]$entryOffset)
                DescriptorOffset = HexValue ([long]$descriptorOffset)
                TableEntryValid = $tableEntryValid
                DescriptorValid = $descriptorValid
                CodeCoreOffset = if ($code) { HexValue ([long]$code.Offset) } else { '(unavailable)' }
                CodeFirst16 = if ($code) {
                    [Convert]::ToHexString($code.Bytes[0..([Math]::Min(15, $code.Bytes.Length - 1))])
                } else { '(unavailable)' }
                CodeState = $codeState
            } | Format-List
            'Raw evidence (Core offset and SHA256 rechecked):'
            $items = @($row.metadata_evidence)
            if ($row.file_name_evidence) { $items += $row.file_name_evidence }
            $items | ForEach-Object { Check-Evidence $_ } | Format-Table -AutoSize
        }
        'Bytes' {
            if (-not $Query) { throw 'Use -Query with a virtual address, e.g. 0x580680' }
            $va = if ($Query.StartsWith('0x')) {
                [Convert]::ToInt64($Query.Substring(2), 16)
            } else { [long]::Parse($Query) }
            $found = Read-CoreVa $va $Length
            [pscustomobject]@{
                VA = HexValue $va
                CoreOffset = HexValue ([long]$found.Offset)
                PT_LOAD = $found.Segment.Index
                Flags = $found.Segment.Flags
                Length = $Length
                U64LE = if ($Length -eq 8) {
                    HexValue ([long][BitConverter]::ToUInt64($found.Bytes, 0))
                } else { '(use 8 bytes to decode a pointer)' }
                State = 'observed raw bytes; interpretation requires a separate check'
            } | Format-List
            $rows = for ($i = 0; $i -lt $Length; $i += 16) {
                $last = [Math]::Min($Length - 1, $i + 15)
                $chunk = [byte[]]$found.Bytes[$i..$last]
                [pscustomobject]@{
                    VA = HexValue ($va + $i)
                    CoreOffset = HexValue ([long]$found.Offset + $i)
                    Hex = [Convert]::ToHexString($chunk)
                    ASCII = [System.Text.Encoding]::ASCII.GetString($chunk) -replace '[^\x20-\x7E]', '.'
                }
            }
            $rows | Format-Table -AutoSize
        }
    }
} finally {
    $script:CoreStream.Dispose()
}
