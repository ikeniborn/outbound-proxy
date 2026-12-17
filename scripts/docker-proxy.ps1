#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position=0)]
    [ValidateSet('install','reconfigure','status','rollback','remove')] [string]$Action,
    [string]$Image,
    [ValidateRange(1024,65535)] [int]$Port,
    [switch]$Clients, [switch]$NoClients, [switch]$Inventory, [switch]$NoInventory,
    [string]$Lan, [string]$Subnet, [switch]$LocalOnly,
    [string]$StateDir = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'outbound-proxy')
)

$ErrorActionPreference = 'Stop'
$repository = 'ghcr.io/ikeniborn/outbound-proxy'
$prefix = [regex]::Escape($repository)
$digest = 'sha256:[0-9a-f]{64}'
$payload = 'windows-amd64.exe'
$label = 'io.github.ikeniborn.outbound-proxy.bootstrap'

function Invoke-Docker([string[]]$Arguments) {
    $output = & docker @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Docker $($Arguments[0]) exited $LASTEXITCODE." }
    return ($output -join "`n").Trim()
}

function Assert-Image([string]$Reference) {
    if ($Reference -cnotmatch "\A($prefix@)?$digest\z") { throw 'Expected an immutable local image.' }
    $items = @(ConvertFrom-Json (Invoke-Docker @('image','inspect',$Reference)))
    if ($items.Count -ne 1 -or $items[0].Id -cnotmatch "\A$digest\z") {
        throw 'Expected one image with a full local ID.'
    }
    if ($Reference.Contains('@')) {
        if ($items[0].RepoDigests -cnotcontains $Reference) { throw 'Image digest mismatch.' }
    } elseif ($items[0].Id -cne $Reference -and $items[0].Descriptor.digest -cne $Reference) {
        throw 'Local image ID mismatch.'
    }
}

function Resolve-Image([string]$Reference) {
    if ($Reference -cmatch "\A$digest\z") { return $Reference }
    if ($Reference -cnotmatch "\A$prefix(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@$digest)\z") {
        throw 'Select a reviewed tag, digest or full local image ID.'
    }
    $output = Invoke-Docker @('pull',$Reference)
    if ($Reference.Contains('@')) { return $Reference }
    $lines = @($output -split "`n" | Where-Object { $_ -cmatch "^Digest: $digest$" })
    if ($lines.Count -ne 1) { throw 'Cannot resolve a unique image digest.' }
    return "$repository@$($lines[0].Substring(8))"
}

function New-PrivateState([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($operator)
    foreach ($sid in $allowed) {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $null = [IO.Directory]::CreateDirectory($Path, $acl)
    } else {
        $null = [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl)
    }
}

function Assert-Private([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.PSIsContainer -ne $Directory -or $item.LinkType) { throw 'Unexpected installer path.' }
    $acl = Get-Acl -LiteralPath $Path
    if ($allowed -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {
        throw 'Unexpected owner of installer storage.'
    }
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
        Where-Object AccessControlType -eq Allow)
    if (!$rules.Count) { throw 'Missing access rules on installer storage.' }
    foreach ($rule in $rules) {
        if ($allowed -notcontains $rule.IdentityReference.Value) {
            throw 'Use private installer storage.'
        }
    }
}

function Remove-PendingContainer([IO.DirectoryInfo]$Receipt) {
    Assert-Private $Receipt.FullName $true
    if ($Receipt.Name -cnotmatch '^\.cleanup\.([a-f0-9]{32})$') { throw 'Invalid cleanup receipt.' }
    $token = $Matches[1]
    $data = @{}
    foreach ($key in @('endpoint','image','container')) {
        $file = Join-Path $Receipt.FullName $key
        Assert-Private $file $false
        $data[$key] = [IO.File]::ReadAllText($file).Trim()
    }
    if ($data.endpoint -cne $env:DOCKER_HOST) { throw 'Use the original Docker endpoint for cleanup.' }
    $id = $data.container
    if ($id -cnotmatch '\A[0-9a-f]{64}\z' -or $data.image -cnotmatch "\A($prefix@)?$digest\z") {
        throw 'Invalid cleanup identity.'
    }
    $found = Invoke-Docker @('container','ls','-a','--no-trunc','--filter',"id=$id",'--format','{{.ID}}')
    if ($found) {
        $items = @(ConvertFrom-Json (Invoke-Docker @('container','inspect',$id)))
        if ($found -cne $id -or $items.Count -ne 1 -or $items[0].Id -cne $id -or
            $items[0].State.Status -cne 'created' -or $items[0].Config.Image -cne $data.image -or
            $items[0].Config.Labels.$label -cne $token) {
            throw 'Cannot verify bootstrap container ownership.'
        }
        $null = Invoke-Docker @('rm','-v',$id)
    }
    Remove-Item -LiteralPath $Receipt.FullName -Recurse -Force
}

function Assert-Installer([string]$Path) {
    Assert-Private $Path $false
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $pin) {
        throw 'Installer digest mismatch.'
    }
}

function Copy-Installer([string]$Stage, [string]$Container) {
    # Preserve the Docker tar stream byte-for-byte, including on Windows PowerShell 5.1.
    $archive = Join-Path $Stage 'archive.tar'
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Command docker -CommandType Application | Select-Object -First 1).Source
    $start.Arguments = "cp ${Container}:/opt/outbound-proxy/installers/$payload -"
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $file = [IO.File]::Open($archive,'CreateNew','Write','None')
    try {
        $process = [Diagnostics.Process]::Start($start)
        try {
            $process.StandardOutput.BaseStream.CopyTo($file)
            $process.WaitForExit()
            if ($process.ExitCode -ne 0) { throw 'Cannot copy installer.' }
        } finally { $process.Dispose() }
    } finally { $file.Dispose() }
    $listing = @(& tar --numeric-owner -tvf $archive)
    if ($LASTEXITCODE -ne 0 -or $listing.Count -ne 1 -or
        $listing[0] -cnotmatch '^-rwxr-xr-x\s+(0/0|\d+\s+0\s+0)\s+.*\s+windows-amd64\.exe$') {
        throw 'Unsafe installer archive.'
    }
    & tar -xf $archive -C $Stage -- $payload
    if ($LASTEXITCODE -ne 0) { throw 'Cannot extract installer.' }
    $path = Join-Path $Stage $payload
    Assert-Installer $path
    return $path
}

$oldHost = $env:DOCKER_HOST
$oldContext = $env:DOCKER_CONTEXT
$oldSelected = $env:OP_SELECTED_IMAGE
$oldUtility = $env:OP_UTILITY_IMAGE
$oldTar = $env:TAR_OPTIONS
$code = 1
$applied = $false
try {
    $env:OP_SELECTED_IMAGE = $null
    $env:TAR_OPTIONS = $null
    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($env:OS -ne 'Windows_NT' -or $arch -ne 'AMD64') { throw 'Unsupported installer platform.' }
    $operator = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $allowed = @($operator.Value, 'S-1-5-18', 'S-1-5-32-544')
    $pins = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'installer.sha256') |
        Where-Object { $_ -cmatch '^[0-9a-f]{64}  windows-amd64\.exe$' })
    if ($pins.Count -ne 1) { throw 'Missing or ambiguous reviewed installer digest.' }
    $pin = $pins[0].Substring(0,64)
    if ($PSBoundParameters.ContainsKey('Image') -and (!$Image -or $Action -notin @('install','reconfigure'))) {
        throw 'Use an image with install or reconfigure.'
    }

    $context = Invoke-Docker @('context','show')
    if (!$context -or $context.StartsWith('-') -or $context.Contains("`n")) { throw 'Invalid Docker context.' }
    if (!$env:DOCKER_HOST -or $env:DOCKER_CONTEXT) {
        $env:DOCKER_HOST = Invoke-Docker @('context','inspect','--format','{{.Endpoints.docker.Host}}',$context)
    }
    if ($env:DOCKER_HOST -cnotmatch '\Anpipe:////\./pipe/[A-Za-z0-9_.-]+\z') {
        throw 'Select a local Docker Desktop named pipe.'
    }
    $env:DOCKER_CONTEXT = $null
    if ((Invoke-Docker @('info','--format','{{.OSType}}')) -cne 'linux') { throw 'Select Linux containers.' }
    if ($Image) {
        $env:OP_SELECTED_IMAGE = Resolve-Image $Image
        Assert-Image $env:OP_SELECTED_IMAGE
    }

    $StateDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StateDir)
    if ($StateDir.StartsWith('\\')) { throw 'Use local installer storage.' }
    $parent = [IO.Directory]::GetParent($StateDir)
    while ($parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe state path.' }
        $parent = $parent.Parent
    }
    if ($Image -and !(Test-Path -LiteralPath $StateDir)) { New-PrivateState $StateDir }
    Assert-Private $StateDir $true
    foreach ($pending in Get-ChildItem -LiteralPath $StateDir -Directory -Force -Filter '.cleanup.*') {
        Remove-PendingContainer $pending
    }
    $cache = Join-Path $StateDir "installer-$pin"
    $cached = Join-Path $cache 'installer.exe'
    $utility = Join-Path $cache 'utility-image'
    if ($Image) {
        $token = [guid]::NewGuid().ToString('N')
        $stage = Join-Path $StateDir ".bootstrap.$token"
        $receipt = Join-Path $stage 'receipt'
        $cidfile = Join-Path $receipt 'container'
        $null = [IO.Directory]::CreateDirectory($receipt)
        try {
            Assert-Private $stage $true
            Assert-Private $receipt $true
            [IO.File]::WriteAllText((Join-Path $receipt 'endpoint'), $env:DOCKER_HOST)
            [IO.File]::WriteAllText((Join-Path $receipt 'image'), $env:OP_SELECTED_IMAGE)
            $null = Invoke-Docker @('create','--cidfile',$cidfile,'--label',"$label=$token",'--pull','never','--network','none',$env:OP_SELECTED_IMAGE)
            $id = [IO.File]::ReadAllText($cidfile).Trim()
            if ($id -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid container ID.' }
            $path = Copy-Installer $stage $id
            if (!(Test-Path -LiteralPath $cache)) {
                $candidate = Join-Path $stage 'candidate'
                $null = [IO.Directory]::CreateDirectory($candidate)
                Assert-Private $candidate $true
                [IO.File]::Move($path, (Join-Path $candidate 'installer.exe'))
                [IO.File]::WriteAllText((Join-Path $candidate 'utility-image'), $env:OP_SELECTED_IMAGE)
                [IO.Directory]::Move($candidate, $cache)
            }
        } finally {
            $keepStage = $false
            try {
                if ([IO.File]::Exists($cidfile)) {
                    $id = [IO.File]::ReadAllText($cidfile).Trim()
                    if ($id -cmatch '\A[0-9a-f]{64}\z') {
                        try { $null = Invoke-Docker @('rm','-v',$id) }
                        catch {
                            $keepStage = $true
                            [IO.Directory]::Move($receipt, (Join-Path $StateDir ".cleanup.$token"))
                            $keepStage = $false
                            throw
                        }
                    }
                }
            } finally {
                if (!$keepStage) { Remove-Item -LiteralPath $stage -Force -Recurse }
            }
        }
    }
    Assert-Private $cache $true
    if (!$Image -or (Test-Path -LiteralPath $utility)) { Assert-Private $utility $false }
    if ($Image) {
        $env:OP_UTILITY_IMAGE = $env:OP_SELECTED_IMAGE
    } else {
        $env:OP_UTILITY_IMAGE = [IO.File]::ReadAllText($utility)
        Assert-Image $env:OP_UTILITY_IMAGE
    }

    $arguments = @('-Action', $Action, '-StateDir', $StateDir)
    foreach ($key in $PSBoundParameters.Keys) {
        $value = $PSBoundParameters[$key]
        if ($key -in @('Image','Port','Lan','Subnet')) { $arguments += @("-$key", [string]$value) }
        if ($key -in @('Clients','NoClients','Inventory','NoInventory','LocalOnly') -and $value) {
            $arguments += "-$key"
        }
    }
    Assert-Installer $cached
    & $cached @arguments
    # Keep the initial receipt for an interrupted first install. Replace it only after success.
    if ($Image -and $LASTEXITCODE -eq 0) {
        $applied = $true
        $tmp = Join-Path $cache ('.utility.' + [guid]::NewGuid())
        try {
            [IO.File]::WriteAllText($tmp, $env:OP_SELECTED_IMAGE)
            Assert-Private $tmp $false
            if ([IO.File]::Exists($utility)) {
                [IO.File]::Replace($tmp, $utility, [Management.Automation.Language.NullString]::Value)
            } else {
                [IO.File]::Move($tmp, $utility)
            }
        } finally { [IO.File]::Delete($tmp) }
    }
    $code = $LASTEXITCODE
} catch {
    if ($applied) {
        [Console]::Error.WriteLine('Settings applied. Utility receipt update failed. Check status before retrying.')
    } else {
        [Console]::Error.WriteLine("Deployment failed: $($_.Exception.Message)")
    }
} finally {
    $env:DOCKER_HOST = $oldHost
    $env:DOCKER_CONTEXT = $oldContext
    $env:OP_SELECTED_IMAGE = $oldSelected
    $env:OP_UTILITY_IMAGE = $oldUtility
    $env:TAR_OPTIONS = $oldTar
}
exit $code
