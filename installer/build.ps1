param(
    [string]$Configuration = 'Release',
    [string]$DriverPackage
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$stage = Join-Path $PSScriptRoot 'stage'
$app = Join-Path $stage 'app'
$driver = Join-Path $stage 'driver'
$signed = Join-Path $root 'drivers\Cocytus\signed'

if (-not $DriverPackage) { $DriverPackage = $signed }
$cocytusDefault = if ((Resolve-Path $DriverPackage -ErrorAction SilentlyContinue).Path -eq (Resolve-Path $signed -ErrorAction SilentlyContinue).Path) { 1 } else { 0 }

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force $app | Out-Null

function Get-BinaryVersion([string]$Path) {
    $assembly = try { [Reflection.AssemblyName]::GetAssemblyName($Path).Version } catch { [version]'0.0' }
    $v = (Get-Item $Path).VersionInfo
    $file = [version]::new($v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
    [pscustomobject]@{ Assembly = $assembly; File = $file }
}

function Test-Newer($New, $Have) {
    if ($New.Assembly -ne $Have.Assembly) { return $New.Assembly -gt $Have.Assembly }
    return $New.File -gt $Have.File
}

foreach ($project in 'src\Omegamon.Service\Omegamon.Service.csproj', 'src\Omegamon.Digivice\Omegamon.Digivice.csproj') {
    $out = Join-Path $stage ('publish\' + [IO.Path]::GetFileNameWithoutExtension($project))
    dotnet publish (Join-Path $root $project) -c $Configuration -r win-x64 --self-contained true -o $out --nologo
    if ($LASTEXITCODE -ne 0) { throw "publish failed: $project" }
    foreach ($file in Get-ChildItem $out -Recurse -File) {
        $target = Join-Path $app $file.FullName.Substring($out.Length + 1)
        if (Test-Path $target) {
            if ((Get-FileHash $target).Hash -eq (Get-FileHash $file.FullName).Hash) { continue }
            if ($file.Extension -notin '.dll', '.exe') {
                Write-Host "Shared $($file.Name) differs; keeping the first one."
                continue
            }
            $have = Get-BinaryVersion $target
            $new = Get-BinaryVersion $file.FullName
            if (-not (Test-Newer $new $have)) { continue }
            Write-Host "Shared $($file.Name): $($have.Assembly)/$($have.File) -> $($new.Assembly)/$($new.File)"
        }
        New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
        Copy-Item $file.FullName $target -Force
    }
}

if (Test-Path (Join-Path $DriverPackage 'omegamon-cocytus.inf')) {
    New-Item -ItemType Directory -Force $driver | Out-Null
    Copy-Item (Join-Path $DriverPackage '*') $driver -Include *.inf, *.sys, *.cat
    Write-Host "Driver package: $DriverPackage (installed by default: $cocytusDefault)"
} else {
    $cocytusDefault = 0
    Write-Host "No driver package at $DriverPackage; building the MSI without Cocytus."
}

dotnet build (Join-Path $PSScriptRoot 'Omegamon.Installer.wixproj') -c $Configuration --nologo --no-incremental -p:CocytusDefault=$cocytusDefault
if ($LASTEXITCODE -ne 0) { throw 'MSI build failed' }

Get-ChildItem (Join-Path $PSScriptRoot 'bin') -Recurse -Filter *.msi | ForEach-Object { Write-Host "MSI: $($_.FullName) ($([Math]::Round($_.Length / 1MB, 1)) MB)" }
