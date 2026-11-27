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

$publish = [ordered]@{
    'src\Omegamon.Digivice\Omegamon.Digivice.csproj' = $app
    'src\Omegamon.Service\Omegamon.Service.csproj' = Join-Path $stage 'service'
}
foreach ($project in $publish.Keys) {
    dotnet publish (Join-Path $root $project) -c $Configuration -r win-x64 --self-contained true -o $publish[$project] --nologo
    if ($LASTEXITCODE -ne 0) { throw "publish failed: $project" }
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
