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
$testSigned = Join-Path $root 'drivers\Cocytus\bin\Release\Cocytus'

if (-not $DriverPackage) {
    $DriverPackage = if (Test-Path (Join-Path $signed 'omegamon-cocytus.inf')) { $signed } else { $testSigned }
}
$cocytusDefault = if ((Resolve-Path $DriverPackage -ErrorAction SilentlyContinue).Path -eq (Resolve-Path $signed -ErrorAction SilentlyContinue).Path) { 1 } else { 0 }

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force $app | Out-Null

foreach ($project in 'src\Omegamon.Service\Omegamon.Service.csproj', 'src\Omegamon.Digivice\Omegamon.Digivice.csproj') {
    dotnet publish (Join-Path $root $project) -c $Configuration -r win-x64 --self-contained true -o $app --nologo
    if ($LASTEXITCODE -ne 0) { throw "publish failed: $project" }
}

if (Test-Path (Join-Path $DriverPackage 'omegamon-cocytus.inf')) {
    New-Item -ItemType Directory -Force $driver | Out-Null
    Copy-Item (Join-Path $DriverPackage '*') $driver -Include *.inf, *.sys, *.cat
    Write-Host "Driver package: $DriverPackage (installed by default: $cocytusDefault)"
} else {
    $cocytusDefault = 0
    Write-Warning "Driver package not found at $DriverPackage; building the MSI without Cocytus."
}

dotnet build (Join-Path $PSScriptRoot 'Omegamon.Installer.wixproj') -c $Configuration --nologo -p:CocytusDefault=$cocytusDefault
if ($LASTEXITCODE -ne 0) { throw 'MSI build failed' }

Get-ChildItem (Join-Path $PSScriptRoot 'bin') -Recurse -Filter *.msi | ForEach-Object { Write-Host "MSI: $($_.FullName) ($([Math]::Round($_.Length / 1MB, 1)) MB)" }
