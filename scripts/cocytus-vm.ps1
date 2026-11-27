#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][ValidateSet('Prepare', 'Install', 'Verifier', 'Status', 'Uninstall')][string]$Step,
    [string]$Package = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
$Driver = 'omegamon-cocytus.sys'
$Service = 'OmegamonCocytus'

function Find-PackageFile([string]$Name) {
    $file = Get-ChildItem -Path $Package -Recurse -Filter $Name -File | Where-Object { $_.FullName -notmatch '\\Debug\\' } | Select-Object -First 1
    if (-not $file) { throw "$Name não encontrado em $Package" }
    $file.FullName
}

function Invoke-InfSection([string]$Section) {
    $inf = Join-Path (Split-Path (Find-PackageFile 'omegamon-cocytus.cat')) 'omegamon-cocytus.inf'
    $p = Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection $Section 132 $inf" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "InstallHinfSection $Section terminou com $($p.ExitCode)" }
}

switch ($Step) {
    'Prepare' {
        if ((Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) -eq $true) { throw 'Desligue o Secure Boot da VM antes (Hyper-V: Configurações › Segurança).' }
        $cer = Find-PackageFile 'omegamon-cocytus.cer'
        Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
        bcdedit /set testsigning on | Out-Null
        Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name CrashDumpEnabled -Value 2
        Write-Host 'Certificado de teste instalado e testsigning ligado. Reinicie e rode -Step Install.'
    }
    'Install' {
        Invoke-InfSection 'DefaultInstall.NTamd64'
        sc.exe start $Service | Out-Null
        sc.exe query $Service
        if ((Get-CimInstance Win32_SystemDriver -Filter "Name='$Service'").State -ne 'Running') { Write-Warning "$Service não está rodando." }
        Write-Host 'Driver carregado. Rode -Step Verifier para ligar o Driver Verifier.'
    }
    'Verifier' {
        verifier /standard /driver $Driver
        Write-Host 'Reinicie a VM. Depois abra o Omegamon, ative o bloqueio e percorra os cenários do todo; confira com -Step Status.'
    }
    'Status' {
        sc.exe query $Service
        verifier /querysettings
        verifier /query
        $dumps = @(Get-ChildItem C:\Windows\Minidump -File -ErrorAction SilentlyContinue) + @(Get-Item C:\Windows\MEMORY.DMP -ErrorAction SilentlyContinue)
        if ($dumps.Count -gt 0) { $dumps | Format-Table FullName, LastWriteTime, Length } else { Write-Host 'Nenhum dump de tela azul.' }
    }
    'Uninstall' {
        sc.exe stop $Service | Out-Null
        verifier /reset | Out-Null
        Invoke-InfSection 'DefaultUninstall.NTamd64'
        Write-Host 'Driver removido e Verifier desligado. Para voltar ao normal: bcdedit /set testsigning off e reinicie.'
    }
}
