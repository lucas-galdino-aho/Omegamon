#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][ValidateSet('Prepare', 'Install', 'Verifier', 'Status', 'Uninstall', 'Restore')][string]$Step,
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

function Suspend-BitLockerForBoots([int]$Boots) {
    $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
    if ($vol -and $vol.ProtectionStatus -eq 'On') {
        Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount $Boots | Out-Null
        Write-Host "BitLocker suspenso por $Boots reinício(s); volta sozinho depois."
    }
}

function Test-SecureBoot { (Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) -eq $true }

switch ($Step) {
    'Prepare' {
        if (Test-SecureBoot) {
            Suspend-BitLockerForBoots 2
            Write-Host 'Secure Boot ligado: o Windows não aceita testsigning assim.'
            Write-Host 'Entre no firmware (Configurações › Recuperação › Inicialização avançada › Configurações de firmware UEFI), desligue o Secure Boot e rode -Step Prepare de novo.'
            return
        }
        $cer = Find-PackageFile 'omegamon-cocytus.cer'
        Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
        Suspend-BitLockerForBoots 1
        bcdedit /set testsigning on | Out-Null
        Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name CrashDumpEnabled -Value 2
        Write-Host 'Certificado de teste instalado e testsigning ligado. Reinicie e rode -Step Install.'
    }
    'Install' {
        if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions -notmatch 'TESTSIGNING') { throw 'testsigning não está ativo neste boot: rode -Step Prepare e reinicie.' }
        Invoke-InfSection 'DefaultInstall.NTamd64'
        sc.exe start $Service | Out-Null
        sc.exe query $Service
        if ((Get-CimInstance Win32_SystemDriver -Filter "Name='$Service'").State -ne 'Running') { Write-Warning "$Service não está rodando." }
        Write-Host 'Driver carregado. Rode -Step Verifier para ligar o Driver Verifier.'
    }
    'Verifier' {
        verifier /standard /driver $Driver
        verifier /bootmode resetonbootfail
        Write-Host 'Reinicie. Depois abra o Omegamon, ative o bloqueio e percorra os cenários do todo; confira com -Step Status.'
        Write-Host 'Se mesmo assim não iniciar: Modo de Segurança › prompt de admin › verifier /reset.'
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
        Write-Host 'Driver removido e Verifier desligado. Para voltar a máquina ao normal rode -Step Restore.'
    }
    'Restore' {
        verifier /reset | Out-Null
        $cer = Find-PackageFile 'omegamon-cocytus.cer'
        $thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cer).Thumbprint
        foreach ($store in 'Root', 'TrustedPublisher') {
            Get-ChildItem "Cert:\LocalMachine\$store\$thumb" -ErrorAction SilentlyContinue | Remove-Item
        }
        Suspend-BitLockerForBoots 2
        bcdedit /set testsigning off | Out-Null
        Write-Host 'Certificado de teste removido e testsigning desligado. Reinicie, entre no firmware e religue o Secure Boot.'
    }
}
