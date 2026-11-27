# Omegamon

Firewall de host para Windows (.NET 8 + driver de kernel WFP). Visão geral dos módulos, instalação e dados no `README.md`.

## Convenções

- Sem comentários no código; documentação só onde for estritamente necessária.
- Nomes de módulos só da linhagem do Omegamon: linha do Agumon (Agumon, Greymon, MetalGreymon, WarGreymon), linha do Gabumon (Gabumon, Garurumon, WereGarurumon, MetalGarurumon), o próprio Omegamon, as variantes deles (Omegamon X, Zwart, Alter-S, Merciful Mode, BlackWarGreymon…) e suas habilidades (Gaia Force, Cocytus Breath, Grey Sword, Garuru Cannon, Omega In Force…). Proponha o nome com o motivo e confirme antes. Classes não repetem o namespace (`WarGreymonEngine`, `AlterSEngine`).
- Backlog em `todo.md`. Item concluído sai do `todo.md` e é acrescentado ao `done.md` sob um título com a data; entradas antigas do `done.md` não são reescritas.
- Repositório público: nenhum arquivo, mensagem de commit ou texto pode ter dado pessoal (nome, e-mail, empresa, caminhos com usuário) nem detalhes da máquina de quem desenvolve (agentes instalados, medições "nesta máquina", hosts, IPs). Escreva de forma genérica ("em máquina gerenciada", "em uma máquina de teste").
- Mensagens de commit e textos para o usuário em português.

## Build e testes

```powershell
dotnet build Omegamon.sln -c Release
dotnet test Omegamon.sln -c Release
./installer/build.ps1
```

- Se o Digivice ou o serviço estiverem abertos a partir de `out\Debug`, compile em Release.
- Estruturas e GUIDs do WFP: confira contra os headers do Windows SDK; `tests/Omegamon.Tests/WfpLayoutTests.cs` verifica tamanhos e offsets x64 e deve crescer junto.
- Driver: `msbuild drivers\Cocytus\Cocytus.vcxproj /p:Configuration=Release /p:Platform=x64` com o MSBuild x64 (o de 32 bits não carrega o InfVerif do WDK 26100). Sem WDK local, use o CI.

## CI

`.github/workflows/build.yml` (windows-2022): jobs `cocytus` (driver Release com análise de código e Debug, InfVerif, Inf2Cat, CAB de attestation), `app` (build e testes), `installer` (MSI; leva o driver só quando houver o pacote assinado pela Microsoft em `drivers/Cocytus/signed/`) e `release` (só em tag `v*`: Release rascunho com o MSI).

O passo `Report` publica como anotações (visíveis pela API pública, sem login) os avisos e erros do MSBuild, se a análise de código e o InfVerif rodaram, e os arquivos gerados. Logs brutos e artefatos exigem login no GitHub.

## Segurança ao testar

- O bloqueio ativo instala filtros WFP persistentes: teste em VM ou em máquina que você consiga recuperar. Saída de emergência: `omegamon-service.exe digiegg` (remove todos os filtros do Omegamon e volta ao modo Monitor).
- O Cocytus assinado com certificado de teste só carrega com `bcdedit /set testsigning on` e Secure Boot desligado: use VM ou máquina recuperável (`scripts/cocytus-test.ps1`). Teste com Driver Verifier ligado.
- Em máquina gerenciada (EDR, VPN, proxy corporativo), o bloqueio ativo e o Alter-S vêm desabilitados e só são liberados por opção explícita do usuário.

## Release oficial

As primeiras versões saem sem o Cocytus: MSI do CI, tag `v<Version>` e publicação da Release rascunho. O Cocytus entra numa versão posterior, depois de testado com Driver Verifier e assinado pela Microsoft (certificado EV + attestation signing no Partner Center). Fluxo: assinar com o EV o CAB do artefato `cocytus-attestation`, submeter, colocar o pacote devolvido em `drivers/Cocytus/signed/` (o instalador passa a usá-lo e a instalar o driver por padrão), assinar o MSI, criar o tag `v<Version>` e publicar a Release rascunho.
