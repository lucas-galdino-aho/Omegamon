# Omegamon

Firewall de host para Windows: mostra em tempo real toda conexão de entrada e saída, quem a fez (processo, serviço, assinatura) e para onde vai (DNS, geolocalização, dono do IP, reputação). Cada conexão nova vira uma decisão: liberar ou bloquear.

> Omegamon é um Digimon do tipo Vacina, com vantagem sobre o tipo Vírus.

## Download

O instalador fica na página de [Releases](https://github.com/lucas-galdino-aho/Omegamon/releases/latest).

A primeira versão oficial ainda não foi publicada: ela sai junto com o driver Cocytus assinado pela Microsoft e testado. Até lá, cada commit no `main` gera um MSI de teste (sem assinatura) no [Actions](https://github.com/lucas-galdino-aho/Omegamon/actions/workflows/build.yml), no artefato `omegamon-installer`.

## Módulos

| Módulo | Função |
|---|---|
| **WarGreymon** | Motor de bloqueio. Filtros na Windows Filtering Platform (WFP): bloqueio padrão nas duas direções e regras de liberação/bloqueio. |
| **Cocytus** | Driver de kernel (callout WFP) que congela a conexão de saída sem regra até você decidir. Sem resposta no prazo, bloqueia. |
| **MetalGarurumon** | Sensor. ETW do kernel (TCP/UDP), ETW do cliente DNS e eventos de descarte do WFP. |
| **Analyzer** | Inteligência: processo, serviços, assinatura, linha de comando, classificação do IP, geolocalização e ASN offline (DB-IP Lite), DNS reverso e AbuseIPDB (opcional). Alerta de entradas suspeitas repetidas por IP ou por dono. |
| **Omega In Force** | Análise opcional por IA de uma conexão ou das suspeitas: lê o contexto redigido do Analyzer e sugere liberar ou bloquear, com o motivo. |
| **Crests** | Regras (armazenamento e avaliação), incluindo a lista base sempre liberada. Destino por IP, CIDR, nome, domínio ou dono do IP (`AS15169`). |
| **DigiEgg** | Proteção contra se trancar fora: ao ativar o bloqueio, é preciso confirmar dentro do tempo configurado; sem confirmação, tudo é revertido. |
| **Jogress** | Comunicação entre o serviço e a interface por named pipe (somente Administradores e SYSTEM). |
| **Digivice** | Interface WPF: painel, conexões (agrupáveis por app, destino, dono, país, porta, decisão ou direção), pendentes, regras (agrupáveis, remoção em lote e detalhes de cada regra: por que existe, a conexão analisada na decisão, a sugestão da IA e a atividade dos últimos 7 dias), bloqueios (histórico de 7 dias) e configurações. |
| **Alter-S** | Troca de identidade de rede: IPv6 temporário com rotação suave ou imediata e rotação entre perfis WireGuard. Desabilitado em máquina gerenciada. |
| **Gabumon** | Overlay sempre no topo, mesmo com o Digivice minimizado, para liberar ou bloquear cada conexão nova sem tirar o foco do teclado. |

## Modos

- **Monitor** (padrão): observa e classifica, não bloqueia nada. O que uma regra de bloqueio pegaria aparece como "Bloquearia".
- **Bloqueio ativo**: tudo sem regra de liberação é bloqueado. A lista base (loopback, DNS, DHCP/DHCPv6, NTP e o próprio serviço) continua liberada.

Com o driver Cocytus carregado, o bloqueio ativo **segura** a conexão de saída: o app fica esperando enquanto o Gabumon pergunta. Sem o driver, a conexão é bloqueada, aparece em Pendentes e passa na próxima tentativa depois de liberada. Conexões de entrada são sempre bloqueadas e avisadas.

Em máquinas gerenciadas (EDR, VPN, Intune, Zscaler etc. detectados), o bloqueio ativo vem desabilitado. Para forçar, defina `"AllowEnforceOnManagedDevice": true` em `%ProgramData%\Omegamon\settings.json`.

## Requisitos

- Windows 10 1809+ ou Windows 11, x64 (o Cocytus exige Windows 10 2004+)
- Execução como administrador (serviço e interface)
- Para compilar: .NET 8 SDK; para o driver, Visual Studio 2022 com o WDK (ou o CI)

## Build e testes

```powershell
dotnet build Omegamon.sln -c Release
dotnet test tests/Omegamon.Tests
```

## Instalador

O MSI instala o serviço e o Digivice (self-contained, sem precisar do .NET) em `C:\Program Files\Omegamon`, cria o atalho no menu Iniciar e registra e inicia o serviço do Windows. Ao desinstalar, remove antes todos os filtros WFP do Omegamon e o driver.

```powershell
./installer/build.ps1
msiexec /i installer\bin\Release\Omegamon-0.1.4.msi
```

Sem o Cocytus, o bloqueio ativo usa só o WFP: conexões sem regra são bloqueadas e avisadas em vez de seguradas. O MSI só leva o driver quando existe o pacote assinado pela Microsoft em `drivers\Cocytus\signed\` (`.inf`, `.sys`, `.cat`), e então o instala por padrão. Para testar o pacote assinado com certificado de teste: `./installer/build.ps1 -DriverPackage <pasta Release\Cocytus do artefato>` e `msiexec /i ... INSTALLCOCYTUS=1`.

Um tag `v*` (ex.: `v0.1.4`, igual à `Version` do `Directory.Build.props`) roda o CI e cria uma Release **rascunho** com o MSI; a publicação é manual. O CAB do driver fica só no artefato `cocytus-attestation`.

## Driver Cocytus

O CI (`.github/workflows/build.yml`, runner `windows-2022` com VS 2022 e WDK) compila o driver em Release, com análise de código, e em Debug, valida o INF (InfVerif), gera o catálogo (Inf2Cat) e publica:

- `cocytus`: pacote assinado com certificado de teste (`Release\Cocytus\` com `.inf`, `.sys`, `.cat`) e o `omegamon-cocytus.cer`
- `cocytus-attestation`: CAB (`.inf`, `.sys`, `.pdb`) para a submissão de attestation signing no Partner Center, assinado antes com certificado EV

Para compilar localmente: `msbuild drivers\Cocytus\Cocytus.vcxproj /p:Configuration=Release /p:Platform=x64` com o MSBuild x64 (o de 32 bits não carrega o InfVerif do WDK 26100).

### Teste com Driver Verifier

Em uma VM ou em máquina que você consiga recuperar, extraia o artefato `cocytus` e, em um PowerShell elevado:

```powershell
.\scripts\cocytus-test.ps1 -Step Prepare -Package <pasta do artefato>    # suspende o BitLocker; com Secure Boot ligado, desligue no firmware e rode de novo; depois certificado de teste, testsigning, dump; reinicie
.\scripts\cocytus-test.ps1 -Step Install -Package <pasta do artefato>    # instala pelo INF e carrega o driver
.\scripts\cocytus-test.ps1 -Step Verifier                                # liga o Driver Verifier (desliga sozinho se o boot falhar); reinicie
.\scripts\cocytus-test.ps1 -Step Status                                  # estado do driver, do Verifier e dumps
.\scripts\cocytus-test.ps1 -Step Uninstall -Package <pasta do artefato>
.\scripts\cocytus-test.ps1 -Step Restore -Package <pasta do artefato>    # remove o certificado de teste e desliga o testsigning; religue o Secure Boot
```

Com o driver carregado, instale o MSI (sem `INSTALLCOCYTUS`, o driver já está no sistema) e percorra os cenários do `todo.md`: segurar, liberar, timeout, fechar o Digivice com conexões seguradas, parar o serviço e descarregar o driver.

## Execução

Instalado, a interface fica em `C:\Program Files\Omegamon` e o serviço em `C:\Program Files\Omegamon\service` (cada um com o seu runtime, sem DLLs compartilhadas); compilado, os dois executáveis saem em `out\<Configuração>\`. Abra só o `Omegamon.exe`: se o serviço não estiver rodando, a interface inicia o `omegamon-service.exe` de `service\`, ou da mesma pasta no build (sem console; log em `%LocalAppData%\Omegamon\omegamon-service.log`) e o encerra ao fechar. Se o serviço do Windows estiver instalado, ela apenas o inicia e ele continua rodando depois.

A interface fica na bandeja: o ícone mostra o estado (verde monitor, laranja bloqueio ativo, âmbar conexões seguradas ou alertas, vermelho desconectado), o clique abre a janela, e fechar a janela só a esconde. Para encerrar, use "Sair" no menu do ícone. Em Configurações › Interface, "Iniciar com o Windows" cria uma tarefa agendada que abre o Omegamon na bandeja no login, já elevado.

Como serviço do Windows (o MSI já faz isso):

```powershell
omegamon-service.exe install              # idempotente; --cocytus instala também o pacote do driver de driver\
omegamon-service.exe uninstall            # remove os filtros WFP, o driver e o serviço
```

## Omega In Force: análise por IA (opcional)

Em Configurações › Inteligência › Omega In Force, ligue a opção, escolha o provedor e cole a chave:

- **Claude (Anthropic):** SDK oficial, modelo padrão `claude-opus-5-5`, resposta em JSON estruturado e fallback automático do servidor se o modelo recusar.
- **Compatível com OpenAI:** qualquer endpoint `/v1/chat/completions` (OpenAI, OpenRouter, Groq, Gemini, Azure, Ollama, LM Studio). Com um modelo local nada sai da máquina.

O serviço analisa sozinho as conexões pendentes marcadas como suspeitas, até o limite diário, e qualquer conexão pelo botão "Analisar com IA" no detalhe. A sugestão (bloquear, liberar ou investigar, com confiança, motivos e o que verificar) aparece em Conexões, Pendentes e no Gabumon. A decisão continua sendo sua.

O que é enviado é redigido: o perfil do usuário vira `%USERPROFILE%`, os argumentos da linha de comando são omitidos, IPs locais e o nome da máquina não vão, e do payload só seguem metadados (SNI, ALPN, método e caminho HTTP sem query, nomes DNS, tamanhos). "Ver o que foi enviado" mostra o JSON exato de cada análise. A chave fica em `settings.json`, na pasta protegida do serviço. Em máquina corporativa, confirme com a política da empresa antes de usar um provedor externo.

Sinais de alerta (usados pelo filtro "Só suspeitas", pelo modo do Gabumon e pela análise automática): reputação ruim no AbuseIPDB, assinatura inválida, app sem assinatura fora das pastas do sistema, app em pasta temporária/Downloads/Público, ferramentas do Windows abusadas por malware (PowerShell, rundll32, mshta, certutil…) falando com a internet, portas típicas de malware/Tor/IRC, IP sem nome DNS em porta incomum e entrada vinda da internet.

## Recuperação de emergência

Se a rede parar e a interface não estiver acessível, em um terminal elevado:

```powershell
& "C:\Program Files\Omegamon\service\omegamon-service.exe" digiegg
```

Isso remove todos os filtros WFP do Omegamon e volta ao modo monitor. Se o executável não estiver disponível, os filtros podem ser listados com `netsh wfp show filters` (provider `Omegamon`).

## Dados

| Caminho | Conteúdo |
|---|---|
| `%ProgramData%\Omegamon\crests.json` | Regras permanentes, com a origem de cada uma |
| `%ProgramData%\Omegamon\activity.json` | Histórico de 7 dias: bloqueios e atividade das regras, agregados por app, destino e porta |
| `%ProgramData%\Omegamon\settings.json` | Configurações do serviço |
| `%ProgramData%\Omegamon\intel\` | Bases DB-IP Lite (`.mmdb`) |
| `%LocalAppData%\Omegamon\digivice.json` | Preferências da interface |

Geolocalização: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0.
