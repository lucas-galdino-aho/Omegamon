# Omegamon

Firewall de host para Windows: mostra em tempo real toda conexão de entrada e saída, quem a fez (processo, serviço, assinatura) e para onde vai (DNS, geolocalização, dono do IP, reputação). Cada conexão nova vira uma decisão: liberar ou bloquear.

> Omegamon é um Digimon do tipo Vacina, com vantagem sobre o tipo Vírus.

## Download

O instalador fica na página de [Releases](https://github.com/lucas-galdino-aho/Omegamon/releases/latest).

A primeira versão oficial ainda não foi publicada: ela sai junto com o driver Cocytus assinado pela Microsoft e testado. Até lá, compile a partir do código (veja [Build e testes](#build-e-testes)).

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

- Windows 10 1809+ ou Windows 11, x64
- .NET 8 SDK
- Execução como administrador (serviço e interface)

## Build e testes

```powershell
dotnet build Omegamon.sln -c Release
dotnet test tests/Omegamon.Tests
```

## Driver Cocytus (somente em VM)

Requer Visual Studio 2022 com "Desktop development with C++" e o Windows Driver Kit (WDK). Windows 10 2004 ou mais recente.

```powershell
msbuild drivers\Cocytus\Cocytus.vcxproj /p:Configuration=Release /p:Platform=x64
```

O build assina o driver com certificado de teste. Na VM, com Secure Boot desligado:

```powershell
bcdedit /set testsigning on
```

Reinicie e copie `drivers\Cocytus\bin\Release\omegamon-cocytus.sys` para `out\Release\` antes do `install`. Fora da VM, com Secure Boot, o driver precisa de assinatura da Microsoft (certificado EV + Partner Center).

## Execução

Os dois executáveis saem em `out\<Configuração>\`. Abra só o `Omegamon.exe`: se o serviço não estiver rodando, a interface inicia o `omegamon-service.exe` da mesma pasta (sem console; log em `%LocalAppData%\Omegamon\omegamon-service.log`) e o encerra ao fechar. Se o serviço do Windows estiver instalado, ela apenas o inicia e ele continua rodando depois.

A interface fica na bandeja: o ícone mostra o estado (verde monitor, laranja bloqueio ativo, âmbar conexões seguradas ou alertas, vermelho desconectado), o clique abre a janela, e fechar a janela só a esconde. Para encerrar, use "Sair" no menu do ícone. Em Configurações › Interface, "Iniciar com o Windows" cria uma tarefa agendada que abre o Omegamon na bandeja no login, já elevado.

Como serviço do Windows:

```powershell
omegamon-service.exe install
omegamon-service.exe uninstall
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
omegamon-service.exe digiegg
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
