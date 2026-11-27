# DONE

## 2026-11-24

- Solução .NET 8 (WPF) com os módulos Core/Crests, WarGreymon, MetalGarurumon, Analyzer, Jogress, Service e Digivice
- WarGreymon: interop WFP (provider, sublayer, filtros persistentes, transações, assinatura de eventos de descarte); bloqueio padrão nas duas direções e regras por app, IP/CIDR, domínio (via DNS observado), porta e protocolo
- DigiEgg: confirmação obrigatória com timer ao ativar o bloqueio; reversão automática; reversão se o serviço parar antes de confirmar; comando `digiegg` de emergência
- Lista base sempre liberada: loopback, DNS, DHCP/DHCPv6, NTP e o próprio serviço
- Detecção de máquina gerenciada (CrowdStrike, Defender for Endpoint, Intune, Zscaler, Cisco, entre outros) que desabilita o bloqueio ativo
- MetalGarurumon: sensor ETW do kernel (TCP/UDP, IPv4/IPv6) com deduplicação, sensor ETW do cliente DNS, carga inicial do cache DNS, mapa IP→nomes
- Analyzer: processo (caminho, descrição, fabricante, versão, assinatura Authenticode, serviços hospedados, linha de comando, processo pai, papel conhecido), classificação do IP, geolocalização e ASN offline (DB-IP Lite com download), DNS reverso e AbuseIPDB opcional com cota diária
- Serviço: modos Monitor e Bloqueio ativo, fila de pendentes agregada, contadores e linha do tempo de 60 minutos, regras "só esta vez" com expiração, CLI `install`/`uninstall`/`digiegg`, pasta de dados com ACL restrita
- Jogress: named pipe restrito a Administradores e SYSTEM, protegido contra ocupação prévia do nome
- Digivice: painel, conexões ao vivo (filtro, busca, pausa, detalhes de quem e para onde), pendentes com decisão (escopo, curinga de domínio, duração), regras (lista base, ativar/desativar, nova regra, remover), configurações; PT-BR/EN e tema escuro/claro trocáveis em tempo real; zoom de 80% a 160% (Ctrl +/−, Ctrl + roda do mouse); tamanho padrão único de botões e campos
- Testes: layout das structs WFP x64 conferido com o Windows SDK 10.0.16299, avaliação de regras, padrões de host, parser DNS, classificação de IP, estatísticas e smoke test de todas as telas nos dois temas e idiomas (sem erros de binding)

## 2026-11-24 (Cocytus e Gabumon)

- Cocytus: driver WFP de kernel (WDM, callouts em ALE_AUTH_CONNECT v4/v6) que segura conexões de saída sem regra com `FwpsPendOperation0`; fila de IRPs cancel-safe para eventos; veredito por IOCTL; cache de veredito para a reautorização; timeout bloqueia; sem interface conectada bloqueia na hora; fechar o último handle ou descarregar o driver bloqueia tudo o que estava segurado; device restrito a SYSTEM e Administradores
- Cliente Cocytus no serviço: dois handles síncronos (eventos e comandos), registro e início do driver por `sc`, integração com `install`/`uninstall`/`digiegg`
- WarGreymon: objetos de callout persistentes e filtro de callout como padrão de saída quando o driver está carregado; sem o driver, continua o bloqueio padrão (fail-closed)
- Serviço: conexões seguradas ligadas aos Pendentes; decidir libera ou bloqueia todas as tentativas seguradas do mesmo fluxo; regra que casa por DNS libera na hora; tempo para decidir configurável (5–115 s); voltar ao monitor libera o que estava segurado
- Gabumon: overlay sempre no topo e independente da janela principal (funciona com ela minimizada), sem roubar o foco; fila com navegação, contagem regressiva, escopo/curinga/duração, Liberar/Bloquear/Depois, atalhos Alt+A/B/D; modos só seguradas, todas as novas sem regra ou desligado
- Testes: protocolo binário do Cocytus conferido com o header C (offsets, IOCTLs, GUIDs), layout do `FWPM_CALLOUT0`, rastreamento de conexões seguradas e o Gabumon no smoke test (visível com a janela principal minimizada)
- Revisão independente do Cocytus aplicada: callouts desregistrados antes de limpar o estado no descarregamento (com nova tentativa se o WFP estiver ocupado); entrada de cache pré-alocada no pend para um bloqueio nunca virar liberação por falta de memória; veredito mais recente substitui o antigo para a mesma 5-tupla; limites de 512 conexões seguradas e 1024 vereditos em cache; reverificação sob lock ao inserir para não ficar segurada sem cliente; contagem de clientes sem reset concorrente; fila de eventos preserva eventos de conexões seguradas e não acumula sem cliente; checagem de tipo nos valores do WFP; `NDIS630` e sem exigência de bibliotecas Spectre no projeto; parada do cliente C# cancela em laço até a thread de leitura sair
- Correção dos manifestos dos executáveis (atributo `name` do `assemblyIdentity` corrompido na geração); o Digivice inicia o serviço sozinho (serviço do Windows se instalado, senão o `omegamon-service.exe` da mesma pasta, sem console e com log) e encerra o serviço que ele mesmo iniciou ao fechar; saída única em `out\<Configuração>\`
- Gabumon compacto (340 de largura, metade da altura): escopo com opções prontas (destino, *.domínio, destino:porta, qualquer destino), sem campo de texto; contagem regressiva sem sobreposição
- Texto nítido em qualquer escala/DPI (modo de texto Ideal); combos acompanham a troca de idioma
- Tema Garuru (linhagem Gabumon): índigo, pervinca, verde-água e branco-lavanda, com contraste conferido; tema e textos carregados por código antes da primeira janela
- Overlay fechado deixa de reagir ao ViewModel (evita reabrir durante o encerramento); testes não disparam mais o startup real do app
- Bloqueios externos visíveis no modo monitor: assinatura só leitura dos eventos de descarte do WFP (sem alterar a coleta global), descartes de multicast/broadcast ignorados
- Regras por dono do IP (ASN): destino `AS<número>`; no bloqueio ativo os filtros são criados quando um IP do dono aparece (resolução DNS, conexão segurada ou descarte), com prefixo de rede para bloqueios e IP exato para liberações; opção "→ dono" no Gabumon
- Alertas de entrada suspeita: 3 tentativas do mesmo IP ou 5 do mesmo dono em 10 minutos (1 tentativa com reputação ≥ 50%); cartão no Painel e faixa no Gabumon com Ignorar 24h, Bloquear IP e Bloquear dono (entrada e saída)
- Wizardmon: estado do IPv6 temporário (via WMI) e endereços com tempo de vida; rotação suave por vida preferida curta e troca imediata; rotação entre perfis WireGuard com intervalo automático; IP público sob demanda (api.ipify.org); ações desabilitadas em máquina gerenciada
- Destaque do menu acompanha a tela atual (atalhos Ctrl+1…6); Gabumon sincroniza ao ser criado
- Travamento sob volume alto corrigido: a interface junta as mensagens do serviço e aplica só a mais recente de cada tipo, com prioridade abaixo de desenho e teclado; lotes grandes de conexões entram de uma vez; o serviço envia Pendentes no máximo 1x/s (200 itens) e no máximo 400 eventos por envio
- Serviço iniciado pela interface vigia o processo dela (`--parent`) e encerra junto, mesmo se a interface for fechada à força (antes ficava um `omegamon-service` elevado órfão travando `out\Debug\`)
- Erros inesperados da interface vão para `%LocalAppData%\Omegamon\digivice.log` em vez de fechar o app
- Correção da lista de Pendentes feita em outro chat revisada e mantida (índices deslocados geravam chave duplicada e derrubavam a interface), sem os comentários
- Alertas de entrada sem falso positivo do Zscaler e de respostas: só contam entradas não solicitadas (porta remota de servidor conhecido ou IP contatado nos últimos 5 minutos não contam); alertas somem após 30 minutos sem atividade
- Contexto no alerta: motivo, app local que recebeu, portas locais e de origem, IPs, nomes DNS, dono, reputação, período e "Ver conexões"; novas ações "Confiar" (lista em Configurações para desfazer) e "Detalhes" no Gabumon
- Máquina gerenciada sob controle do usuário: interruptores (com confirmação) para liberar o bloqueio ativo e o Wizardmon; regras de liberação automáticas para os executáveis dos agentes corporativos lidos do registro dos serviços
- Aviso "Regra criada" com Desfazer ao liberar/bloquear em Conexões e Pendentes; linhas já visíveis cobertas pela regra mostram o veredito novo
- Regras: contagem de tentativas e última tentativa atualizam sozinhas (sem perder seleção)
- Gabumon sempre dentro da área visível do monitor em que está (inclusive depois de arrastado, com barra de tarefas e vários monitores), com altura máxima e rolagem
- Payload legível sob demanda (Npcap): captura de 15 s só da conexão selecionada, decodificada em texto comum (abertura/encerramento TCP, TLS com nome do servidor e protocolos, HTTP com método/caminho/host, DNS, SSH, QUIC, texto, binário), resumo de bytes enviados/recebidos e destino real
- Endereços da própria máquina (inclusive IPv6 público/temporário) classificados como "Esta máquina" e endereços do mesmo prefixo IPv6 da rede local como rede privada; nenhum dos dois gera alerta de entrada
- Payload gravado automaticamente: o início de cada conexão (até 8 pacotes / 6 KB) fica em memória por 15 min (até 4.000 conexões, 400 bytes por pacote, teto de 5.000 pacotes/s) e aparece sozinho nos detalhes; "Capturar mais 15 s" para acompanhar ao vivo; interruptor em Configurações
- Lista de Regras volta a rolar com muitas regras (virtualização com grupos e rolagem por pixel); regras corporativas em grupo próprio com filtro
- Agentes corporativos em Configurações: uma linha por agente com estado "liberado" ou "N sem regra", botão "Criar regras que faltam" e título do aviso conforme a liberação
- Ícone na bandeja com o estado do serviço (cores e dica com modo, pendentes e alertas), clique abre a janela, menu com Abrir, Pendentes, Conexões, modo do Gabumon e Sair; fechar a janela esconde na bandeja; instância única (abrir de novo traz a janela existente); "Iniciar com o Windows, na bandeja" por tarefa agendada elevada no login; sem vazamento de GDI no ícone
- Diálogos de confirmação no visual do app (tema, ícone por tipo, lista do que será afetado), no lugar da caixa padrão do Windows, em Regras, bloqueio ativo, máquina corporativa e Wizardmon
- Regras: seleção múltipla (Ctrl/Shift/Ctrl+A) para remover várias de uma vez, tecla Delete, botão "Remover N", lista base ignorada com aviso, e Desfazer no aviso restaurando as regras com contagem e data originais
- Conexões: agrupar por app, destino, IP remoto, dono (ASN), país, porta, decisão ou direção; grupos recolhíveis com total e contagem de liberado/bloqueado/sem regra; Recolher/Expandir tudo; escolha lembrada entre sessões
- Teste de interface não grava mais as preferências reais do usuário
- Conexões não travam mais com o tempo: a lista só atualiza com a página aberta (fora dela o custo é zero), no máximo uma vez por segundo, em pedaços entre quadros e com intervalo que se ajusta ao custo; para de se mexer enquanto o mouse está sobre ela ou você rolou para baixo, com aviso "N novas · voltar ao topo"; rolagem por item; contadores dos grupos calculados uma vez por atualização; regras criadas atualizam só as linhas afetadas
- Pendentes atualizam os itens no lugar (sem recriar a linha nem recarregar o detalhe e o payload a cada tentativa)
- Pendentes: agrupar por app, destino, IP, dono, país, porta ou direção, com grupos recolhíveis e escolha lembrada
- Sinais de alerta por conexão (reputação, assinatura, pasta temporária, ferramentas abusadas, portas de malware, IP sem DNS, entrada da internet), filtro "Só suspeitas" em Conexões e Pendentes e modo "Só conexões suspeitas" no Gabumon com os motivos no cartão
- Análise por IA opcional: Claude pelo SDK oficial ou qualquer API compatível com OpenAI (inclusive modelo local), dados redigidos com o JSON enviado visível, análise automática das suspeitas com limite diário e botão em Conexões, Pendentes e Gabumon; sugestão bloquear/liberar/investigar com confiança, motivos e o que verificar
- Configurações deixou de acumular inscrições a cada visita à página- Gabumon: lupa no cabeçalho abre a conexão selecionada em Pendentes com os detalhes
- IA compatível com OpenAI aceita a URL do endpoint colada inteira (/responses, /chat/completions) e envia o header api-key no Azure AI Foundry
- Análise por IA recebe a descrição de cada sinal de alerta (não só o código) e o payload NetBIOS (NBSTAT/consultas de nome na porta 137) é decodificado na tela e no que vai para a IA
- Regras guardam a origem: onde você decidiu (Gabumon, Pendentes, Conexões, alerta, editor, agente corporativo), a conexão analisada (app, destino, tentativas, se estava retida ou bloqueada, sinais de alerta, processo, dono do IP) e a sugestão da IA naquele momento, com aviso quando você decidiu diferente dela
- Regras: agrupamento por tipo, app, destino, decisão, direção ou origem (grupos recolhíveis, escolha lembrada), coluna Origem e painel de detalhes com "por que esta regra existe" e a atividade dos últimos 7 dias
- Página Bloqueios: tudo o que foi bloqueado nos últimos 7 dias, salvo em disco (sobrevive a reinícios), agregado por app/destino/porta com contagem, primeira e última vez e motivo (regra, bloqueio padrão, retenção sem resposta, outro firewall); busca, agrupamento e atalho para a regra que bloqueou
- Modo Monitor mostra "Bloquearia" em vez de "Bloqueado" quando uma regra de bloqueio combinou mas a conexão passou
- Tentativas das regras passam a contar os bloqueios feitos pelo WFP e são salvas a cada minuto

## 2026-11-27

- Nomes só da linhagem do Omegamon: Wizardmon virou Alter-S, Puppetmon virou Zwart e a análise por IA ganhou o nome Omega In Force
- Cocytus: unload seguro (libera as conexões seguradas antes de desregistrar os callouts e só descarrega depois que o desregistro conclui) e alvo Windows 10 2004
- Compilação no GitHub Actions: driver Cocytus (Release com análise de código e Debug) com o .sys como artefato, mais build e testes da solução .NET
- Cocytus compilado no CI (VS 2022 + WDK 10.0.26100) sem avisos, inclusive na análise de código; INF de driver primitivo validado pelo InfVerif, catálogo pelo Inf2Cat e CAB pronto para attestation signing
- `scripts/cocytus-vm.ps1`: prepara a VM de teste (certificado de teste, testsigning, dump), instala o pacote, liga o Driver Verifier, mostra o estado e desinstala
- Instalador MSI (WiX 5) gerado no CI: serviço e Digivice self-contained, atalho, serviço registrado e iniciado, desinstalação que remove antes os filtros WFP e o driver; Cocytus opcional (`INSTALLCOCYTUS=1`) até existir o pacote assinado em `drivers/Cocytus/signed/`
- `omegamon-service install` idempotente e com `--cocytus` (instala o pacote do driver pelo INF via DiInstallDriver); `uninstall` tolera serviço ausente e remove o pacote via DiUninstallDriver
- Tag `v*` cria Release rascunho com o MSI e o CAB do driver; `CLAUDE.md` com as convenções do projeto
- `scripts/cocytus-vm.ps1` vira `scripts/cocytus-test.ps1` e serve também para máquina pessoal: suspende o BitLocker antes de mudar Secure Boot e testsigning, Driver Verifier com reset em falha de boot e passo `Restore` (remove o certificado de teste e desliga o testsigning)
- Instalador de produção sem o Cocytus: o MSI só leva o driver com o pacote assinado pela Microsoft (ou `-DriverPackage` explícito para teste) e a Release rascunho leva só o MSI
- MSI com telas em português (boas-vindas, confirmação, progresso e conclusão com "Abrir o Omegamon"); janela do Digivice abre centralizada e com o tamanho salvo limitado à área útil da tela
- MSI monta o serviço e o Digivice publicados em pastas separadas e, nas DLLs compartilhadas, fica com a maior versão (assembly e depois arquivo): a segunda publicação sobrescrevia a `System.Text.Encoding.CodePages` 9.0 da SharpPcap com a 8.0 e a gravação de payload falhava; com versão de arquivo menor, a atualização do MSI deixava de copiar a DLL e o serviço não iniciava. O build do MSI deixou de ser incremental
- Ícone do Omegamon (Ω laranja) no executável, na janela e em Programas e Recursos
- Erros do Npcap mostram a causa interna (antes só "The type initializer ... threw an exception")
- Sensor: recebimento UDP do ETW com origem e destino trocados; respostas (DNS etc.) apareciam como entrada vinda da própria máquina, sem regra
- Tabelas: colunas de largura fixa não encolhem mais até 20 px quando a tela abre estreita; veredito como primeira coluna, só com ícone (texto no tooltip), em Conexões e Bloqueios
- Versão 0.1.1
- MSI instala o serviço em `service\` (com o driver em `service\driver\`) e o Digivice na raiz, cada um com o próprio runtime self-contained, no lugar da mescla de DLLs: a pasta única fazia o Digivice carregar a `System.Text.Json` 10 do serviço sem a `System.IO.Pipelines` correspondente, e toda mensagem do serviço derrubava a conexão. Atualizações sobrescrevem todos os arquivos (`REINSTALLMODE=amus`)
- Digivice registra em `digivice.log` o motivo de cada queda da conexão com o serviço e reconecta também após exceções inesperadas
- Versão 0.1.2
- Descartes do WFP voltam a chegar: o `FWPM_NET_EVENT3` entregue pelo `FwpmNetEventSubscribe2` usa o cabeçalho versão 2 (tipo no offset 104, união no 112), e o serviço lia como cabeçalho versão 3 (136/144), descartando todo evento. Conexões barradas pelo bloqueio padrão (ex.: Microsoft Store) não apareciam em Conexões, Pendentes nem Bloqueios; os "Bloqueado" vistos vinham só de regras explícitas casadas no ETW
- Versão 0.1.3
- Configurações: as caixas de Inteligência (DNS reverso, loopback, gravação de payload, AbuseIPDB) valem na hora; antes só o "Salvar" do rodapé as enviava, e o "Salvar" do Omega In Force recarregava a tela desmarcando o AbuseIPDB
- DNS reverso de IP público só pelo DNS (PTR via `DnsQuery_W`, sem NetBIOS): o `Dns.GetHostEntryAsync` caía no NBSTAT (UDP 137, processo System) para todo IP público sem nome reverso, vazando consultas NetBIOS para a internet e gerando alertas contra o próprio Omegamon. IPs da LAN continuam com o recuo para NetBIOS
- Padrão de host `@internet` (espaço IPv4 público em 51 blocos CIDR e `2000::/3`) e regra-base "NetBIOS → Internet" que bloqueia UDP 137 de saída para IPs públicos no bloqueio ativo, sem afetar a LAN
- Versão 0.1.4
