# TODO

## Validação do modo de bloqueio (VM)

- [ ] Testar o bloqueio ativo em VM (Hyper-V ou Windows Sandbox): DHCP, DNS, reboot com filtros persistentes, DigiEgg revertendo sem confirmação, `omegamon-service digiegg`
- [ ] Confirmar o AppId do processo `System` (kernel) nos filtros WFP
- [ ] Medir a corrida entre a resposta DNS e o filtro dinâmico em regras por domínio (com o Cocytus a conexão é segurada e liberada pela regra; sem ele a primeira pode falhar)
- [ ] Confirmar que a reautorização após "Só esta vez" expirar não derruba a conexão já liberada
- [ ] Decidir o comportamento de conexões que já existiam antes de ativar o bloqueio: com o Cocytus, a reautorização sem veredito as mantém; sem o Cocytus, o bloqueio padrão as derruba

## Validação de bloqueios externos, ASN e Alter-S

- [ ] Confirmar em máquina gerenciada que os eventos de descarte chegam sem ligar a coleta global do WFP (modo só leitura); se não chegarem, oferecer a opção explícita
- [ ] Validar na VM regras por ASN no bloqueio ativo: filtro por prefixo em bloqueios, IP exato em liberações, ligação na resolução DNS e no descarte
- [ ] Validar o Alter-S em máquina pessoal: `netsh interface ipv6 set privacy` com vida em minutos, troca imediata (novo endereço após o anúncio do roteador), rotação WireGuard com `/installtunnelservice`/`/uninstalltunnelservice`
- [ ] Alter-S: kill switch durante a troca de túnel e regra automática no Omegamon para o `wireguard.exe`

- [ ] Teste de carga da interface com volume alto (50+ conexões/s por 1 h, como atrás de um proxy corporativo) medindo memória e tempo de resposta
- [ ] Conexões acima de ~300 eventos/s ainda têm uma pausa de ~250 ms a cada 2-3 s ao reconstruir as linhas visíveis (o DataGrid gasta ~6 ms por linha): trocar por uma lista mais leve (ListView/GridView mediu ~2,5x mais rápido) se isso incomodar
- [ ] Validar a análise por IA com chave real (Claude e um endpoint compatível com OpenAI, inclusive Ollama local) e ajustar o prompt com casos reais

- [ ] Validar a captura de payload em máquina gerenciada (adaptadores Npcap, inclusive loopback para fluxos de proxy local) e o desempenho com tráfego alto
- [ ] Payload: decodificar o QUIC Initial para extrair o nome do servidor (SNI) do HTTP/3

- [ ] Regras por pasta (ex.: `C:\ProgramData\Microsoft\Windows Defender\Platform\*\`) para apps que mudam de caminho a cada atualização, com conferência de assinatura do fabricante

## Zwart (honeypot)

- [ ] Listeners falsos em portas comuns de ataque (RDP 3389, SMB 445, SSH 22, Telnet 23, HTTP 8080) quando não estiverem em uso
- [ ] Registrar origem, payload inicial e credenciais tentadas; nunca executar nada recebido
- [ ] Bloqueio automático do IP de origem por tempo configurável
- [ ] Painel próprio e alerta no Digivice

## Interface

- [ ] Editar regra existente (hoje: remover e recriar)
- [ ] Importar e exportar regras (JSON)
- [ ] Encerrar/suspender processo pela tela de detalhes

## Inteligência

- [ ] Verificação de assinatura por catálogo (binários do Windows assinados via catálogo aparecem como "sem assinatura embutida")
- [ ] SHA-256 do executável, alerta quando o binário de uma regra mudar, consulta opcional ao VirusTotal
- [ ] Listas de ameaça offline (abuse.ch Feodo/URLhaus, Spamhaus DROP, saídas Tor) com bloqueio automático opcional
- [ ] Detecção de beaconing (conexões periódicas), DNS tunneling/DGA (nomes longos ou de alta entropia), primeiro contato com país novo
- [ ] Lista de resolvedores DoH conhecidos para bloquear desvio de DNS (as regras por domínio dependem de ver o DNS)

## Motor e serviço

- [ ] Regras por serviço dentro do `svchost.exe` (condição WFP por SID de serviço)
- [ ] Histórico persistente de todas as conexões (SQLite), consulta por período e exportação CSV/JSON (os bloqueios já ficam 7 dias em `activity.json`)
- [ ] Painel e contadores do status mostram "Bloqueado" para o que só bloquearia no modo Monitor: separar os dois nas estatísticas
- [ ] Perfis de rede (casa, trabalho, público) com conjuntos de regras próprios
- [ ] Modo aprendizado: por N minutos, cria regras automaticamente para apps com assinatura válida
- [ ] Digivice valida o processo dono do pipe (`GetNamedPipeServerProcessId`) antes de confiar nos dados
- [ ] Assinatura de código do MSI e dos executáveis (o instalador já sai do CI sem assinatura)
- [ ] Testar o MSI sem o Cocytus: instalar, bloqueio ativo só com WFP, reparar, atualizar para uma versão maior e desinstalar (filtros WFP e serviço removidos)
- [ ] MSI que falha na atualização (rollback) deixa os filtros WFP persistentes do bloqueio ativo sem o serviço: a rede fica bloqueada para tudo sem regra até reinstalar. Remover os filtros antes da troca de arquivos (ou no rollback) e não falhar a instalação só porque o serviço não iniciou
- [ ] Com o bloqueio ativo, a mesma tentativa aparece duas vezes em Conexões: "Sem regra" (o ETW vê o connect antes do WFP decidir) e "Bloqueado" (descarte do WFP). Juntar pelo fluxo ou esconder o evento do ETW quando o descarte chegar logo depois
- [ ] Npcap ausente: em Configurações, mostrar "Npcap não instalado" com link para npcap.com em vez do erro técnico, e citar o Npcap na tela final do instalador (a licença gratuita não permite embuti-lo; só com Npcap OEM)
- [ ] Primeira Release sem o Cocytus: tag `v0.1.4` e publicar a Release rascunho (o README já aponta para /releases/latest)

## Cocytus (estacionado)

Sem assinatura da Microsoft (certificado EV, que exige empresa, + attestation signing) o driver só carrega com Secure Boot desligado e testsigning ligado, o que não vale para uso pessoal. O código e o build no CI continuam; o Omegamon funciona só com o WFP (conexão sem regra é bloqueada e vai para Pendentes).

- [ ] Testar o Cocytus com Driver Verifier ligado (máquina pessoal, `scripts/cocytus-test.ps1` com o artefato `cocytus` do CI: Prepare, Install, Verifier, Status, Uninstall, Restore): segurar, liberar, timeout, fechar o Digivice com conexões seguradas, parar o serviço, descarregar o driver
- [ ] Primeiro datagrama UDP segurado é descartado (DNS fora do svchost, QUIC, NTP dependem de retransmissão): testar `FwpsReferenceNetBufferList0` no pend e devolver o NBL em `FwpsCompleteOperation0`, conferindo as regras de posse na documentação
- [ ] Som opcional no Gabumon para conexão segurada
- [ ] Segurar também conexões de entrada no Cocytus (pend em ALE_AUTH_RECV_ACCEPT com clone e reinjeção do pacote)
- [ ] Assinatura de produção do Cocytus (certificado EV + attestation signing no Partner Center): assinar com o EV o CAB do artefato `cocytus-attestation` e submeter
- [ ] Release com o Cocytus (testado com Driver Verifier e assinado): MSI com o pacote de `drivers/Cocytus/signed/`, testado com o driver instalado por padrão
