# 004 — Dados e retenção

Status: aprovada
Depende de: 001, 003

## Regras

- Todo dado não vital tem prazo, mecanismo de expurgo e local de configuração.
- Logs não contêm senhas, tokens, chaves nem dados pessoais desnecessários.
- Dado novo sem linha nesta tabela não passa na Definition of Done.
- A rotina de limpeza roda uma vez por dia, em horário sorteado no início do processo, e registra quanto apagou.
- A limpeza de um servidor não apaga nada nos outros: cada um aplica os próprios prazos.

## Dados vitais

Não têm prazo; só saem por ação de um usuário.

| Dado | Sincronizado |
|---|---|
| Zonas (com estado `disabled`, `alias_of`, `template`, `auto_ptr`, e sobrescritas opcionais de `confine_to_zone` e `report_channel` na F16), views nomeadas (`view != ""`, com prioridade, redes, países, flag `private` e opt-in de ECS) e registros vigentes (`KindRRset`, cada um levando sua própria coluna opcional `meta` com `disabled`, `comment`, `expires_at`, `auto_hints` e `weights`, versionada e sincronizada por conjunto conforme `D-0008` — também preservada em `change`, `reserve` e `dropped_rrset` conforme a retenção do histórico) | sim |
| Configuração de zonas Secondary (incluindo limites `[min, max]` de timers SOA na F16), Catalog Zones (Producer/Consumer), perfis `group`, ACLs de transferência (`allow_transfer`, `also_notify`, `allow_notify`), validação `ZONEMD` e política de Update Forwarding (F15, `019`) | sim |
| Conteúdo transferido (RRsets, `SOA`, DNSSEC recebido) e estado operacional local (`serial`, `last_refresh`, `expire_at`, `last_error`, status ZONEMD) de zonas `secondary` e `secondary_catalog` (F15, `019`) | não |
| Serial SOA estritamente monotônico local por zona `primary`/`catalog` (`local_zone_serial`, F15, `019`) | não |
| Estado sincronizado de registro de consultas por zona (`query_log` em `KindZone`) | sim |
| Contas e permissões, com a data de criação e o valor aleatório que encerra as sessões da conta (incluindo permissões granulares por zona/view `KindScopedPermission`, por grupo `KindGroupPermission`, Tenants `KindTenant` e membros `KindTenantMember` na F19, `022`) | sim |
| Grupos de registros reutilizáveis (`KindRecordGroup`, `KindGroupRRset`, com `tenant_id` opcional na F19) e vínculos ordenados `record_groups` em zonas e views (F18, `021`) | sim |
| Regras `$GENERATE` dinâmicas (`KindGenerateRule`) por zona/view e seus vínculos bidirecionais direto ↔ reverso (F21, `023`) | sim |
| Versões oficiais ativas de chaves privadas identificadas (`KindManagedKey`, `KindManagedKeyVersion` — suíte assimétrica clássica e PQC cifrada com `master.key`), certificados de zona e de registro (`KindZoneCertificate`, `KindZoneCertificateVersion`, com PEMs públicos e hashes SHA-256) e contas ACME compartilhadas por perfil (`KindZoneCertAccount`, cifrada com `master.key`) (F23, `025`, `D-0074`) | sim |
| Chaves DNSSEC em uso e estado do DNSSEC da zona (incluindo marcações replicadas `withdrawn` — para chaves reserva de algoritmo diferente já retiradas ou chaves com parte privada descartada via `lost_private` — e `from_spare` em `DSRemoved`) | sim |
| Lista de servidores do grupo | sim |
| Configuração local e chave mestra | não |
| Conta e certificado ACME do próprio servidor (`acme/`) e par certificado + chave privada TLS gerenciado pela interface (`tls/managed.pem`, `tls/managed.key.enc`, F20, `020`) | não |
| Base GeoIP local (`.mmdb`) configurada em `geoip.file` e seu leitor em memória | não |
| Estado local de registro de consultas e modo debug (`until`), no banco | não |
| Identidade do próprio servidor, identidade do grupo, marca de primeira cópia concluída e verificador da chave mestra, no banco | não |
| Última versão vista e, por servidor de origem, até qual lote foi recebido | não |

## Tabela de retenção

As variáveis e chaves da última coluna são descritas em [016](016-configuracao-e-cli.md).

| Dado | Prazo padrão | Mecanismo de expurgo | Configurado em |
|---|---|---|---|
| Histórico das zonas | 90 dias | limpeza diária | `retention.history` / `UDNS_RETENTION_HISTORY` |
| Conjuntos que a exclusão da zona levou, guardados para o histórico | 90 dias após a exclusão | limpeza diária | `retention.history` / `UDNS_RETENTION_HISTORY` |
| Alterações em `_acme-challenge` no histórico | 7 dias | limpeza diária | `retention.acme_history` / `UDNS_RETENTION_ACME_HISTORY` |
| Auditoria de operações administrativas e de zona (contas, permissões, tokens, zonas, views, DNSSEC, TSIG, servidores, switches e backups) | 1 ano | limpeza diária | `retention.audit` / `UDNS_RETENTION_AUDIT` |
| Registros de acesso à web, à API e ao MCP (conta, IP, hora, método, rota e status, tabela `access_log`) | 1 ano (`D-0039`) ou teto de segurança de 1.000.000 registros (expurgo FIFO dos mais antigos durante a limpeza), o que vier antes | limpeza diária | `retention.access` / `UDNS_RETENTION_ACCESS` (teto máximo de linhas fixo) |
| Logs em arquivo: serviço, consultas e debug | 7 dias ou 1 GB, o que vier antes | rotação pelo próprio servidor | `log.file.max_age`, `log.file.max_size` |
| Logs em syslog ou saída padrão | o do destino | syslog, journald ou Docker | destino escolhido pelo operador |
| Logs de contêiner nos exemplos | 3 arquivos de 10 MB | driver `local` do Docker | `deploy/` |
| Registro de consultas ligado por prazo | no máximo 72 h ligado | desligamento automático | tela, API ou CLI |
| Modo debug | no máximo 72 h ligado | desligamento automático | tela, API ou CLI |
| Lotes guardados para reenvio, com a marca local das alterações que não couberam na reserva | até todos os servidores confirmarem, e no mínimo 7 dias | limpeza diária | `retention.sync_min` / `UDNS_RETENTION_SYNC_MIN` |
| Marcas de exclusão (inclusive views nomeadas órfãs após exclusão da zona padrão, limpas juntas quando elegíveis) | até todos os servidores confirmarem, e no mínimo 7 dias | limpeza diária | `retention.sync_min` / `UDNS_RETENTION_SYNC_MIN` |
| Alteração guardada sem efeito, com a parte sigilosa cifrada: chegou antes da zona ou da conta dela, ou perdeu para uma mais nova que uma exclusão ainda não recebida pode anular | até todos os servidores confirmarem os lotes até o que a venceu, e no mínimo 7 dias; nunca além da marca de exclusão da zona ou da conta, se houver | limpeza diária | `retention.sync_min` / `UDNS_RETENTION_SYNC_MIN` |
| Marca de que a parte sigilosa de um item ainda não chegou | até ela, ou uma versão mais nova do item, chegar | a própria gravação do item | fixo |
| Cookie e sessão web | 30 min sem uso; 24 h no máximo | expiração no servidor e `Max-Age` | `auth.session_idle`, `auth.session_max` |
| Tokens de API e chaves TSIG, com as datas de criação e de expiração | sem prazo; expiração opcional, que impede o uso e não apaga | revogação | tela ou API |
| Contagem de tentativas de login, por conta e rede | 1 h, até 32.768 contas e 32.768 redes | memória do processo | fixo |
| Resumos SHA-512 recentes de pacotes TSIG (proteção contra replay de DNS UPDATE) | 300 s (janela do TSIG), até 4.096 chaves e 1.024 resumos por chave | memória do processo | fixo |
| Chave DNSSEC substituída | até o fim do processo de troca | remoção ao concluir a troca | [006](006-dnssec.md) |
| Chave DNSSEC de reserva, que sobra de troca cancelada ou de duas ações simultâneas | até o fim da próxima troca ou do DNSSEC, e no máximo 30 dias sem uso | remoção pelo servidor | fixo |
| Último login de cada conta e último uso de cada token | até o processo reiniciar | memória do processo | fixo |
| Contagem de requisições por credencial (só o resumo SHA-256) ou endereço | até o processo reiniciar, no máximo 10 mil entradas | memória do processo | fixo |
| Requisições da API no log de serviço (endereço, conta, rota, zona, status e duração), e criação e exclusão de zona (conta e zona) | o dos logs em arquivo | rotação pelo próprio servidor | `log.file.max_age`, `log.file.max_size` |
| Soquete de administração `udns.sock`, sem dados | enquanto o servidor roda | remoção na parada e na partida seguinte | fixo |
| Soquete HTTP/API/DoH opcional (`http.unix_socket`), sem dados | enquanto o servidor roda | remoção na parada (apenas se o inode ainda pertencer à instância) e substituição atômica de soquete obsoleto na partida seguinte | `http.unix_socket` / `UDNS_HTTP_UNIX_SOCKET` |
| Tempo já contado das esperas do DNSSEC, local e não sincronizado | até o fim da espera ou da zona | remoção pelo servidor | fixo |
| Rastreamento em memória, por par P2P, de chaves DNSSEC assinantes (`served`) e publicadas/retiradas no conjunto `DNSKEY` (`published`/`unpublished`), e cache de `(origin, seq)` de chaves `DSRemoved` | enquanto o par e a chave existirem no grupo, ou até o processo reiniciar (pausado durante desconexão) | memória do processo (poda automática ao concluir `FinishDNSSEC` ou remover o par) | fixo |
| Assinaturas e cadeias NSEC e NSEC3 | refeitas na partida e na renovação | memória do processo | fixo |
| Versões, contagem e conjuntos inativos ou de desafio ACME de cada zona, sem valores | enquanto a zona existe | memória do processo | fixo |
| Contagens de consultas por zona e tipo | desde o início do processo | memória do processo | fixo |
| Backups locais | 7 cópias diárias | rotação pelo próprio servidor | `backup.local.keep` |
| Backups no S3 | 30 dias | rotação pelo próprio servidor | `backup.s3.max_age` |
| Fila local de reenvio pendente de backup para S3 (`backups/.s3-pending.json`, apenas metadados: `filename`, `s3_key`, `attempts`, `created_at`; sem segredos; permissão `0600`) | até o envio ao S3 concluir ou o backup local expirar | remoção automática após o envio bem-sucedido ou quando o backup local expira | fixo |
| Cópia do banco antes de migração | 2 cópias | rotação na migração seguinte | fixo |
| Base GeoIP (`.mmdb`) em memória (`geoip.file`) | enquanto o servidor roda; substituída na recarga por alteração de arquivo ou `SIGHUP` | memória do processo (arquivo gerenciado pelo operador) | `geoip.file` / `UDNS_GEOIP_FILE` |
| Perfis de diagnóstico (pprof) | 7 dias | limpeza diária | `retention.profiles` |
| Arquivos temporários (em `tmp/`, incluindo staging efêmero de cópia completa P2P e de criação/restauração de backup cifrado com chave AES-256-GCM em RAM e removido imediatamente no encerramento ou na partida seguinte após queda, `profiles/`, `acme/`, `backups/` e raiz de `data_dir`) | 24 h (remoção imediata no encerramento do staging de P2P/backup e na partida seguinte para sobras de queda) | remoção imediata no fim da operação, limpeza de sobras na partida e tmpfs ou limpeza diária | fixo |
| Registros com expiração (`ExpiryTtl` / `expires_at`, F10) | definido por registro na criação/edição | lote automático de remoção (origem `server`, autor vazio) sincronizado via HLC (verificação a cada 60 s; entra no histórico; nunca remove `SOA`/`NS` do ápice) | API, interface web, CLI ou MCP |
| Prefixo EDNS Client Subnet (`ecs`, truncado no máximo em `/24` IPv4 e `/56` IPv6) nos registros de consulta sob demanda (F13, `D-0060`) | o dos logs de consulta (7 dias ou 1 GB em arquivo) | rotação pelo próprio servidor | `log.file.max_age`, `log.file.max_size` |
| Histórico de diffs IXFR por zona Primary/Catalog (F15, `019`) | `max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)` (padrão mínimo 24 h) | limpeza diária e poda por teto | `retention.ixfr_min` / `UDNS_RETENTION_IXFR_MIN` |
| Registro de falhas de envio de NOTIFY (`notify_failed`, F15, `019`) | até o próximo envio com sucesso ou reinício | memória do processo | fixo |
| Cache negativo de fallback IXFR→AXFR por `(zona, primary)` (F16, `D-0063`, `019`) | 24 h (ou até reinício) | memória do processo | `transfer.ixfr_fallback_ttl` / `UDNS_TRANSFER_IXFR_FALLBACK_TTL` |
| Mensagens DNSTAP (`AUTH_QUERY`/`AUTH_RESPONSE`) enviadas ao destino externo `dnstap` (F17, `D-0064`, `014`) | o do destino externo; envio sob demanda limitado a 72 h no modo global (`D-0038`) | fila não-bloqueante em memória com descarte contabilizado; retenção no coletor do operador | `log.query` (`dnstap`) e `log.dnstap.*` |
| Histórico de grupos de registros (`021`, F18, incluindo conjuntos removidos na exclusão do grupo em `dropped_group_rrset`) e de regras `$GENERATE` (`023`, F21) | 90 dias | limpeza diária | `retention.history` / `UDNS_RETENTION_HISTORY` |
| Chave privada TLS e metadados pendentes de CSR (`tls/pending-csr.key.enc` cifrada com `master.key` e `tls/pending-csr.json`, F20, `020`) | 30 dias sem conclusão (ou remoção imediata ao concluir/cancelar o CSR) | conclusão/cancelamento ou limpeza diária | fixo |
| Cache LRU de assinaturas DNSSEC *on-the-fly* e provas RFC 4470 de zonas com `$GENERATE`/`Auto-PTR` dinâmico (`023`, F21) | até metade de `dnssec.dynamic_sig_ttl` (padrão 3 h), edição/rollover ou reinício; teto de `dnssec.dynamic_cache_size` (padrão 16.384 entradas) | memória do processo (evicção LRU e invalidação em mudanças) | `dnssec.dynamic_cache_size`, `dnssec.dynamic_sig_ttl` |
| Contadores de limite de taxa de assinaturas DNSSEC *on-the-fly* por origem (`/24` IPv4, `/56` IPv6, teto de 4.096 redes em *token bucket*, F21, `023`) | até o processo reiniciar (*token bucket* em memória) | memória do processo | `dnssec.dynamic_sign_rate`, `dnssec.dynamic_sign_rate_per_net` |
| Versões anteriores/históricas de chaves privadas identificadas (`KindManagedKeyVersion` substituídas/aposentadas) e certificados de zona/registro (`KindZoneCertificateVersion` anteriores/expirados/revogados) (F23, `025`, `D-0074`) | 5 anos (`1825d`), configurável entre `90d` e `30y` (a versão oficial ativa e chaves ainda referenciadas por certificados retidos nunca são removidas) | limpeza diária | `retention.certificates` / `UDNS_RETENTION_CERTIFICATES` |
| Estado em memória de sonda de delegação ACME, backoff de tentativas e cache de respostas ARI (RFC 9773) por certificado (F23, `025`) | até o próximo ciclo/renovação ou reinício | memória do processo | `zone_certificates.*` |
| Arquivo de cache de ETag local do comando cliente `udns-server cert pull` (`<out>/.udns-etag`, sem segredos, F23, `025`) | enquanto o diretório de saída existir | sobrescrito a cada atualização pelo cliente CLI | `--out` na CLI |

O registro de consultas de uma **zona** pode ficar ligado por tempo indefinido, por escolha do administrador. Nesse
caso, o limite de tamanho dos arquivos impede que o disco encha.

Um servidor retirado do grupo precisa ser removido da lista pelo administrador. Enquanto constar nela sem
confirmar, lotes e marcas de exclusão se acumulam; a tela mostra essa pendência.

## Dados pessoais

| Dado | Finalidade |
|---|---|
| Nome de usuário e e-mail opcional | identificar a conta |
| IP e hora de acesso | segurança e auditoria |
| IP de origem das consultas DNS | diagnóstico, só com o registro ligado |
| Prefixo de sub-rede ECS (truncado em no máximo `/24` IPv4 ou `/56` IPv6, F13) | diagnóstico de Views/GeoIP públicos, só com ECS opt-in na zona e registro de consultas ligado |

Excluir uma conta remove senha, e-mail, tokens e permissões. O nome de usuário permanece no histórico e na
auditoria até o fim do prazo deles.

## Obrigações legais aplicáveis

- **Marco Civil da Internet, art. 15:** provedores de aplicação com fins econômicos guardam registros de acesso por
  6 meses, sob sigilo. O padrão de 1 ano atende; o operador que se enquadre não deve reduzi-lo abaixo de 6 meses.
- **LGPD:** dados pessoais são mantidos só enquanto durar a finalidade. O operador da instalação é o responsável; a
  documentação de uso explica como ajustar os prazos.

## Critérios de aceite

- [ ] Cada linha da tabela com mecanismo no servidor tem um teste que avança o relógio e confere o expurgo.
- [ ] Um teste procura senhas, tokens e chaves conhecidos em todos os logs gerados pela suíte.

## Decisões relacionadas

D-0037, D-0038, D-0039 (emendada por D-0074), D-0060, D-0062, D-0063, D-0064, D-0069, D-0070, D-0071, D-0072, D-0073, D-0074
