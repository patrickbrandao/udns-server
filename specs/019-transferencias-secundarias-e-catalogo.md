# 019 — Transferências de zona, zonas secundárias e Catalog Zones

Status: aprovada
Depende de: 005, 007, 013, 018

## Contexto

O grupo de servidores `udns-server` mantém zonas primárias sincronizadas entre si por protocolo P2P multi-master ([008](008-sincronizacao.md)). A partir da fase F15 (`D-0062`), o servidor passa também a interoperar com outros softwares e serviços DNS autoritativos (como BIND, NSD, Knot, PowerDNS, Technitium e provedores anycast externos) tanto como **Primary** (servindo transferências de saída) quanto como **Secondary** (consumindo zonas de um Primary externo), além de suportar **Catalog Zones** (RFC 9432 v2) nos papéis de produtor e consumidor.

## Requisitos

- RF-01: servir transferências completas **AXFR (RFC 5936)** e incrementais **IXFR (RFC 1995)**, com fallback automático de IXFR para AXFR quando necessário.
- RF-02: enviar e receber **DNS NOTIFY (RFC 1996)** com debounce, retentativas e validação de origem.
- RF-03: suportar transferências sobre **TCP/53**, **XoT (RFC 9103, TCP/TLS 853, ALPN `dot`)** e **XoQ (RFC 9250, UDP/QUIC 853, ALPN `doq`)**, tanto como servidor quanto como cliente.
- RF-04: recusar transferências de saída por padrão (`REFUSED`) até que uma ACL explícita (`allow_transfer` por CIDR e/ou chave TSIG) seja configurada na zona.
- RF-05: suportar zonas do tipo **Secondary** cuja configuração é sincronizada pelo grupo P2P, mas cujo conteúdo transferido e timers operacionais (`Refresh`, `Retry`, `Expire`) são mantidos localmente por cada servidor, puxando independentemente do Primary externo.
- RF-06: suportar **EDNS EXPIRE (RFC 7314)** em consultas SOA e transferências de zonas Secondary.
- RF-07: suportar **Update Forwarding (RFC 2136)** em zonas Secondary, encaminhando atualizações autorizadas ao Primary externo sobre TCP, TLS ou QUIC.
- RF-08: validar **ZONEMD (RFC 8976)** em zonas Secondary quando habilitado, bloqueando a promoção de transferências com digest inválido.
- RF-09: suportar **Catalog Zones (RFC 9432 v2)** como **Producer** e como **Consumer**, usando exclusivamente propriedades padronizadas (`version="2"`, `<unique-id>.zones`, `coo`, `group`), sem extensões proprietárias.
- RNF-01: transferências em andamento ou falhas de Primary externo não degradam a latência de resposta das zonas em memória ([000](000-visao-geral.md)).
- RNF-02: transferências simultâneas respeitam tetos configuráveis de concorrência, tempo limite e memória por zona.

## Comportamento

### Tipos de zona

| Tipo (`kind`) | Edição local | Sincronização de RRsets via P2P | Assinatura DNSSEC local |
|---|---|---|---|
| `primary` (padrão) | sim (API, Web, CLI, MCP, DNS UPDATE) | sim (lotes HLC) | sim (opcional, [006](006-dnssec.md)) |
| `secondary` | não (exceto configuração da zona) | **não** — cada nó puxa do Primary externo | não (serve fielmente o recebido) |
| `catalog` (Producer) | apenas membros, grupos, `coo` e configuração (sem `DNS UPDATE`, edição direta de RRsets/views/restore/import ou `alias_of`/`template`/`auto_ptr`) | sim (configuração e membros) | não (RFC 9432 §4) |
| `secondary_catalog` (Consumer) | não (exceto configuração e mapeamento de grupos) | **não** — cada nó puxa e aplica localmente | não |

### Papel Primary (transferência de saída)

#### Protocolo e segurança
- **Seguro por padrão:** qualquer consulta `AXFR` ou `IXFR` para uma zona sem `allow_transfer` configurado (ou marcada com `disabled: true`) recebe `REFUSED` (com EDE `NotAuthoritative` / `Prohibited`). Zonas marcadas com `disabled: true` também pausam `DNS NOTIFY` (saída e entrada, respondendo `NOTAUTH` + `EDE NotAuthoritative`), `Update Forwarding` (recusado como zona não hospedada) e sincronização/reconciliação de `secondary` e `secondary_catalog` até serem reabilitadas.
- **ACL `allow_transfer`:** lista de regras por zona especificando `cidrs` (IPv4/IPv6), `tsig_key_names` (opcionais ou obrigatórias por regra) e `transports` permitidos (`tcp`, `xot`, `xoq`).
  - Se a regra especificar chave TSIG, a mensagem de pedido e todas as mensagens da resposta streaming são assinadas com **TSIG (RFC 8945 §5.3.1)**, respeitando o limite máximo de 100 mensagens entre assinaturas (ou assinatura em cada mensagem).
  - **Escopo e revogação de chaves TSIG:** toda chave TSIG referenciada em `allow_transfer`, `also_notify`, `primaries`, `allow_notify` ou `group_profiles` deve pertencer à própria zona (ou à zona `owner_catalog`, exclusivamente para membros `secondary` gerenciados por um `secondary_catalog` existente), não pode ter `acme_only: true` nem regras granulares (`rules`), e exige que a conta criadora esteja ativa com papel `>= Editor` na zona da chave ([013](013-acme-e-dns-update.md)). `POST /api/v1/zones` recusa qualquer referência a chave TSIG (`D-0067`) e somente `PUT /api/v1/zones/{zone}/transfer` aceita chaves TSIG sem restrição (`acme_only: false` e sem `rules`), recusando referências inválidas ou fora de escopo com `422 invalid_request` sem consultar chaves de outras zonas (evitando oráculo cross-zone). Em runtime, chaves revogadas respondem `NOTAUTH` (`BADKEY`), chaves `acme_only`, com `rules` ou de outra zona recebem `REFUSED` em pedidos de entrada (e não emitem `EDNS EXPIRE`), e operações de saída (`NOTIFY`, `SOA`, `AXFR`/`IXFR`) abortam antes de discar com erro genérico `"TSIG key unavailable for zone"`.
  - TCP/53 é permitido apenas quando explicitamente autorizado na ACL da zona.
  - **XoT (RFC 9103)** compartilha a porta TLS configurada (`dot.listen`, padrão `853` no host / `2853` no contêiner, ALPN `dot`), usando o certificado do servidor ([003](003-infraestrutura-e-operacao.md)) e suportando **pipelining e multiplexação** de múltiplas transferências simultâneas sobre a mesma conexão TLS (tanto como servidor quanto como cliente; refinamento F16, `D-0063`).
  - **XoQ (RFC 9250)** compartilha a porta QUIC configurada (`doq.listen`, padrão `853` UDP no host / `2853` UDP no contêiner, ALPN `doq`), usando um stream bidirecional por transferência com framing de 2 bytes por mensagem DNS (RFC 9250 §4.2).
- **AXFR (RFC 5936):** inicia com o `SOA` atual, emite todos os conjuntos ativos da view padrão (ou da view associada à regra de ACL/TSIG), incluindo registros DNSSEC pré-assinados (`DNSKEY`, `RRSIG`, `NSEC`/`NSEC3`, `ZONEMD`), e encerra repetindo o mesmo `SOA`. Registros com `disabled=true` são omitidos.
- **IXFR (RFC 1995):**
  - Somente sobre transporte orientado a conexão/stream (TCP, XoT, XoQ). Pedido IXFR via UDP recebe resposta contendo apenas o `SOA` atual (`TC=0`), instruindo o cliente a migrar para TCP/TLS/QUIC (RFC 1995 §2).
  - Compara o serial informado pelo cliente na seção de autoridade usando aritmética **RFC 1982**.
  - Se o serial do cliente for igual ou mais novo que o atual, devolve resposta com um único `SOA` atual.
  - Se o histórico de diffs IXFR local cobrir continuamente a sequência do serial do cliente até o serial atual, condensa os diffs intermediários e envia o fluxo IXFR (`SOA_new`, sequências `SOA_old ... removidos ... SOA_next ... adicionados ...`, `SOA_new`).
  - Se o serial não estiver no histórico local (por expiração, limpeza ou divergência de ordenação entre nós multi-master) ou se o tamanho do IXFR exceder o de um AXFR equivalente, o servidor responde automaticamente em formato **AXFR** completo (fallback previsto pela RFC 1995 §2).
- **Serial SOA estritamente monotônico:** em zonas `primary` e `catalog`, cada lote confirmado avança o serial SOA para `max(unix_seconds, previous_serial + 1)` em aritmética mod 2³² ([007](007-armazenamento.md)), garantindo que múltiplas edições no mesmo segundo produzam seriais distintos para IXFR e NOTIFY.

#### DNS NOTIFY (RFC 1996)
- Configurável por zona via `also_notify` (lista de destinos com endereço, porta, protocolo `udp`/`tcp`/`dot`/`doq` e chave TSIG opcional) e flag `notify_zone_ns` (desligada por padrão, para notificar opcionalmente os servidores listados em `NS` da zona).
- **Debounce:** alterações consecutivas na mesma zona são coalescidas por uma janela de **5 segundos** antes de disparar `NOTIFY`.
- **Retentativas:** se o destino não responder `NOERROR`, aplica backoff exponencial (até 5 tentativas: 5 s, 15 s, 45 s, 120 s, 300 s), registrando falhas em `notify_failed` na API/status e nas métricas Prometheus.

### Papel Secondary (transferência de entrada)

#### Modelo no cluster multi-master P2P
- A **configuração** de uma zona `secondary` ou `secondary_catalog` (nome, lista ordenada de `primaries` com endereço/porta/protocolo `tcp`/`dot`/`doq`/TSIG/SNI/cert-pinning opcional, `allow_notify`, `allow_transfer` para re-exportação a terciários, `zonemd_validation`, `update_forwarding`, limites `[min, max]` de timers SOA `refresh`/`retry`/`expire`) é um item versionado sincronizado via P2P ([007](007-armazenamento.md), [008](008-sincronizacao.md)).
- O **conteúdo transferido** (RRsets, `SOA`, assinaturas DNSSEC recebidas) e o **estado operacional** (`serial`, `last_refresh`, `last_attempt`, `next_refresh`, `expire_at`, `last_error`, `zonemd_status`) são **exclusivamente locais de cada nó**, armazenados em tabelas locais do SQLite fora da replicação HLC.
- Cada servidor do grupo mantém seus próprios timers e puxa atualizações diretamente dos `primaries` configurados. Isso evita conflitos HLC entre nós, garante funcionamento independente em partições de rede e preserva a semântica exata de `EDNS EXPIRE` por servidor.

#### Ciclo de vida e timers (`Refresh`, `Retry`, `Expire`)
1. Ao criar a zona `secondary` (manualmente ou via Consumer de Catalog Zone), o nó agenda imediatamente um **AXFR** no primeiro primary disponível (com failover na lista `primaries`). Enquanto não houver cópia válida, consultas para a zona recebem `SERVFAIL` + EDE `NotReady`.
2. Após a carga inicial, agenda checagem SOA usando os timers do `SOA` limitados aos intervalos `[min, max]` configurados globalmente ou na zona (`refresh`, `retry`, `expire`; piso padrão `min_refresh = 60s`) com **jitter aleatório em `[90%, 100%]`** para evitar *thundering herd* (refinamento F16, `D-0063`).
3. Ao receber **DNS NOTIFY (RFC 1996)** autorizado (`allow_notify` por CIDR e/ou TSIG), responde `NOERROR` e dispara imediatamente verificação de `SOA` e tentativa de **IXFR** (com fallback automático para **AXFR**). Quando um primary recusar IXFR com `NOTIMP`/`FORMERR`/`REFUSED` ou responder apenas em AXFR repetidamente, registra em **cache negativo IXFR→AXFR** em memória (TTL padrão `24h`, `transfer.ixfr_fallback_ttl`; refinamento F16, `D-0063`) para ir direto a AXFR nas próximas atualizações daquele `(zona, primary)`. NOTIFY de origem não autorizada recebe `REFUSED`.
4. Se o refresh falhar em todos os primários, entra em ciclo de `SOA.Retry` (limitado a `[min_retry, max_retry]` com jitter) até conseguir atualizar ou até atingir `expire_at`.
5. Ao atingir `expire_at` (limitado a `[min_expire, max_expire]`) sem renovação bem-sucedida, a zona é marcada como expirada e passa a responder `SERVFAIL` + EDE `Expired` até que uma transferência válida a restaure.
6. A substituição do snapshot em memória da zona Secondary é atômica: qualquer erro de rede, truncamento, estouro de `transfer.max_zone_size`, validação estrutural ou falha de `ZONEMD` descarta a transferência em curso e preserva o snapshot válido anterior.
7. O teto `transfer.max_zone_size` (padrão `64MB`) limita simultaneamente: (i) o total de bytes recebidos no fio durante AXFR/IXFR, (ii) o volume descomprimido acumulado dos registros durante a leitura (abortando imediatamente em caso de amplificação via compressão DNS), (iii) o tamanho total resultante da zona durante e após a aplicação de deltas IXFR cumulativos, e (iv) a pegada estimada em memória do snapshot `*dns.Zone` construído antes da promoção.

#### EDNS EXPIRE (RFC 7314)
- **Como cliente (Secondary):** inclui a opção EDNS(0) código `9` (`EXPIRE`, vazia) em pedidos `SOA`, `AXFR` e `IXFR` aos primários configurados. Se o upstream devolver um valor `EXPIRE` (uint32 em segundos, caso o upstream seja outro secundário), calcula `expire_at = now + min(upstream_expire, SOA.Expire)`.
- **Como servidor (Secondary servindo terciários):** se a zona `secondary` possuir `allow_transfer` configurado e receber consulta `SOA`, `AXFR` ou `IXFR` com opção EDNS(0) código `9` de origem autorizada na ACL, inclui na resposta a opção `EXPIRE` com os segundos restantes até o `expire_at` local. Para zonas `primary`, responde com `SOA.Expire` conforme RFC 7314 §7.3.

#### Validação ZONEMD (RFC 8976) em Secondary
- Flag `zonemd_validation`: `disabled` (padrão), `warn` ou `enforce`.
- Quando `warn` ou `enforce`, após concluir AXFR/IXFR e montar a imagem candidata da zona, recalcula o digest canônico `ZONEMD` (esquema `Simple` = 1, algoritmos `SHA-384` e `SHA-512`) conforme RFC 8976 §3.
- Em `enforce`, se `ZONEMD` estiver ausente ou inválido, a transferência é rejeitada (mantendo o snapshot anterior ou `SERVFAIL` se inicial) e o erro é registrado em logs, status e métricas.

#### DNSSEC em Secondary
- Zonas Secondary **não** possuem CSK local e **não** assinam nem re-assinam registros. Todos os registros DNSSEC recebidos (`DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`, `CDS`, `CDNSKEY`, `ZONEMD`) são preservados e servidos fielmente conforme o snapshot transferido (incluindo após reinício do servidor).
- No recebimento (`AXFR`/`IXFR`) e na persistência local (`local_secondary_rrset`), registros `RRSIG` são agrupados e persistidos por `(owner, covered_type)` (RFC 4034 §3.1), preservando o TTL original de cada tipo coberto e o orçamento de 32 KB por conjunto, tanto nas respostas quanto na re-exportação `AXFR` a terciários e na exportação BIND.
- Ao construir o snapshot em memória, registros `RRSIG`, `NSEC` e `NSEC3` são separados da árvore principal `dns.Zone` e indexados em um índice imutável pré-assinado (`*dnssec.PresignedZone`) anexado à zona (sem overhead em zonas Secondary não assinadas):
  - Consultas com `DO=1` recebem os `RRSIG`s recebidos para respostas positivas, adicionais e `SOA` negativo, provas `NSEC` ou `NSEC3` (incluindo `salt`, `iterations` limitadas a 150 conforme RFC 9276 §3.2 e flag **Opt-Out** conforme RFC 5155 §7.2) para `NXDOMAIN`, `NODATA`, expansão de wildcard e delegações inseguras, além de `DS` + `RRSIG(DS)` em delegações assinadas.
  - Excluir `NSEC3` da árvore principal garante aderência à RFC 5155 §7.2.8: consultas cujo `QNAME` coincide com `<hash>.<zona>` respondem `NXDOMAIN` (ou expandem wildcard `*.<zona>`, se houver) com prova `NSEC3` válida, em vez de `NOERROR/NODATA`.
  - A validação `ZONEMD` (RFC 8976) em zonas Secondary assinadas calcula o digest sobre todos os conjuntos transferidos (incluindo `RRSIG`, `NSEC` e `NSEC3`, exceto `ZONEMD` e `RRSIG(ZONEMD)`), e a pegada de memória do índice pré-assinado é contabilizada em `transfer.max_zone_size` e `udns_zone_memory_bytes`.
- Rotas de edição de RRsets e gestão de DNSSEC na API/Web/MCP retornam erro `409 Conflict` (`zone_read_only`) para zonas Secondary.

#### Update Forwarding (RFC 2136)
- Configurável por zona `secondary` via `update_forwarding`: `disabled` (padrão) ou `enabled` com política explícita (`allow_cidrs`, `require_tsig`, `target_primary`, `transport` `tcp`/`dot`/`doq`, `timeout` padrão 5 s). Para impedir relay aberto, ativar `enabled: true` exige ao menos um prefixo em `allow_cidrs` ou `require_tsig: true`.
- Aplica-se exclusivamente a zonas `kind: secondary`. Mensagens `DNS UPDATE` direcionadas a zonas `secondary_catalog` nunca são encaminhadas (recebem `NOTAUTH`/`REFUSED`); o campo `update_forwarding` na raiz ou em `group_profiles` de um `secondary_catalog` atua apenas como perfil herdado pelas zonas membro `secondary`.
- Enquanto o nó estiver aguardando a cópia inicial do grupo (`Waiting`), `ForwardUpdate` recusa com `SERVFAIL` + EDE `NotReady` sem encaminhar ao Primary.
- Quando `disabled` (ou sem restrição de `allow_cidrs` nem `require_tsig`), qualquer `DNS UPDATE` para a zona Secondary recebe `REFUSED`.
- Quando `enabled`:
  1. Valida `allow_cidrs` quando configurado.
  2. Se a mensagem trouxer registro TSIG, valida estritamente o formato RFC 8945 §4.2 (`Class=ANY`, `TTL=0`, algoritmo sem compressão, RDATA íntegro, `Error=0` e MAC não vazio) antes de qualquer verificação ou encaminhamento, devolvendo `FORMERR` para TSIG malformado.
  3. Quando `allow_cidrs` está vazio (`require_tsig: true` sem restrição de CIDR), exige verificação local bem-sucedida da chave TSIG — chaves desconhecidas são recusadas localmente com `NOTAUTH` (`BADKEY`), sem *passthrough* não autenticado. O modo *passthrough* de TSIG fim-a-fim para o Primary externo só é permitido quando a origem já foi autorizada por `allow_cidrs` e o nome da chave não existe no armazenamento local.
  4. Chaves TSIG locais expiradas, sem material privado ou revogadas (conta desativada ou papel abaixo de `Editor`) nunca entram em *passthrough*: são verificadas localmente e recusadas com `NOTAUTH` (`BADKEY`).
  5. Para toda chave TSIG verificada localmente, analisa o `DNS UPDATE` (RFC 2136) e valida integralmente seu escopo antes de encaminhar: pertencimento à zona alvo (`key.Zone == zone`), conta ativa com papel `>= Editor` e existência ativa da chave, restrições `acme_only`/`acme_name` e regras granulares `rules` (devolvendo `REFUSED` + EDE `Prohibited` assinado com TSIG em caso de violação).
  6. Encaminha a mensagem `DNS UPDATE` ao Primary configurado usando o transporte escolhido (TCP, TLS ou QUIC), respeitando `timeout` e limite de concorrência.
  7. Valida a resposta recebida do Primary (mensagem DNS íntegra com `QR=1`, `Opcode=UPDATE` e mesmo `ID` da requisição) e a devolve ao cliente, ou responde `SERVFAIL` + EDE `NetworkError` em falha de transporte, timeout ou resposta corrompida/incompatível.
  8. Se a resposta válida do Primary for `NOERROR`, agenda imediatamente um ciclo de refresh (`IXFR`) na zona Secondary para refletir a atualização sem aguardar o próximo `NOTIFY`.

### Catalog Zones (RFC 9432 v2)

Implementação estritamente aderente à **RFC 9432 (versão 2)**, sem extensões proprietárias:

#### Producer (`kind: catalog`)
- Zona especial cujo apex contém `SOA` (serial monotônico), `NS invalid.` (TTL 0) e `version.<cat>` com `TXT "2"`.
- Cada zona membro é representada por `<unique-id>.zones.<cat>` com registro `PTR <member-zone-name>.`, onde `<unique-id>` é um rótulo único e estável; para novos membros criados sem `unique_id` explícito via `/api/v1/zones/{zone}/catalog-members` ou `SetCatalogMembers`, o servidor gera um identificador criptograficamente aleatório (`m` + 16 dígitos hexadecimais, 64 bits via `crypto/rand`, RFC 9432 §4.1), preservando de forma estável os `unique_id` já persistidos.
- **Propriedade `group`:** `<unique-id>.zones.<cat>` pode possuir `group.<unique-id>.zones.<cat>` com `TXT "<group-name>"` para classificar perfis de replicação nos consumidores.
- **Propriedade `coo` (Change of Ownership):** `coo.<cat>` com `PTR <new-catalog-name>.` suportada para migração ordenada de catálogo (RFC 9432 §4.2).
- Servida aos secundários externos via AXFR/IXFR/XoT/XoQ + NOTIFY usando as mesmas ACLs `allow_transfer` e `also_notify`.
- **Restrição a consultas DNS públicas (RFC 9432 §4 e §7):** zonas `catalog` ficam fora do índice de consultas públicas regulares e respondem **exclusivamente** a consultas `SOA` no ápice do catálogo (incluindo `EDNS EXPIRE` e assinatura TSIG quando solicitados) quando a origem, a chave TSIG e o transporte são autorizados pela ACL `allow_transfer` da própria zona. Qualquer outra consulta regular (UDP, TCP, DoT, DoH ou DoQ) — qualquer `QTYPE != SOA`, subdomínios como `version.<cat>`, `coo.<cat>`, `<uid>.zones.<cat>` e `group.<uid>.zones.<cat>`, ou origens/chaves/transportes fora de `allow_transfer` — recebe `REFUSED` (`EDE NotAuthoritative`), ou cai na zona pública pai quando o catálogo é subdomínio de uma zona hospedada, sem expor dados do catálogo.
- **Restrições de `ZoneKind` e conformidade RFC 9432:** zonas `catalog` são gerenciadas exclusivamente por `/api/v1/zones/{zone}/catalog-members` (preservando `/transfer`, `/tsig-keys`, `/notify`, `/export`, `/clone`, opções não-roteamento `disabled`/`query_log`/`confine_to_zone`/`report_channel` e exclusão da zona). Elas recusam `DNS UPDATE` (RFC 2136) com `REFUSED` mesmo quando assinado por chave TSIG válida da própria zona usada em `allow_transfer`/`also_notify`, recusam assinatura DNSSEC local (`EnableDNSSEC`, `ConfirmDS`, `RollDNSSECKey`, `SetDenial` bloqueados em `Store.ChangeDNSSEC`, `Signer`, API e Web UI; apenas desativação/limpeza de chaves legadas pré-existentes permanece permitida), recusam edição direta de RRsets, lotes, named views, importação e restauração (`409 zone_read_only` na API e MCP), e não permitem configurar `alias_of`, `template` nem `auto_ptr`.

#### Consumer (`kind: secondary_catalog`)
- Configurada como zona de catálogo secundária apontando para um ou mais `primaries` externos (TCP/XoT/XoQ + TSIG + NOTIFY), mais um **perfil padrão de membro** e um **mapa opcional `group_profiles`** (`group-name -> perfil de primaries/protocolo/TSIG/ZONEMD/update_forwarding`).
- Ao processar AXFR/IXFR do catálogo:
  1. Confere `version.<cat> TXT "2"`. Versão ausente ou diferente de `"2"` invalida o catálogo (RFC 9432 §5.1) sem remover zonas existentes e gera aviso crítico.
  2. Reconcilia a lista de membros `<unique-id>.zones.<cat> PTR`:
     - **Novo membro:** provisiona automaticamente uma zona `secondary` local vinculada a este catálogo, aplicando o perfil do `group` (ou o perfil padrão). Se já existir uma zona `primary` local com o mesmo nome, **não sobrescreve**, registra aviso e ignora o membro.
     - **Membro alterado (`group` ou `<unique-id>` trocado):** atualiza o perfil ou força re-provisionamento limpo (RFC 9432 §5.6: novo `<unique-id>` descarta estado antigo e executa novo AXFR).
     - **Membro removido:** remove automaticamente apenas zonas `secondary` que pertençam àquele catálogo (nunca remove zonas `primary` nem secundárias de outro catálogo).
  3. **Change of Ownership (`coo`):** se o catálogo publicar `coo.<cat> PTR <novo-cat>.` e `<novo-cat>` também estiver configurado como Consumer contendo o membro, transfere a propriedade do membro sem interromper o atendimento (RFC 9432 §5.5).

## Interfaces e contratos

- **API HTTP ([009](009-api-http.md)):**
  - `POST /api/v1/zones` aceita `kind` (`primary`, `secondary`, `catalog`, `secondary_catalog`) e parâmetros de transferência (`allow_transfer`, `also_notify`, `primaries`, `allow_notify`, `zonemd_validation`, `update_forwarding`, `group_profiles`).
  - `GET /api/v1/zones/{zone}/transfer-status` exibe serial atual, estado local (`active`/`pending`/`expired`/`error`), `last_refresh`, `expire_at`, `notify_failed` e histórico IXFR disponível.
  - `POST /api/v1/zones/{zone}/resync` dispara refresh/AXFR imediato (papel mínimo: administrador).
  - `POST /api/v1/zones/{zone}/notify` dispara `NOTIFY` manual em zonas `primary`/`catalog` (papel mínimo: editor).
  - Rotas de membros de Catalog Producer em `/api/v1/zones/{zone}/catalog-members`.
- **CLI ([016](016-configuracao-e-cli.md)):** `zone resync <zona>` e `zone notify <zona>`.
- **Configuração ([016](016-configuracao-e-cli.md)):** `transfer.max_concurrent` (padrão `16`), `transfer.timeout` (padrão `30s`), `transfer.max_zone_size` (padrão `64MB` — limita bytes no fio, registros descomprimidos durante a leitura, estado IXFR acumulado e pegada em memória da zona resultante), `retention.ixfr_min` (padrão `24h`).
- **Métricas ([014](014-logs-e-metricas.md)):** contadores e gauges `udns_xfr_out_total{protocol,type,result}`, `udns_xfr_in_total{protocol,type,result}`, `udns_notify_sent_total{result}`, `udns_secondary_expire_seconds`, `udns_catalog_members`, `udns_update_forwarded_total{result}`.

## Dados

- Configuração de zonas Secondary, perfis de catálogo e ACLs de transferência são vitais e sincronizados via P2P ([004](004-dados-e-retencao.md)).
- RRsets transferidos e estado operacional de zonas Secondary são vitais e **locais** (não sincronizados via P2P).
- Histórico de diffs IXFR de zonas Primary segue retenção própria em [004](004-dados-e-retencao.md) (`max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)`).

## Critérios de aceite

- [ ] Interoperabilidade verificada com pelo menos dois servidores externos (ex.: BIND e NSD/Knot/Technitium) em: AXFR, IXFR (incluindo fallback para AXFR), DNS NOTIFY, XoT (RFC 9103) e XoQ (RFC 9250), nos papéis Primary e Secondary.
- [ ] Zona sem `allow_transfer` recusa AXFR/IXFR/XoT/XoQ com `REFUSED`.
- [ ] Múltiplas edições no mesmo segundo em zona Primary geram seriais SOA estritamente crescentes e diffs IXFR íntegros.
- [ ] Zona Secondary responde `SERVFAIL` + EDE `Expired` após vencer `expire_at`, e negocia corretamente `EDNS EXPIRE` (RFC 7314) em cadeia Primary → Secondary → Terciário.
- [ ] Validação `ZONEMD` em modo `enforce` rejeita transferência corrompida sem perder o snapshot válido anterior.
- [ ] Update Forwarding encaminha `DNS UPDATE` de zona Secondary ao Primary externo sobre TCP, TLS e QUIC e agenda IXFR imediato em `NOERROR`.
- [ ] Catalog Zone Producer provisiona zonas em consumidor externo (BIND/Knot/Technitium) e Catalog Zone Consumer provisiona, atualiza (`group`, `coo`) e remove zonas Secondary automaticamente sem jamais sobrescrever zonas Primary locais.
- [ ] Um teste com 3 servidores no grupo P2P confirma que cada nó puxa a zona Secondary independentemente e sobrevive a partição de rede entre nós.

## Fora de escopo

- Extensões proprietárias de Catalog Zones (`*.ext.*` do Technitium ou similares fora da RFC 9432 v2).
- Zonas `Stub` (conceito de resolvedor recursivo).
- Sincronização de RRsets de zonas Secondary através do canal P2P do grupo.
- `SIG(0)` para autenticação de transferências ou Update Forwarding.
- `multi-primary-check` (varredura simultânea de todos os primários para maior serial) e autenticação mTLS por certificado de cliente no XoT (`D-0063`).

## Decisões relacionadas

D-0003, D-0008, D-0024, D-0055, D-0061, D-0062, D-0063, D-0067, D-0068
