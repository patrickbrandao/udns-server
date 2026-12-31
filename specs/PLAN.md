# Plano do projeto

Status: aprovada. O usuário aprovou todas as specs em 2026-12-11 (D-0047).

As fases terminam por critério de saída, não por data (D-0046). As tarefas de cada fase são criadas em `tasks/open/`
quando a anterior termina.

| Fase | Entrega | Depende de | Versão (D-0050) |
|---|---|---|---|
| F0 | Fundação | — | 0.0.1 |
| F1 | Base: protocolo, banco e protótipo da interface | F0 | 0.0.2 |
| F2 | Servidor autoritativo com DNSSEC, API e telas | F1 | 0.0.3 |
| F3 | Sincronização, histórico e ACME | F2 | 0.0.4 |
| F4 | Operação: MCP, CLI, certificado, métricas e backup | F3 | 0.0.5 |
| F5 | MVP | F4 | 0.1.0 |
| F6 | Views por IP e por país | F5 | 0.2.0 |
| F7 | DNS sobre TLS e HTTPS | F5 | 0.3.0 |
| F8 | Protocolo estendido: todos os RRtypes RFC, DNAME, ZONEMD, EDE, shuffle e TSIG TC | F7 | 0.4.0 |
| F9 | Rede e operação: PROXY Protocol UDP/TCP, UDS, Firewall DNS e exportação NDJSON/CSV | F8 | 0.5.0 |
| F10 | Produtividade e importação universal (BIND + nuvem), metadados, expiry, clone e helpers | F9 | 0.6.0 |
| F11 | Automação e roteamento avançado: DNS UPDATE granular, DDNS HTTP, Weighted RR, Auto-PTR e Templates | F10 | 0.7.0 |
| F12 | DNSSEC estendido: RSA, ECDSA P-384, Ed25519, Ed448 (`circl`), DS SHA-384 e timing formal RFC 6781/7583 (CSK + Algorithm Rollover) | F11 | 0.8.0 |
| F13 | EDNS Client Subnet (RFC 7871) opt-in por zona/view para Views e GeoIP públicos | F12 | 0.9.0 |
| F14 | Transportes QUIC nativos (`quic-go`): DoH sobre HTTP/3 (RFC 8484) e DoQ (RFC 9250) | F13 | 0.10.0 |
| F15 | Transferência de zona Primary/Secondary (AXFR, IXFR, NOTIFY, EDNS EXPIRE, XoT, XoQ), Update Forwarding e Catalog Zones (RFC 9432) | F14 | 0.11.0 |
| F16 | Refinamentos XFR (`019`: timers SOA `[min, max]` + jitter, cache negativo IXFR→AXFR, pipelining XoT), protocolo EDNS estendido (RFCs 9660, 9567, 7830/8467, RRtypes 2024–2025, `confine-to-zone`), plano de dados Linux (`SO_REUSEPORT`, batching UDP, hardening de socket, resiliência TCP), RRL semântico e otimizações internas (wildcard/compressão O(1), NSEC3 incremental) | F15 | 0.12.0 |
| F17 | Observabilidade e operação: DNSTAP em Go puro (`fstrm`/Protobuf), métricas Prometheus otimizadas (`inhibit_zero` + contadores), CLI (`zone check`, `zone mem`, `completion`), `sd_notify` e zeragem explícita de segredos em memória | F16 | 0.13.0 *(+ audit hardening / UI F9/F15/F16 em 0.14.0)* |
| F18 | Grupos de registros reutilizáveis (`021`): entidade `RecordGroup`, vínculo N:N ordenado em zonas/views, `override` padrão + `merge: true`, placeholder `{{zone}}`, propagação reativa e DNSSEC pré-assinado | F17 | 0.15.0 |
| F19 | Multi-tenancy e views granulares (`022`): permissões por zona/capacidades (`zone_admin`), por view específica (*fail-closed* inclusive em rolling upgrade `D-0034`), por grupo de registros e entidade Tenants com cotas | F18 | 0.16.0 |
| F20 | Gestão completa de chaves privadas (`020`): painel unificado Web, API e MCP para DNSSEC, TSIG, TLS/ACME (upload + CSR + hot-reload) e chaves de sistema, flags opt-in `manage_keys`/`export_private_keys`, `mcp.key_management: lifecycle` padrão | F19 | 0.17.0 |
| F21 | Diretiva `$GENERATE` dinâmica direto ↔ reverso e DNSSEC on-the-fly (`023`): síntese $O(1)$ (BIND + CIDR IPv4/IPv6), vinculação bidirecional, overrides sem duplicação (`suppress_paired_override: true`) e assinatura DNSSEC *on-the-fly* + RFC 4470 NSEC dinâmico com cache LRU e limitador de CPU | F20 | 0.18.0 |
| F22 | Navegação avançada (`024`): listagem completa (`All`) com virtualização, paginação configurável + `total_count`, árvore de domínios e grupos (*lazy* WAI-ARIA `role="tree"`) e busca global cross-zone (FQDN, substring, wildcard e regex RE2) | F21 | 0.19.0 |
| F23 | Certificados automáticos por zona/registro e suíte assimétrica PQC (`025`, `acme-providers/`): emissão ACME (`dns-01`/`dns-account-01`/`dns-persist-01`, perfis nomeados, EAB, ARI, ACME Profiles) para `[zone, *.zone]` + registros individuais (self-service por editor dentro de `record_rules`), upload manual, cofre de chaves identificadas versionadas (ML-DSA RFC 9881/9964, SLH-DSA RFC 9909, ML-KEM RFC 9935, Composite RFC 10073, RSA 2048–16384 com padrão 4096, ECDSA/OpenSSL, Ed25519/Ed448, X25519/X448), histórico 5 anos (`90d`–`30y`), resolvedor iterativo interno padrão + público opcional, P2P `v5`, controles de segurança configuráveis e CLI `cert pull` | F22 | 0.20.0 |

Ao fim de cada fase: `make check-full`, conferência do critério de saída, tag e release. A partir da 0.1.0, cada
versão passa pelo teste com domínio real (D-0051). Depois da F7 vem o ciclo de auditoria (D-0052).

## F0 — Fundação

- **Objetivo:** repositório com verificação local, configuração, logs e processo que inicia e encerra.
- **Specs:** 001, 002, 003, 014, 016.
- **Frentes:** a tarefa 001 vem primeiro. Depois, em paralelo: `revisor` (verificação local), `api` (configuração e
  depois processo e CLI), `dados` (logs) e `web` (esqueleto da interface). O grupo em Docker fecha a fase.
- **Critério de saída:** `make check` passa; três servidores sobem em Docker, leem a configuração, escrevem logs em
  dois destinos e encerram em até 10 segundos.

## F1 — Base

- **Objetivo:** as partes mais arriscadas provadas isoladamente.
- **Specs:** 005, 007, 011.
- **Frentes:**
  - `dns`: mensagens, tipos de registro, EDNS(0), TSIG, escuta UDP e TCP;
  - `dados`: banco, versões, lotes, exclusões e zonas em memória;
  - `web`: protótipo navegável das telas, com dados simulados;
  - `revisor`: ambiente de comparação com outros servidores DNS e fuzzing.
- **Critério de saída:** respostas equivalentes às dos servidores de comparação nas zonas de teste; lote gravado por
  inteiro ou nada, com o processo interrompido em pontos aleatórios.

## F2 — Servidor autoritativo

- **Objetivo:** um servidor completo, sozinho.
- **Specs:** 005, 006, 009, 010, 011.
- **Frentes:**
  - `dns`: respostas a partir do banco, DNSSEC, limite de respostas;
  - `dados`: validação de zonas, restauração e cifra dos segredos;
  - `api`: `openapi.yaml`, contas, permissões, tokens e rotas;
  - `web`: telas de zonas, registros, DNSSEC e contas, depois do contrato da API.
- **Critério de saída:** validadores independentes aprovam as zonas assinadas; a matriz de papéis passa inteira; metas
  de desempenho atingidas em um servidor.

## F3 — Sincronização

- **Objetivo:** grupo de servidores independentes.
- **Specs:** 008, 011, 013.
- **Frentes:**
  - `dados`: conexão, conciliação, conflitos, troca do segredo e cópia completa;
  - `dns`: DNS UPDATE;
  - `api`: tokens restritos, rotas de histórico e servidores;
  - `web`: histórico, servidores e avisos;
  - `revisor`: falhas de rede simuladas e análise de segurança do canal (gatilho de D-0012).
- **Critério de saída:** servidores convergem após separações e quedas aleatórias; propagação em até 1 segundo em 99%
  das alterações; dois clientes ACME obtêm certificado em emissor de teste.

## F4 — Operação

- **Objetivo:** instalar, acompanhar e recuperar.
- **Specs:** 003, 004, 012, 014, 015, 016.
- **Frentes:**
  - `api`: MCP, CLI completa, certificado por ACME e métricas;
  - `dados`: backup local e S3, restauração e limpeza por prazo;
  - `web`: logs, auditoria e modo debug.
- **Critério de saída:** restauração completa testada; matriz de papéis passa no MCP; cada prazo de retenção tem teste.

## F5 — MVP 0.1.0

- **Objetivo:** provar as metas e publicar.
- **Specs:** todas, exceto 017 e 018.
- **Frentes:**
  - `revisor`: carga, fuzzing longo e falhas de rede;
  - `api`: unidade systemd, imagem final e exemplos de instalação;
  - todos: correções e documentação de uso da própria área.
- **Critério de saída:** todos os testes automatizados passam com 5 servidores, 500 zonas, 50 mil registros e 10 mil
  consultas/s por servidor (D-0007).
- **Antes de publicar:** avaliar o gatilho de D-0033, integração contínua na plataforma. Na sessão autônoma, o
  gatilho fica registrado em `tasks/PENDENCIAS.md`, para o usuário.

## F6 — Views

- **Objetivo:** respostas conforme IP e país de origem.
- **Specs:** 017.
- **Frentes:** `dns` e `dados`; `api` e `web` depois do contrato.
- **Critério de saída:** cada view responde e valida com DNSSEC dentro das metas.

## F7 — DNS criptografado

- **Objetivo:** DoT e DoH.
- **Specs:** 018.
- **Frentes:** `dns` (DoT) e `api` (DoH). Pode correr em paralelo com a F6.
- **Critério de saída:** clientes independentes consultam pelos dois transportes.

## F8 — Protocolo estendido e cobertura total de RRtypes RFC

- **Objetivo:** suportar todos os tipos de registro de RFCs ativas (texto, binário e `TYPEnnn` RFC 3597 editável), `DNAME` (RFC 6672), `ZONEMD` (RFC 8976), `EDE` (RFC 8914), shuffle aleatório de `A`/`AAAA`/`NS` e truncamento TSIG (RFC 8945 §5.3).
- **Specs:** 005, 006, 007, 009, D-0054.
- **Frentes:** `dns` (parsers/serializers de todos os RRtypes ativos, DNAME, ZONEMD, EDE, shuffle, TSIG TC), `dnssec` (assinatura de DNAME e ZONEMD), `dados`/`api` (aceitar todos os tipos não-obsoletos e `TYPEnnn`).
- **Critério de saída:** todos os RRtypes RFC ativos passam round-trip texto/binário; DNAME sintetiza CNAME e trata `YXDOMAIN`; ZONEMD gera digest SHA-384/SHA-512 válido; EDE emitido em erros; TSIG truncado conforme RFC 8945 §5.3; `make check` passa.

## F9 — Rede, borda e observabilidade

- **Objetivo:** PROXY Protocol v1/v2 (UDP/TCP), Unix Domain Sockets (HTTP/API/DoH), Firewall DNS local (`dns.firewall` com `DropSilently` e recarga `SIGHUP`) e exportação NDJSON/CSV de query logs.
- **Specs:** 003, 005, 009, 014, 016, 018, D-0056.
- **Frentes:** `dns`/`server` (PROXY Protocol UDP/TCP, Firewall DNS), `api` (UDS, exportação NDJSON/CSV), `web`/`cli` (exportação de query logs).
- **Critério de saída:** IP real preservado via PROXY Protocol atrás de proxy confiável (e recusado de origens não confiáveis); UDS atende API e DoH; Firewall descarta silenciosamente por CIDR/QTYPE/QNAME sem alocar resposta; exportação NDJSON/CSV validada.

## F10 — Produtividade e importação universal de zonas

- **Objetivo:** importação/exportação universal (BIND Zone File RFC 1035 + JSON nativos de Route 53, Cloudflare, GCP Cloud DNS, Azure DNS e Technitium, com detecção automática, `dry_run` e relatório de avisos/conversões), enable/disable de zonas e registros, comentários por RRset, `ExpiryTtl`, clonagem de zona, helper PEM→TLSA, auto-hints `SVCB`/`HTTPS` e sincronização opcional de `PTR` em `A`/`AAAA`.
- **Specs:** 000, 004, 006, 007, 008, 009, 011, 012, 016, D-0055, D-0057.
- **Frentes:** `dns`/`dados` (parsers/exporters, metadados, expiry, clone), `api`/`mcp`/`cli`/`web` (rotas, dry-run, helpers).
- **Critério de saída:** importação e exportação sem perda de recursos compatíveis nos formatos BIND e nuvem; `ExpiryTtl` expira via lote sincronizado e restaurável; enable/disable compatível com DNSSEC.

## F11 — Automação, roteamento avançado e templates

- **Objetivo:** políticas granulares de DNS UPDATE (`rules` por padrão de nome e lista de tipos), DDNS HTTP (`ip=request-ip`), Weighted Round Robin (em cima de `017`, com pré-assinatura DNSSEC por candidato/pool), Auto-PTR dinâmico (zonas sem DNSSEC) e Zone Alias / Templates (Default Records).
- **Specs:** 004, 006, 007, 008, 009, 011, 012, 013, 017, D-0057.
- **Frentes:** `dns`/`dnssec`/`dados` (motor pré-compilado de Weighted RR, Auto-PTR, Zone Alias, Templates, políticas TSIG), `api`/`mcp`/`web` (gestão e DDNS HTTP).
- **Critério de saída:** DNS UPDATE granular e DDNS HTTP validados; Weighted RR distribui pesos em `[0, totalWeight)` com DNSSEC válido; Auto-PTR e Zone Alias/Templates operam sem parsing JSON no hot path.

## F12 — DNSSEC estendido e timing formal de rollover CSK

- **Objetivo:** suportar algoritmos DNSSEC `8` (RSASHA256), `10` (RSASHA512), `13` (ECDSA P-256, padrão), `14` (ECDSA P-384), `15` (Ed25519) e `16` (Ed448 via `github.com/cloudflare/circl`), DS SHA-256 e SHA-384, e formalizar as janelas de rollover CSK e *Algorithm Rollover* conservador conforme RFC 6781 e RFC 7583 (mantendo `D-0014` e descartando RFC 5011).
- **Specs:** 001, 006, 009, D-0059.
- **Frentes:** `dnssec` (múltiplos algoritmos, Ed448 via `circl`, DS SHA-384, máquina de estados de *Algorithm Rollover* e janelas RFC 7583), `dados`/`api`/`web`/`mcp` (escolha de algoritmo na ativação e na troca).
- **Critério de saída:** validadores independentes aprovam zonas assinadas com cada algoritmo (`8`, `10`, `13`, `14`, `15`, `16`); *Algorithm Rollover* entre algoritmos distintos completa sem falha de validação; algoritmos obsoletos (RFC 8624) seguem recusados.

## F13 — EDNS Client Subnet (RFC 7871)

- **Objetivo:** suportar EDNS Client Subnet (RFC 7871) como opt-in por zona e view para Views/GeoIP públicos, nunca aplicável a views marcadas como privadas, com truncamento máximo `/24` (IPv4) e `/56` (IPv6), cálculo de `SCOPE PREFIX-LENGTH` e registro condicional no query log.
- **Specs:** 004, 005, 009, 014, 017, D-0060.
- **Frentes:** `dns`/`server` (parsing/serialização ECS zero-alloc, seleção de view e cálculo de `SCOPE`), `dados`/`api`/`web` (flags opt-in de ECS e marcação de view privada), `logs` (campo `ecs` condicional).
- **Critério de saída:** respostas com ECS selecionam a view correta com `SCOPE` adequado e DNSSEC válido; views privadas ignoram ECS forjado; prefixos acima de `/24` e `/56` são truncados; `SOURCE=0` ecoa `SCOPE=0`.

## F14 — Transportes QUIC nativos: DoH sobre HTTP/3 e DoQ

- **Objetivo:** adicionar suporte nativo a DoH sobre HTTP/3 (RFC 8484 + RFC 9114, `Alt-Svc`) e DNS sobre QUIC — DoQ (RFC 9250, UDP/853, ALPN `doq`) usando `github.com/quic-go/quic-go` mantendo o protocolo DNS 100% próprio (`D-0024`).
- **Specs:** 000, 001, 003, 005, 014, 016, 018, D-0061.
- **Frentes:** `server`/`api` (escuta QUIC/DoQ e HTTP/3 compartilhando o certificado TLS com hot-reload), `config`/`cli`/`metrics` (chaves `doq.listen`, `doh.http3`, transportes `doq` e `doh-h3` em logs e métricas).
- **Critério de saída:** clientes independentes consultam via DoQ (`doq`) e DoH sobre HTTP/3 (`h3`); troca de certificado sem derrubar sessões; `CGO_ENABLED=0` e `make check` passam em Linux e macOS.

## F15 — Transferências de zona (Primary/Secondary), Update Forwarding e Catalog Zones

- **Objetivo:** implementar `019` (após aprovação da spec): AXFR (RFC 5936), IXFR (RFC 1995) com serial SOA estritamente monotônico, DNS NOTIFY (RFC 1996), XoT (RFC 9103), XoQ (RFC 9250), zonas Secondary com dados locais por nó, EDNS EXPIRE (RFC 7314), validação ZONEMD em Secondary, Update Forwarding (RFC 2136) e Catalog Zones Producer/Consumer (RFC 9432 v2). *(Entregue em `0.11.0`/`0.11.1`; refinamentos de `D-0063` na spec `019` entram na F16.)*
- **Specs:** 000, 004, 005, 007, 009, 013, 014, 016, 018, 019, D-0062.
- **Frentes:** `dns`/`server` (AXFR/IXFR/XoT/XoQ servidor e cliente, NOTIFY, EDNS EXPIRE, Update Forwarding), `dados` (serial estritamente monotônico, histórico IXFR, tabelas locais de Secondary, reconciliador de Catalog Zone), `api`/`web`/`cli`/`mcp` (gestão de zonas Secondary, transferências, resync e catálogos).
- **Critério de saída:** interoperabilidade aprovada com dois servidores externos em AXFR/IXFR/XoT/XoQ/NOTIFY/EDNS EXPIRE/Catalog/Update Forwarding; zonas sem `allow_transfer` recusam transferências; 3 nós no grupo P2P puxam zonas Secondary independentemente sem conflito.

## F16 — Refinamentos XFR, protocolo EDNS estendido, plano de dados Linux, RRL semântico e motor interno

- **Objetivo:** entregar os refinamentos da spec `019` pós-`0.11.1` (limites `[min, max]` + jitter `[90%, 100%]` de timers SOA em Secondary, cache negativo IXFR→AXFR e pipelining/multiplexação de transferências em XoT) e adicionar EDNS Zone Version (RFC 9660), DNS Error Reporting / Report Channel (RFC 9567, global + sobrescrita por zona), EDNS(0) Padding (RFC 7830/8467 em blocos de 468 B para DoT/DoH/DoQ), novos RRtypes 2024–2025 (`DSYNC`, `HHIT`, `BRID`, `NXNAME`) e SvcParams IANA (`dohpath`, `ohttp`, `tls-supported-groups`, `docpath`, `pvd`, `oots`), isolamento `confine-to-zone` (global + sobrescrita por zona), `SO_REUSEPORT` + batching UDP (`recvmmsg`/`sendmmsg` com descarte O(1)), hardening de socket Linux (sem PMTU IPv4/IPv6, `IP_FREEBIND`, buffers RX/TX, `TCP_FASTOPEN`, `writev`), resiliência TCP sob sobrecarga (timeout adaptativo >50% + `slowaccept`), RRL semântico por categoria com média exponencial e log de transição, além de otimizações internas do motor (wildcard O(1), compressão O(1) com rollback atômico e pré-compilação incremental NSEC3).
- **Specs:** 003, 004, 005, 006, 007, 009, 016, 018, 019, D-0063.
- **Frentes:** `dns`/`dnssec`/`server` (refinamentos XFR `019`: pipelining XoT, cache negativo IXFR→AXFR e timers `[min, max]` + jitter; extensões EDNS, novos RRtypes/SvcParams, `confine-to-zone`, rede Linux em Go puro, resiliência TCP, RRL semântico, wildcard/compressão O(1), NSEC3 incremental), `dados`/`api`/`web`/`config` (chaves YAML, overrides por zona `confine_to_zone`/`report_channel` e limites `[min, max]` de SOA em Secondary).
- **Critério de saída:** limites `[min, max]` + jitter de SOA, cache negativo IXFR→AXFR e pipelining XoT validados; RFCs 9660, 9567, 7830/8467, 9824, 9859 e 9886 validadas em testes unitários e de interoperabilidade; `confine-to-zone` bloqueia referências cruzadas quando ativo; throughput UDP e resiliência sob carga (TCP slowloris, *water torture* no RRL, edições incrementais NSEC3) validados em benchmarks e testes automatizados com `CGO_ENABLED=0`.

## F17 — DNSTAP em Go puro, observabilidade, CLI operacional e higiene de segredos

- **Objetivo:** adicionar destino `dnstap` integrado a `log.query` (`D-0038`) com framing Frame Streams (`fstrm`) e encoder Protobuf wire escritos em Go puro zero-dependência (Unix socket, TCP, TLS/mTLS), métricas Prometheus otimizadas (`metrics.inhibit_zero` e contadores `answers_without_aa`, `truncated`, `rx_failed`, `tx_failed`, `zone_memory_bytes`), comandos CLI `zone check`, `zone mem` e `completion bash|zsh`, notificação `sd_notify` (`READY=1` em Go puro para systemd `Type=notify`) e zeragem explícita (`clear()`) de buffers temporários de segredos em memória.
- **Specs:** 003, 004, 006, 007, 014, 016, D-0064.
- **Frentes:** `dados`/`logs` (destino DNSTAP em Go puro, fila não-bloqueante), `api`/`metrics`/`cli` (`inhibit_zero`, novos contadores, `zone check`, `zone mem`, `completion`, `sd_notify`), `dnssec`/`dados` (zeragem explícita de buffers de chaves privadas, TSIG, `master.key` e `backup.key`).
- **Critério de saída:** mensagens DNSTAP (`AUTH_QUERY`/`AUTH_RESPONSE`) validadas por decodificador independente (ex.: `dnstap-ldns` ou parser padrão) respeitando `D-0038` e sem bloquear consultas sob destino travado; `metrics.inhibit_zero` e novos contadores verificados; `zone check`, `zone mem`, `completion` e `sd_notify` cobertos por testes automatizados.

## F18 — Grupos de registros reutilizáveis

- **Objetivo:** implementar `021`: entidade `RecordGroup` (`KindRecordGroup` e `KindGroupRRset`), vínculo N:N ordenado em zonas `primary` e views nomeadas (até 32 grupos), placeholder `{{zone}}`/`{{zone_fqdn}}`, composição com `override` padrão e `merge: true` por RRset (mais `override_groups: true` na zona), propagação reativa pré-compilada em memória (DNSSEC pré-assinado, serial SOA monotônico, IXFR e NOTIFY), `dry_run` de impacto, vínculo/desvínculo em massa (`materialize: true`), histórico/restauração e suporte completo em API, Web, MCP e CLI.
- **Specs:** 000, 004, 005, 006, 007, 008, 009, 011, 012, 016, 017, 021, D-0069.
- **Frentes:** `dados` (migração e itens `KindRecordGroup`/`KindGroupRRset`, compilação reativa em lote, histórico/restauração), `dns`/`dnssec` (composição de RRsets com `merge`/precedência/CNAME e re-assinatura em lote), `api`/`mcp`/`cli` (rotas `/record-groups*`, ferramentas MCP e `group` na CLI), `web` (telas de Grupos de registros e integração na tela de Zona).
- **Critério de saída:** editar `std-site-01` vinculado a 200 zonas propaga respostas e DNSSEC válido em todo o cluster P2P dentro da meta; `override`, `merge: true`, `override_groups: true`, `materialize: true` e isolamento de conflitos cross-zone (`D-0067`) verificados; `make check-full` e publicação `D-0058` concluídos (`0.15.0`).

## F19 — Multi-tenancy e permissões granulares por domínio, view e grupo

- **Objetivo:** implementar `022`: permissões granulares por domínio (`zone_admin` + capacidades `manage_dnssec`, `manage_views`, `manage_transfers`, `manage_tsig`, `manage_groups_binding`, `manage_generate`, `manage_options` + `record_rules`), permissões granulares por **view** dentro de um mesmo domínio (`views_mode: "explicit"` com `@default` e cada view nomeada, isolamento *fail-closed* sem vazamento de herança da view padrão e segregação `KindScopedPermission` para rolling upgrade seguro `D-0034`), permissões por **grupo de registros** (`KindGroupPermission`), entidade **Tenants** com cotas (`KindTenant`/`KindTenantMember`, `tenant_admin` sem criação de contas globais) e extensão de escopo de tokens/MCP.
- **Specs:** 000, 004, 007, 008, 009, 010, 011, 012, 017, 021, 022, D-0070.
- **Frentes:** `dados` (`KindScopedPermission`, `KindGroupPermission`, `KindTenant`, `KindTenantMember`, filtragem de histórico por view), `api`/`auth`/`mcp` (novo avaliador de autorização multi-tenant, rotas de permissões/tenants, `list_views` no MCP, auditoria e matriz de testes), `web` (matriz de permissões por zona/view/grupo em `UserPage`, tela `Tenants`, isolamento visual de views).
- **Critério de saída:** matriz completa multi-tenant aprovada na API, Web e MCP sem oráculos `404` nem vazamento cross-view/cross-tenant; teste de convivência P2P prova *fail-closed* de `KindScopedPermission` em nó da versão anterior; `make check-full` e publicação `D-0058` concluídos (`0.16.0`).

## F20 — Gestão completa de chaves privadas (Web, API e MCP)

- **Objetivo:** implementar `020`: gestão unificada em Web, API e MCP para chaves DNSSEC (inventário global, importação PEM/BIND, exportação cifrada `pkcs8_encrypted_pem` e texto claro `pkcs8_pem`/`bind_private`, rollover/ações no MCP), chaves TSIG (inventário global, importação de segredo, edição de escopo, rotação e exportação), certificados/chaves privadas TLS do servidor e conta ACME (upload PEM + geração de chave/CSR no servidor com hot-reload em HTTPS/DoH/DoT/DoQ/XoT/XoQ, renovação ACME e `keyChange` RFC 8555 §7.3.5) e chaves operacionais locais (`GET /keys/system`, gerador de segredos e `rotate-master-key`). Protegido por reautenticação na Web, capacidades opt-in `manage_keys` / `export_private_keys` em tokens, chave `mcp.key_management` (`lifecycle` padrão) e auditoria `security`.
- **Specs:** 000, 003, 004, 006, 007, 009, 010, 011, 012, 013, 016, 018, 020, D-0071.
- **Frentes:** `dnssec`/`dados` (parsers/exporters PEM/BIND PKCS#8 cifrado/claro, rotação atômica de `master.key`, limpeza `clear()`), `api`/`cert`/`auth`/`mcp` (gestor TLS gerenciado + CSR + hot-reload, ACME `keyChange`, rotas `/keys*`, ferramentas MCP com `mcp.key_management` e reauth/auditoria), `web` (seção **Keys** unificada com abas DNSSEC, TSIG, Server TLS & ACME e System Keys, diálogos de importação/exportação/CSR).
- **Critério de saída:** importação/exportação de chaves BIND/PEM, rotação TSIG, CSR→certificado TLS com hot-reload sem queda, `rotate-master-key` atômico, bloqueio de tokens sem `manage_keys`/`export_private_keys` e varredura de zero vazamento em logs aprovados; `make check-full` e publicação `D-0058` concluídos (`0.17.0`).

## F21 — Diretiva `$GENERATE` dinâmica direto ↔ reverso e DNSSEC *on-the-fly* RFC 4470

- **Objetivo:** implementar `023`: regras `$GENERATE` dinâmicas pré-compiladas em $O(1)$ sem popular a zona (sintaxe BIND completa `start-stop[/step]` + `${offset,width,base}` + `$$` e modo bloco CIDR IPv4/IPv6), vinculação automática bidirecional direto ↔ reverso (`linked_pair`) com validação de inversibilidade $O(1)$, precedência absoluta de registros explícitos sem duplicação (com `suppress_paired_override: true` padrão), importação/exportação BIND, suporte limitado em AXFR/IXFR e motor **DNSSEC *on-the-fly* com Minimally Covering NSEC (RFC 4470 — White Lies)** + cache LRU limitado + rate-limit de CPU/origem para zonas com síntese dinâmica (`$GENERATE` ou `Auto-PTR`) e DNSSEC ativo (`D-0072`).
- **Specs:** 000, 004, 005, 006, 007, 008, 009, 011, 012, 016, 017, 019, 023, D-0072.
- **Frentes:** `dns`/`dnssec`/`server` (parser/compilador `$GENERATE` e CIDR $O(1)$, pareamento reverso↔direto, precedência/overrides, RFC 4470 White Lies + assinador *on-the-fly* com cache LRU e limitador de taxa, import/export BIND e AXFR), `dados` (`KindGenerateRule` e índice pareado), `api`/`mcp`/`cli` (rotas `/zones/{zone}/generate*`, preview, ferramentas MCP e CLI), `web` (aba **Generate ($GENERATE)** com modo BIND/CIDR, live preview e simulador de override).
- **Critério de saída:** regras IPv4 e IPv6 `/64` vinculadas respondem `PTR` e `A`/`AAAA` em $O(1)$ sem popular a zona; override explícito vence sem duplicar e aciona `suppress_paired_override`; validadores independentes (Unbound/`delv`) aprovam DNSSEC RFC 4470 em respostas sintetizadas, `NXDOMAIN`, `NODATA`, ENT, curingas e rollovers; teste de *water torture* comprova proteção do limitador *on-the-fly*; `make check-full` e publicação `D-0058` concluídos (`0.18.0`).

## F22 — Navegação avançada: listagem completa (`All`), paginação, árvore de domínios e busca global

- **Objetivo:** implementar `024`: paginação numerada (`page`/`per_page` + `total_count`/`total_pages`) e modo `All` (`per_page=all` / `limit=all`, protegido por `api.max_all_items`, padrão 10.000) mantendo retrocompatibilidade com `cursor`/`limit`; visualização em **árvore de domínios** (*Domain Tree* *lazy* via `/api/v1/tree*`, WAI-ARIA `role="tree"`) integrando TLDs, domínios, views visíveis, hosts, registros próprios/herdados/`$GENERATE` e **Grupos de registros**; e **busca global cross-zone** (`/api/v1/search/records`, barra global `/` ou `Ctrl+K`, tela `/search` e MCP `search_records`) suportando FQDN exato, substring, wildcard (`*`, `?`) e regex linear RE2, levando diretamente ao domínio/view/registro (ou grupo/`$GENERATE`) com isolamento multi-tenant total.
- **Specs:** 000, 009, 010, 011, 012, 016, 017, 021, 022, 023, 024, D-0073.
- **Frentes:** `api`/`mcp` (paginação numerada + `All` + `total_count`, endpoints `/tree*` e `/search/records` com RE2 + cobertura de grupos/`$GENERATE`, ferramentas MCP `get_domain_tree` e `search_records`), `web` (seletor `25..1000/All`, virtualização de lista no modo `All`, controles de paginação, visão **Tree** acessível por teclado, barra de busca global + tela `/search` com navegação e destaque de linha).
- **Critério de saída:** 500 zonas exibidas de uma vez no modo `All` com fluidez; paginação configurável e árvore navegável por teclado (WCAG 2.2 AA, bundle ≤ 500 KB gzip); busca global FQDN/wildcard/regex RE2 sem ReDoS nem vazamentos cross-tenant validada em navegador e testes automatizados; `make check-full` e publicação `D-0058` concluídos (`0.19.0`).

## F23 — Certificados automáticos por zona/registro, suíte assimétrica completa e criptografia pós-quântica (PQC)

- **Objetivo:** implementar `025` e `specs/acme-providers/` (`D-0074`): suíte assimétrica completa clássica + PQC usando apenas Go `1.27.5` (`crypto/mldsa`, `crypto/mlkem`, `crypto/x509`) e `github.com/cloudflare/circl` já no `go.mod` (`D-0024`), cofre de chaves privadas identificadas e versionadas (`rotate_on_renew: false` padrão, `v1..vN`, amarração atômica certificado ↔ chave), emissão automática ACME (`dns-01`, `dns-account-01`, `dns-persist-01`, EAB `HS256`, ACME Profiles, ARI RFC 9773 best-effort, `keyChange`, `revokeCert` com fallback pela chave folha, contas ACME compartilhadas e JWS ML-DSA RFC 9964) para `[zone, *.zone]` + registros individuais marcados pelo editor (respeitando `record_rules` e view `@default`), upload manual de certificados (curtos ou 1+ ano), sonda prévia de `CAA` e delegação via **resolvedor interno iterativo próprio** (`internal/dns` + root hints, padrão) ou resolvedores configuráveis/disabled, eleição determinística (*rendezvous hashing*) + quórum configurável, histórico completo de chaves e certificados anteriores retido por `5y` (`90d`–`30y`, `retention.certificates`), controles de segurança configuráveis (`keys.require_reauth_for_download: false`, `keys.require_encrypted_export: false`, `keys.zone_cert_require_special_capability: false`, `keys.require_special_token_capability: true`, `mcp.zone_certificates_private_key: true`), protocolo P2P `v5` retrocompatível com `v4` (`D-0034`), CLI `udns-server cert pull` (one-shot e `--watch`), API, MCP, métricas Prometheus e Interface Web.
- **Specs:** 000, 003, 004, 007, 008, 009, 010, 011, 012, 013, 014, 016, 020, 022, 025, `acme-providers/`, D-0074.
- **Frentes:**
  - `dns`: verificador/resolvedor interno iterativo de delegação (`internal/dns` + root hints, estritamente interno sem recursão externa) e validação local de `CAA` (RFC 8659/8657);
  - `dados`: itens versionados `KindManagedKey`, `KindManagedKeyVersion`, `KindZoneCertificate`, `KindZoneCertificateVersion` e `KindZoneCertAccount` (`KindMinProtocolVersion = 5`), protocolo P2P `v5` retrocompatível com `v4`, `RRsetMeta.AutoCertificate`, cota `max_zone_certificates` em `KindTenant`, capacidades `manage_certificates`/`download_certificates` em `KindScopedPermission`, e rotina de retenção `retention.certificates` (`5y`, `90d`–`30y`) com proteção da versão oficial;
  - `api`: suíte assimétrica completa + PQC (`internal/cert`), cliente ACME estendido (multi-perfil, DNS-01/dns-account-01/dns-persist-01, EAB `HS256`, JWS ML-DSA RFC 9964, ACME Profiles, ARI RFC 9773, `ca_bundle_file`, robustez inter-provedores), coordenador cluster (eleição + quórum + limpeza TXT garantida), controles configuráveis `keys.*`/`zone_certificates.*`/`retention.certificates`/`mcp.zone_certificates_private_key`, rotas `/zones/{zone}/certificate*`, `/zones/{zone}/certificates*`, `/zones/{zone}/keys*`, `/keys/managed`, `/keys/zone-certificates`, `ETag`/`304`, `SHA256SUMS`, ferramentas MCP, métricas Prometheus, CLI `cert pull`/`status`/`renew` e `openapi.yaml`;
  - `web`: checkbox em `NewZonePage`, toggle de certificado dedicado em `RecordsPage` (self-service por editor), aba **Certificate** na zona (status, hashes, downloads sem senha por padrão, reauth condicional à config, histórico 5 anos, upload manual, snippets `curl`/`cert pull`) e abas **Zone Certificates** + **Managed Keys** no painel **Keys**;
  - `revisor`: suíte E2E dedicada (emissor ACME de teste com DNS-01/EAB/ARI/PQC, cluster 3 nós com eleição/quórum/replicação P2P `v5` e rolling upgrade `v4 ↔ v5`, `cert pull`, matriz multi-tenant `record_rules`/`download_zone_certificates`, retenção simulada `90d`/`5y`/`30y`, auditoria de zero vazamento em logs), `make check-full`, auditoria independente e publicação completa `D-0058`.
- **Critério de saída:** todos os critérios de aceite de [025](025-certificados-automaticos-e-chaves-pqc.md) validados por testes automatizados, E2E e revisão independente; zero nova dependência externa (`D-0024`); hot path DNS e limite de 256 MB RAM preservados; `make check-full` (incluindo Chrome real e rolling upgrade `v0.19.x ↔ v0.20.0`) e publicação completa `D-0058` concluídos (`0.20.0`).
