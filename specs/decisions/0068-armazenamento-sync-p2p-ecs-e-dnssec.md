# D-0068 — Armazenamento de metadados por RRset, streaming P2P cifrado, ECS RFC 7871 e DNSSEC (Secondary e Algorithm Rollover)

Status: aceita
Data: 2026-12-26

## Contexto

Durante a Rodada 1 de auditoria (`RODADA-20261225-2145`), foram corrigidas cinco falhas estruturais envolvendo protocolo ECS, granularidade de replicação (`D-0008`), snapshots P2P acima de 128 MiB em contêineres de 256 MB, zonas Secondary assinadas com DNSSEC e coordenação de *Algorithm Rollover* no grupo P2P. As escolhas técnicas foram aplicadas como propostas autônomas (`DEC-P04`, `DEC-P05`, `DEC-P06`, `DEC-P07` e `DEC-P08`, registradas em `tasks/PENDENCIAS.md` `P-11`) respeitando rigorosamente `D-0008`, `D-0034`, `D-0035`, `D-0060` e `D-0064`, e foram aprovadas integralmente pelo usuário em 2026-12-26.

## Decisão

Ficam formalizadas as seguintes decisões de protocolo, armazenamento, sincronização P2P e DNSSEC:

1. **Teto de casamento ECS `<= maxPriv` conforme RFC 7871 §7.3.1 (`DEC-P04`, tarefa `032`):** em views públicas com ECS habilitado (`D-0060`), o casamento de prefixos CIDR e GeoIP MMDB usa o teto `maxPriv` (`/24` IPv4, `/56` IPv6) em vez de `effLen`, emitindo `SCOPE = prefixLen` na view pública correta quando `SOURCE < prefixLen <= maxPriv` (eliminando envenenamento de cache sem jamais casar views mais específicas que `/24` ou `/56`).
2. **`RRsetMeta` na unidade `KindRRset` — migração `0008` (`DEC-P05`, tarefa `035`):** os metadados por conjunto (`disabled`, `comment`, `expires_at`, `auto_hints`, `weights`) residem na unidade `KindRRset` (`rrset.meta`, `dropped_rrset.meta`, `reserve.meta`, `change.meta`/`previous_meta` via `0008_rrset_meta.sql`) e não no item único `KindZone` (`D-0008`). O formato wire transporta o campo aditivo opcional `"meta"` em `wireRRset`, preservando campos futuros desconhecidos e mantendo fallback retrocompatível (com sentinela `"{}"` ao limpar sobre `ZoneData.RRsetMeta` legado) para nós da versão minor anterior (`D-0034`).
3. **Spool P2P cifrado em disco (`4 GiB`) e aviso `snapshot_failed` (`DEC-P06`, tarefa `038`):** envio e recepção de cópias completas P2P (`snapshot`) operam em streaming O(1 chunk) usando arquivo temporário `0600` em `data_dir/tmp/` cifrado bloco a bloco com chave efêmera AES-256-GCM mantida apenas em RAM (zerada e removida imediatamente, cumprindo `D-0035` e `D-0064`). O teto P2P em disco é `4 GiB` / `65.536` chunks (independente do teto de `128 MiB` de backups em `specs/015-backup.md`), mantendo `msgTypeSnapshot` compatível com `D-0034` e expondo o código de aviso operacional `"snapshot_failed"` em `/status`, `/servers` e MCP.
4. **Zonas Secondary DNSSEC com `covered_type` e `*dnssec.PresignedZone` — migração `0009` (`DEC-P07`, tarefa `033`):** a migração `0009_secondary_rrsig.sql` estende a chave primária local de `local_secondary_rrset` para `(zone, owner, rrtype, covered_type)` preservando múltiplos `RRSIG`s com TTLs distintos por tipo coberto. Em memória, `RRSIG`, `NSEC` e `NSEC3` são separados da árvore `dns.Zone` no índice imutável `*dnssec.PresignedZone` (aderente à RFC 5155 §7.2.8 e Opt-Out, zero overhead em zonas não assinadas), com limite de proteção de CPU `MaxPresignedNSEC3Iterations = 150` (RFC 9276 §3.2).
5. **Coordenação P2P de `DNSKEY` publicado no *Algorithm Rollover* (`DEC-P08`, tarefa `036`):** a mensagem `have` ganha o campo aditivo opcional `published *[]servedKey` (`D-0034`), distinguindo chaves efetivamente publicadas no RRset `DNSKEY` servido da mera pré-assinatura (`served`). As transições 2→3 e 4→5 de *Algorithm Rollover* (RFC 6781 §4.1.4 / RFC 4035 §2.2) ficam retidas com aviso operacional (`incompatible_version` / `PeerPublishedUnsupported`) enquanto algum par ativo rodar versão minor anterior que omita `published`.

## Motivo

Resolve envenenamento de cache ECS, *lost updates* e teto de 511 KiB de metadados, travamento de ingresso P2P acima de 128 MiB em 256 MB de RAM, respostas inválidas em zonas Secondary assinadas e estado `BOGUS` durante *Algorithm Rollover* em cluster — tudo com compatibilidade estrita de versões vizinhas (`D-0034`) e sem adicionar dependências externas (`D-0024`).

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter teto `prefixLen <= effLen` em ECS (subcaso legado da tarefa `015`): gera envenenamento ativo de cache RFC 7871 §7.3.1 ao emitir `SCOPE > SOURCE` sobre a resposta da view errada.
- Manter `RRsetMeta` dentro do JSON de `KindZone`: viola `D-0008`, causa *lost updates* concorrentes, metadados fantasmas, mutação indevida de `Zone.version`, off-by-one em 1000 itens e teto de 511 KiB.
- Manter snapshots P2P limitados a 128 MiB em RAM ou gravar staging em texto plano em disco: impede ingresso de nós com histórico > 128 MiB em 256 MB ou viola `D-0035`.
- Armazenar `RRSIG`/`NSEC`/`NSEC3` dentro de `dns.Zone` sem `covered_type` ou aceitar `NSEC3` com iterações ilimitadas em Secondary: viola RFC 5155 §7.2.8, colapsa TTLs de `RRSIG` e abre amplificação de CPU.
- Avançar transições 2→3 e 4→5 de *Algorithm Rollover* sem confirmação de `published` dos pares (ou quebrar compatibilidade wire com a minor anterior): produz `BOGUS` em validadores ou viola `D-0034`.

## Consequências

- As migrações `0008_rrset_meta.sql` e `0009_secondary_rrsig.sql` e as extensões aditivas de protocolo (`wireRRset.meta`, `msgHave.published`) integram permanentemente as especificações `004`, `006`, `007`, `008`, `017` e `019`.
- Clusters heterogêneos (minor atual + minor anterior) sincronizam normalmente, mas pausam com segurança transições de *Algorithm Rollover* dependentes de `published` até todos os nós estarem atualizados.
- Encerra definitivamente os itens `P-11` e `P-12` de `tasks/PENDENCIAS.md`.
