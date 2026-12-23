# D-0054 — Todos os tipos de registro de RFCs ativas, DNAME, ZONEMD e EDE

Status: aceita
Data: 2026-12-23
Substitui: D-0045

## Contexto

Com o MVP e as fases F6–F7 concluídos (`v0.3.12`), o usuário pediu explicitamente a ampliação do protocolo para suportar todos os tipos de registros DNS de todas as RFCs vigentes, além dos recursos do Capítulo 8 do relatório técnico de referência (`DNAME`, `ZONEMD`, `EDE`, shuffle de `A`/`AAAA`/`NS` e truncamento TSIG conforme RFC 8945 §5.3). Em `D-0004` (aceita), novas RFCs entram por pedido explícito do usuário e alteram a spec correspondente.

## Decisão

Expandir a lista de RFCs e tipos editáveis em `005-protocolo-dns.md`: suportar todos os tipos de registro padronizados por RFCs ativas (leitura e escrita em texto e binário) mais tipos arbitrários `TYPEnnn` (RFC 3597) editáveis, com semântica ativa para `DNAME` (RFC 6672), geração de `ZONEMD` (RFC 8976) e Extended DNS Errors `EDE` (RFC 8914), recusando apenas tipos declarados obsoletos por RFC (`MD`, `MF`, `MB`, `MG`, `MR`, `NULL`, `WKS`, `X25`, `ISDN`, `RT`, `NSAP`, `NSAP-PTR`, `SIG`, `KEY`, `PX`, `GPOS`, `NXT`, `EID`, `NIMLOC`, `ATMA`, `A6`, `SINK`, `SPF`, `UINFO`, `UID`, `GID`, `UNSPEC`, `MAILB`, `MAILA`) e tipos reservados/meta (`OPT`, `TSIG`, `IXFR`, `AXFR`, `ANY`, `TKEY`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `NSEC3PARAM` permanecem não-editáveis).

## Motivo

Permite hospedar e migrar qualquer zona pública ou reversa real sem perda de tipos padronizados, mantendo a validação estrita do protocolo próprio (`D-0024`) sem carregar tipos obsoletos.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Aceitar tipos declarados obsoletos por RFC: rejeitado pelo usuário em entrevista (2026-12-23).
- Suportar RRtypes apenas como dados passivos sem semântica ativa de `DNAME` e `ZONEMD`: rejeitado pelo usuário em entrevista (2026-12-23).

## Consequências

- `D-0045` fica substituída por esta decisão; `D-0004` passa a incluir as RFCs dos novos tipos, `DNAME` (RFC 6672), `ZONEMD` (RFC 8976) e `EDE` (RFC 8914).
- `005-protocolo-dns.md` e `006-dnssec.md` são atualizadas para refletir os novos tipos, `DNAME` (incluindo interação com DNSSEC) e `ZONEMD`.
