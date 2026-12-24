# D-0055 — Importação e exportação universal de zonas

Status: aceita
Data: 2026-12-23

## Contexto

Em `D-0003`, a importação de zonas foi adiada para depois do MVP. Concluído o MVP (`0.1.0`) e as fases F6–F7 (`0.3.12`), o usuário pediu capacidade de importar zonas de qualquer software (BIND, NSD, Technitium, PowerDNS, etc.) e serviço em nuvem (AWS Route 53, Cloudflare, Google Cloud DNS, Azure DNS, etc.), sem reabrir as decisões travadas do núcleo autoritativo (sem recursor, sem health-check, sem ECS/ASN/cidade, sem KSK+ZSK, sem cliente AXFR).

## Decisão

Implementar importação e exportação universal de zonas na API, CLI, MCP e interface web: suporte a BIND Zone File (RFC 1035, com `$ORIGIN`, `$TTL` e metadados de comentários como `disabled` e `comment`, recusando `$INCLUDE` por segurança) e formatos JSON nativos (AWS Route 53, Cloudflare, Google Cloud DNS, Azure DNS e Technitium), com detecção automática de formato, modo `dry_run` e relatório estruturado de avisos/conversões para recursos proprietários incompatíveis com o núcleo travado (ex.: `ALIAS`/`ANAME` externo, failover por health-check, proxy CDN, `SPF` convertido ou recusado).

## Motivo

Atende à migração de praticamente qualquer provedor de DNS preservando o máximo de recursos compatíveis e dando transparência total sobre qualquer item proprietário que não exista em um servidor puramente autoritativo.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Cliente AXFR pontual para importação direta: não selecionado na entrevista (2026-12-23).
- Reabrir `D-0003`/`000`/`017`/`D-0014` para emular recursor, `ANAME` externo, failover por health-check, ECS ou KSK+ZSK: rejeitado pelo usuário na entrevista (2026-12-23).
- Suportar apenas BIND Zone File sem parsers JSON nativos de nuvem: preterido na entrevista (2026-12-23).

## Consequências

- `000-visao-geral.md`, `009-api-http.md`, `011-interface-web.md`, `012-mcp.md` e `016-configuracao-e-cli.md` incorporam importação/exportação universal na fase F10.
- `D-0003` permanece preservada quanto ao núcleo autoritativo puro (sem recursor e sem failover por health-check). *(Nota 2026-12-24: ECS e cliente/servidor de transferência AXFR/IXFR foram explicitamente reabertos pelo usuário em `D-0060` e `D-0062`.)*
