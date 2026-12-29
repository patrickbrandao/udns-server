# D-0069 — Grupos de registros reutilizáveis

Status: aceita
Data: 2026-12-28

## Contexto

O recurso de `template` da F11 (`D-0057`) exige criar uma zona DNS completa como modelo e limita cada domínio a herdar de apenas um template. Instalações com dezenas ou centenas de domínios precisam compor perfis modulares (ex.: `std-site-01` + `mail-m365` + `spf-shared`) e propagar alterações em lote a partir de um único ponto, sem duplicar registros no banco de cada zona.

## Decisão

Introduzir **Grupos de registros (*Record Groups*)** como entidade de primeira classe (`KindRecordGroup` e `KindGroupRRset`), sincronizada via P2P e vinculável em ordem de prioridade (N:N, até 32 grupos por zona ou view) a zonas `primary` e views nomeadas. A precedência padrão é sobrescrita (`zona > grupo 1 > grupo 2 > template`), com suporte explícito à flag `merge: true` por RRset do grupo para combinar valores compatíveis (como `TXT`, `CAA`, `MX`, `A`, `AAAA`) sem sobrescrita destrutiva.

## Motivo

Permite gerenciar centenas de domínios a partir de perfis reutilizáveis com edição atômica única, propagação reativa pré-compilada em memória (zero overhead no hot path DNS e compatível com DNSSEC pré-assinado) e composição flexível de registros multi-valor quando necessário.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Sobrescrita rígida sem opção de `merge`: impediria combinar registros `TXT` (SPF, DMARC, verificações) ou `CAA` de múltiplos grupos no mesmo domínio.
- Mesclagem implícita automática sem controle por RRset: geraria surpresas ao combinar grupos de hospedagem distintos no mesmo nome.
- Copiar os registros do grupo para o banco de cada zona vinculada: multiplicaria o volume de SQLite, lotes P2P e conflitos HLC.

## Consequências

- Cria a spec `021-grupos-de-registros.md` (fase F18, versão `0.15.0`).
- Atualiza `000`, `004`, `007`, `009`, `011`, `012`, `016` e `PLAN.md`.
- Mantém `template` (F11) retrocompatível com precedência abaixo de `record_groups`.
