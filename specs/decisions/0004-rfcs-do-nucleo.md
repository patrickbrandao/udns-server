# D-0004 — Compromisso com o núcleo de RFCs

Status: aceita
Data: 2026-12-11

## Contexto

O pedido inicial, "todas as RFCs de DNS autoritativo", não era verificável.

## Decisão

O projeto se compromete com o protocolo base, EDNS(0), DNSSEC, DoT e DoH, mais TSIG e DNS UPDATE, exigidos pelo ACME (D-0006). A lista exata está em `005-protocolo-dns.md`, `006-dnssec.md`, `013-acme-e-dns-update.md` e `018-dot-e-doh.md`.

## Motivo

Uma lista fechada pode ser testada.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Cobrir todas as RFCs vigentes na 1.0: adiaria muito o primeiro lançamento.
- Matriz progressiva até a cobertura completa: o compromisso é só com o núcleo.

## Consequências

- Uma RFC nova entra por pedido do usuário e altera a spec correspondente.
