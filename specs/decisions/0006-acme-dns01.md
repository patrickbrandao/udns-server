# D-0006 — ACME DNS-01 por API e por DNS UPDATE

Status: aceita
Data: 2026-12-11

## Contexto

Clientes ACME precisam gravar um registro TXT temporário na zona.

## Decisão

O MVP aceita os dois caminhos: API com token restrito a `_acme-challenge` e DNS UPDATE (RFC 2136) autenticado com TSIG (RFC 8945).

## Motivo

O DNS UPDATE já é aceito por muitos clientes ACME, e a API já existe no MVP.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só API: cada cliente precisaria de um plugin próprio.
- RFC 2136 depois do MVP: limitaria os clientes compatíveis na primeira versão.
- O servidor emitir certificados dos domínios hospedados: recurso bem maior, além do DNS.

## Consequências

- TSIG e DNS UPDATE entram no protocolo DNS próprio.
- O certificado do próprio servidor é outro assunto: ver D-0029.
