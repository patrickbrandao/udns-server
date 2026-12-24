# D-0059 — Algoritmos DNSSEC estendidos e formalização de rollover CSK

Status: aceita
Data: 2026-12-24
Substitui: D-0015

## Contexto

Em `D-0015` (decisão provisória), o servidor assinava apenas com ECDSA P-256 (algoritmo 13) e DS SHA-256. Em entrevista de revisão de RFCs (2026-12-24), o usuário decidiu suportar os principais algoritmos padronizados por RFCs ativas (RSA, ECDSA e EdDSA) e formalizar a temporização de rollover conforme RFC 6781 e RFC 7583, preservando o modelo de chave única por zona (CSK, `D-0014`) e descartando a revogação de trust anchor via RFC 5011.

## Decisão

Suportar assinatura DNSSEC com os algoritmos:
- **13 (`ECDSAP256SHA256`, RFC 6605)** — padrão;
- **14 (`ECDSAP384SHA384`, RFC 6605)**;
- **15 (`ED25519`, RFC 8080)**;
- **16 (`ED448`, RFC 8080)** — autorizando o módulo Go `github.com/cloudflare/circl` exclusivamente para primitivas Ed448 em `internal/dnssec`;
- **8 (`RSASHA256`, RFC 5702)** — tamanho mínimo 2048 bits (suportando 2048, 3072 e 4096);
- **10 (`RSASHA512`, RFC 5702)** — tamanho mínimo 2048 bits (suportando 2048, 3072 e 4096).

Gerar registros DS em **SHA-256 (tipo 2, RFC 4509)** e **SHA-384 (tipo 4, RFC 6605)**. Preservar `D-0014` (chave única CSK com troca manual guiada), formalizando as janelas de temporização da **RFC 6781 / RFC 7583** (incluindo *Algorithm Rollover* conservador da RFC 6781 §4.1.4) na [006](../006-dnssec.md). Descartar explicitamente **RFC 5011** (Revogação KSK) e algoritmos obsoletos pela **RFC 8624** (`RSAMD5`, `RSASHA1`, `RSASHA1-NSEC3-SHA1`).

## Motivo

Maximiza interoperabilidade com registradores e políticas criptográficas diversas (inclusive Ed25519/Ed448 e RSA para registradores legados) sem introduzir a complexidade multi-master de KSK+ZSK automático nem a semântica inaplicável da RFC 5011 em zonas delegadas por DS.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter apenas ECDSA P-256 sem outros algoritmos: insuficiente para o objetivo de cobertura RFC definida pelo usuário.
- Excluir Ed448 ou RSASHA512 para evitar dependência externa: o usuário aprovou explicitamente a inclusão de Ed448 (com dependência cripto externa autorizada) e RSASHA512.
- Reabrir `D-0014` para KSK+ZSK automático ou implementar revogação RFC 5011: rejeitado pelo usuário; CSK com timing formal RFC 6781/7583 atende ao modelo multi-master com menor risco operacional.
- Suportar algoritmos depreciados/obsoletos (`RSAMD5`, `RSASHA1`, `RSASHA1-NSEC3-SHA1`): vedados pela RFC 8624.

## Consequências

- `specs/006-dnssec.md` e `specs/001-arquitetura.md` passam a autorizar os algoritmos `8`, `10`, `13`, `14`, `15` e `16` e o módulo `github.com/cloudflare/circl`.
- A troca de chave suporta tanto rollover de mesmo algoritmo quanto *Algorithm Rollover* conservador (dupla assinatura completa antes de publicar o novo `DNSKEY`), com janelas formalizadas pela RFC 7583.
- O protocolo DNS segue 100% próprio (`D-0024`); a dependência externa limita-se à criptografia Ed448.
- A entrega entra na fase **F12** (`0.8.0`).
