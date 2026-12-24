# D-0061 — Transportes QUIC nativos: DoH sobre HTTP/3 e DoQ

Status: aceita
Data: 2026-12-24

## Contexto

Em `D-0003`, `000` e `018`, DNS sobre QUIC (DoQ, RFC 9250) e DoH sobre HTTP/3 (RFC 8484 + RFC 9114) estavam fora de escopo. Em entrevista de revisão de RFCs (2026-12-24), o usuário reabriu explicitamente esse limite para suportar transportes modernos sobre QUIC diretamente no binário do `udns-server`, viabilizando também XoQ (`D-0062`).

## Decisão

Implementar nativamente no binário do `udns-server`:
1. **DoH sobre HTTP/3** (RFC 8484 + RFC 9114) no endpoint `/dns-query`, escutando em UDP na mesma porta configurada para HTTPS (padrão `443` no host / `2443` no contêiner) com anúncio `Alt-Svc`.
2. **DNS sobre QUIC — DoQ** (RFC 9250), escutando em UDP na porta de DNS criptografado (padrão `853` no host / `2853` no contêiner, ALPN `doq`), com uma consulta por stream bidirecional e suporte compartilhado para XoQ (`D-0062`).

Autorizar o módulo Go `github.com/quic-go/quic-go` exclusivamente como camada de transporte QUIC e HTTP/3, mantendo `D-0024` intacta (todo o protocolo DNS permanece implementado neste projeto).

## Motivo

Completa a matriz de transportes DNS criptografados padronizados (DoT, DoH H1/H2/H3, DoQ e base para XoQ) sem depender de proxy externo obrigatório, aproveitando o mesmo certificado TLS gerenciado por arquivo ou ACME (`003`).

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter DoQ e DoH-H3 fora de escopo e delegar HTTP/3 apenas a proxy reverso: não atende ao objetivo de suporte nativo completo definido pelo usuário.
- Implementar apenas DoH-H3 ou apenas DoQ: com a inclusão da pilha QUIC, ambos compartilham a mesma base técnica.

## Consequências

- `D-0003`, `specs/000-visao-geral.md`, `specs/001-arquitetura.md`, `specs/003-infraestrutura-e-operacao.md`, `specs/005-protocolo-dns.md`, `specs/014-logs-e-metricas.md`, `specs/016-configuracao-e-cli.md` e `specs/018-dot-e-doh.md` são atualizadas.
- O módulo `github.com/quic-go/quic-go` entra na lista de dependências externas explicitamente autorizadas (`001`), mantendo `CGO_ENABLED=0` e binário estático único.
- Os transportes `doq` e `doh-h3` entram nos logs de consulta e métricas Prometheus (`014`).
- A entrega entra na fase **F14** (`0.10.0`), servindo de base para XoQ na **F15**.
