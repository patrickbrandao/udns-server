---
id: "223"
status: em-andamento
responsavel: agy/api-223
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["222"]
arquivos:
  - cmd/udns-server/parts_test.go
---

# Auditoria Pós-F7 (`api`): evitar colisão de porta com `UDNS_METRICS_LISTEN` em `TestServeOpenFailures`

## Contexto

Durante o `pre-push` em contêiner Linux, `TestServeOpenFailures/TCP_port_in_use` (`cmd/udns-server/parts_test.go:868`) falhou com:

```
stderr "udns-server serve: invalid configuration: UDNS_DNS_LISTEN, UDNS_METRICS_LISTEN: dns.listen, metrics.listen: both services use the same TCP port on overlapping addresses\n"
```

A causa raiz é que `newTestEnv` escolhe `UDNS_METRICS_LISTEN` com `freePort(t)` (que abre e fecha imediatamente uma porta efêmera em `127.0.0.1`), e logo em seguida `take(t, "tcp")` (e potencialmente `take(t, "udp")`) abre `127.0.0.1:0` podendo receber do kernel Linux exatamente a mesma porta recém-fechada de `UDNS_METRICS_LISTEN` (disparando a validação de sobreposição `dns.listen` vs `metrics.listen` em `config.Load`).

## O que fazer

1. Em `cmd/udns-server/parts_test.go` (`TestServeOpenFailures`):
   - Fazer `take(t, network, avoid)` receber `avoid := e.vars["UDNS_METRICS_LISTEN"]` (ou extrair a porta de `UDNS_METRICS_LISTEN`) e rejeitar qualquer socket/listener cuja porta coincida com `avoid` (tanto para `"udp"` quanto para `"tcp"`, mantendo rejeitados abertos durante o laço e fechando-os em `defer`), eliminando 100% a possibilidade de colisão com `UDNS_METRICS_LISTEN`.
2. Comprovar com:
   - `go test -race -count=20 -run '^TestServeOpenFailures$' ./cmd/udns-server/` (macOS e Linux Docker)
   - `make check` completo aprovado.

## Critérios de aceite

- [ ] `take` em `TestServeOpenFailures` nunca retorna a mesma porta de `UDNS_METRICS_LISTEN` (em UDP nem em TCP).
- [ ] `TestServeOpenFailures` passa `20/20` com `-race` e `make check` completo aprovado.
- [ ] Tarefa removida no commit da entrega e Definition of Done (`specs/002`) atendida.
