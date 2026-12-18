---
id: "220"
status: em-andamento
responsavel: agy/dns-220
reservada-em: 2026-12-18
papel: dns
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/server/listen_test.go
---

# Auditoria Pós-F7 (Rodada 2 — `dns`): eliminar flake UDP/TCP em `TestListenErrors` (`internal/server/listen_test.go:1413`)

## Contexto

Achado Baixo `2C #2a` da Rodada 2 da Auditoria Pós-F7 (`D-0052`) — também observado na prática durante `make check` paralelo em macOS (`listen_test.go:1418: listen udp4 127.0.0.1:<port>: bind: address already in use`).

## O que fazer

1. Em `internal/server/listen_test.go:1412-1420` (`TestListenErrors`):
   - Ao escolher uma porta ocupada apenas em TCP (`tcp4` em `127.0.0.1:0`) para testar o rollback do socket UDP quando `openTCP` falha, verificar que o mesmo número de porta está livre em `udp4` (tentando em laço com fechamento imediato do socket UDP de sondagem mantendo apenas o listener TCP aberto, até encontrar um par livre ou falhar claramente após N tentativas).
   - Garantir que o teste continue provando que `Listen` retorna `syscall.EADDRINUSE` contendo `"tcp"` e fecha o socket UDP sem vazar (repetindo `for range 2`).
2. Comprovar rodando `go test -race -count=20 -run '^TestListenErrors$' ./internal/server/` e `make check` completo.

## Critérios de aceite

- [ ] `TestListenErrors` garante porta UDP livre ao testar colisão exclusiva de TCP e passa `20/20` com `-race`.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
