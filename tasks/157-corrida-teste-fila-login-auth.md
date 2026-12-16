---
id: "157"
status: em-andamento
responsavel: agy/api-157
reservada-em: 2026-12-16
papel: api
fase: F2
spec: specs/010-contas-e-acesso.md
depende-de: []
arquivos:
  - internal/auth/lost_test.go
---

# Corrigir corrida/deadlock em `TestQueueHasPlaceForOthers`

## O que fazer

Durante a entrega da tarefa 155, `TestQueueHasPlaceForOthers` (`internal/auth/lost_test.go:389-396`) sofreu timeout de 30 minutos em `darwin`:

```go
	entered := make(chan error, 1)
	go func() {
		entered <- second(x.Login(ctx, "admin", secret(testPassword), netip.MustParseAddr("192.0.2.77")))
	}()
	waiting := x.gate.used.Load()
	for x.gate.used.Load() == waiting && len(entered) == 0 {
		time.Sleep(time.Millisecond)
	}
```

Como `waiting := x.gate.used.Load()` é lido **depois** de lançar a goroutine de `admin`, se a goroutine já tiver entrado na fila (`x.gate.used`) antes da leitura de `waiting`, o laço `for x.gate.used.Load() == waiting && len(entered) == 0` trava indefinidamente esperando `hold` ser fechado (que só ocorre na linha seguinte).

1. Corrigir a corrida em `TestQueueHasPlaceForOthers` (lendo `waiting := x.gate.used.Load()` antes de lançar a goroutine — ou sincronizando de forma determinística equivalente — sem enfraquecer o que o teste garante).
2. Inspecionar os demais testes de concorrência em `internal/auth/lost_test.go` em busca do mesmo padrão de corrida (leitura de contador compartilhado após `go func()`), corrigindo apenas o que tiver o mesmo risco real.
3. Provar estabilidade rodando `go test -race -count=50 ./internal/auth -run 'TestQueueHasPlaceForOthers'` (e também `-cpu=1,2,4,8`) e verificar por mutação que o teste continua falhando se a cota por conta na fila (`accountRunning`) for removida/quebrada.

## Critérios de aceite

- [ ] `TestQueueHasPlaceForOthers` não trava mesmo quando a goroutine do `admin` entra na fila antes do laço de espera.
- [ ] `go test -race -count=50 -cpu=1,2,4,8 ./internal/auth -run 'TestQueueHasPlaceForOthers'` passa 100%.
- [ ] Mutação relevante na fila por conta continua falhando o teste.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
