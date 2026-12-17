---
id: "195"
status: em-andamento
responsavel: agy/revisor-195
reservada-em: 2026-12-17
papel: revisor
fase: F5
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["191", "192"]
arquivos:
  - test/containers/examples_test.go
  - test/containers/examples_unit_test.go
  - test/mvp/scale.go
  - test/mvp/security.go
  - test/mvp/rolling.go
  - test/mvp/mvp_test.go
  - scripts/check-mvp.sh
  - test/sync/sync_test.go
  - test/sync/scenarios.go
---

# Fechar achados das revisões 191/192 e estabilizar `TestWireSecurityAndVersionCompatAgainstInProcessEngine`

## O que fazer

1. **Fechar os 3 achados médios e 2 baixos da revisão 192 (`test/containers/examples_test.go`, `examples_unit_test.go`):**
   - **[Médio 1]** Exigir `ulimits.msgqueue` zerado (presente com `0` ou `{}`) e `tmpfs` contendo obrigatoriamente `/dev/mqueue` com `ro,noexec,nosuid,nodev` no serviço `udns` de todos os exemplos Compose (`D-0053`, `specs/003:70`).
   - **[Médio 2]** Exigir que a imagem do serviço `udns` nos exemplos Compose seja `ghcr.io/patrickbrandao/udns-server:...` (`specs/003:63`).
   - **[Médio 3]** Em `host-network`, exigir que `UDNS_METRICS_LISTEN` esteja vinculado exclusivamente a loopback (`127.0.0.1:2055` ou `[::1]:2055`, nunca `:2055` nem `0.0.0.0:2055`, `specs/003:28`).
   - **[Baixo 4]** Em `unknownUDNSVars`, cobrir também a mensagem plural `"variables whose names start with UDNS_"`.
   - **[Baixo 5]** Usar `math.Round(cpus * 1e9)` em vez de truncamento `int64(cpus * 1e9)`.
   - Adicionar testes unitários em `examples_unit_test.go` matando todas as 3 mutações médias da revisão 192.

2. **Fechar os 4 achados baixos da revisão 191 (`scripts/check-mvp.sh`, `test/mvp/`):**
   - Usar `-ready-file` em `rolling-client` (`scripts/check-mvp.sh:338-347` e `test/mvp/rolling.go`) em vez de `sleep 1` fixo antes de parar `ru1`.
   - Em `check_container_alive` (`scripts/check-mvp.sh:136-151`), verificar `if [ "$state" != "true false" ]` **antes** de executar `docker exec "$cname" /mvp proc-mem`, garantindo diagnóstico completo em caso de OOM.
   - Em `test/mvp/scale.go`, exigir `srv.count > 0` para cada um dos 5 nós em `simul-5` (não ignorar nó com `count == 0`).
   - Em `test/mvp/security.go`, não isentar `GET /./mcp` / `GET /x/../mcp` da verificação de não retornar `200`, e validar o piso de `500 ms` também no ramo de erro de `conn.Write` em `checkSlowDripTimeout`.

3. **Estabilizar `test/sync/sync_test.go:362` (`TestWireSecurityAndVersionCompatAgainstInProcessEngine`):**
   - Inspecionar `runVersionCompatScenario` (em `test/sync/`) que falhou 2× sob carga Linux `-race` com `GET /status warnings [] missing incompatible_version`: aguardar com polling (`waitFor`) o registro do aviso `incompatible_version` em `GET /status` após a tentativa de handshake incompatível (em vez de ler imediatamente uma única vez antes de a goroutine inbound gravar o aviso).
   - Provar rodando `go test -race -count=20 -run '^TestWireSecurityAndVersionCompatAgainstInProcessEngine$' ./test/sync`.

## Critérios de aceite

- [ ] Todos os 3 achados médios e 2 baixos da revisão 192 fechados com testes unitários e `make containers` verde.
- [ ] Todos os 4 achados baixos da revisão 191 fechados e `make mvp` verde.
- [ ] `TestWireSecurityAndVersionCompatAgainstInProcessEngine` passa 20/20 sob `-race`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
