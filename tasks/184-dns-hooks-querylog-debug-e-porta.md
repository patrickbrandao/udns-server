---
id: "184"
status: em-andamento
responsavel: agy/dns-184
reservada-em: 2026-12-17
papel: dns
fase: F4
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos:
  - internal/server/
---

# Adicionar `Query.Port` e hooks leves de `query-log` e `debug` em `internal/server/`

## O que fazer

Preparar `internal/server/` para a integração da F4 (`cmd/udns-server`, tarefa 179) mantendo a propriedade estrita de pastas de `specs/002` e custo mínimo no caminho quente de consultas DNS (`specs/014` RNF-01):

1. **Porta de origem em `Query` (`internal/server/respond.go`, `listen.go`):**
   - Adicionar `Port uint16` em `Query` (`tasks/ESTADO.md:101`, `specs/014:49`) preenchido pelos listeners UDP e TCP a partir da porta remota da conexão/datagrama.
2. **Hooks leves de `query-log` e `debug` DNS (`internal/server/respond.go`):**
   - Adicionar em `ResponderOptions` callbacks/observadores opcionais (ex.: `QueryLog func(QueryLogEvent)` / `ShouldLogQuery func(zone string) bool` e `DebugEnabled func() bool` + `OnDebug func(DebugEvent)`, ou interface limpa `QueryObserver` com fast-path atômico / `nil` check):
     - Quando **desligado** (ou `nil`), custo zero (nenhuma alocação nem parsing extra no caminho quente!).
     - Quando `query-log` estiver ativo (globalmente ou para a zona que respondeu), emitir `QueryLogEvent` com **todos os campos de `specs/014:49`**: `Source` (`netip.Addr`), `Port` (`uint16`), `Transport` (`udp`/`tcp`), `Zone` (string ou vazio), `Name` (nome consultado), `Type` (`dns.Type`), `RCode` (`dns.RCode`), `Size` (bytes da resposta), `Duration` (`time.Duration`) e `View` (string, vazio até F6).
     - Quando `debug` estiver ativo, emitir evento de debug com resumo decodificado da requisição e da resposta DNS (opcode, flags, pergunta, contagens e registros decodificados em texto), **nunca incluindo segredos ou MACs de TSIG** (`specs/014:64,96`).
   - Permitir atualizar dinamicamente (thread-safe / atômico, sem reiniciar o servidor DNS) se `query-log` global ou `debug` estão ativos (ex.: método `SetLogging(globalQueryLog, debug bool)` ou callbacks leves sem contenção).
3. **Testes e cobertura (`internal/server/*_test.go`):**
   - Testar preenchimento de `Query.Port` em UDP e TCP reais.
   - Testar emissão de `QueryLogEvent` (global e por zona específica, incluindo consulta sem zona / `REFUSED` / `NXDOMAIN` / `NOERROR`) e ausência de emissão quando desligado.
   - Testar emissão de `DebugEvent` (QUERY e UPDATE) confirmando ausência de segredo TSIG no texto decodificado.
   - Confirmar que a cobertura em Linux de `internal/server` permanece `>= 90%` e que não há regressão de alocações no caminho quente quando desligado.

## Critérios de aceite

- [ ] `Query.Port` preenchido em UDP e TCP; hooks de query-log e debug DNS funcionando em tempo real sem reiniciar o servidor.
- [ ] Caminho quente com query-log e debug desligados sem custo/alocação adicional; modo debug nunca expõe segredo TSIG.
- [ ] Cobertura Linux `internal/server >= 90%`; `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
