---
id: "054"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/]
---

# Correções da revisão da tarefa 053

A revisão da 053 (`514ac51`) aprovou a entrega: o comportamento confere com D-0053 nas 16 combinações de nível
(macOS e Linux), nenhum código de produção reage a variável de teste, 12 execuções do pacote sem reprovação e
`make check` passou. Ficaram dois achados baixos, ambos em `TestNewSystemHasNoTestHooks`
(`cmd/udns-server/signals_test.go:525-570`, `hookAssignments`). Material em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev053-work/` (`mutr.py`, `mutr.txt`).

## Achados

1. **Baixa — gancho definido por ponteiro passa:** a análise só vê `x.hupTaken = ...` e chave de literal
   `system{...}`. Sobrevivem `p := &sys.hupTaken; *p = ...`, `arm(&sys.hupTaken)` e
   `for _, f := range []*func(){&sys.hupTaken} { *f = ... }`.
2. **Baixa — falso positivo por nome de campo:** a comparação é só pelo nome do seletor. Um arquivo de produção
   legítimo com `type probe struct{ started bool }` e `p.started = true` reprova com
   `the server sets a hook of the tests`; `hupTaken: nil` no literal de `newSystem` também reprova.

## O que fazer

1. A análise reprova também tomar o endereço de um campo-gancho (`&x.<gancho>`) em arquivo de produção.
2. A análise resolve o tipo do receptor (só campos de `system` contam), ou, se isso custar caro, a mensagem diz
   que a comparação é por nome e como resolver (renomear o campo ou classificá-lo). Um campo `started` de outro
   tipo não reprova.

## Critérios de aceite

- [ ] As três mutações por ponteiro morrem por falha de teste; o caso legítimo do achado 2 passa.
- [ ] As mutações E e F da 053 continuam morrendo; `make check` no commit entregue.
