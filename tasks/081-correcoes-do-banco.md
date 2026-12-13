---
id: "081"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: []
arquivos: [internal/store/, go.mod, go.sum, docs/storage.md, docs/README.md, specs/004-dados-e-retencao.md, CHANGELOG.md]
---

# Correções do banco, da revisão da 075 (prioridade máxima)

## O que fazer

A revisão da 075 (`d6fee92`) a reprovou: 1 achado alto, 2 médios e 7 baixos. Ela foi revertida no `main`, porque os testes
instáveis bloqueavam os envios. Esta tarefa a devolve inteira, com estas correções:

0. **Alta, segundo teste instável.** Em Linux, `TestUpdateIsAllOrNothing` falhou: com o contexto cancelado antes do commit, o
   erro foi `sql: transaction has already been committed or rolled back`. O chamador deve receber o erro do contexto.

1. **Alta, teste instável que derruba o `make check` em macOS** (3 falhas em 24 execuções). Em `helpers_test.go:41`, o filho
   envia SIGKILL a si mesmo e faz `select {}`; se o sinal demora, o Go encerra com `all goroutines are asleep`. Esperar de
   um modo que o detector não acuse. Procurar o mesmo padrão no restante do pacote.
2. **Média, lint contornado.** `helpers_test.go:91` monta `exec.Cmd{}` para a regra G204 não ver a chamada. Usar
   `exec.CommandContext` com `//nolint:gosec // G204: <motivo>`, como no resto do projeto (D-0053).
3. **Média, transação que falhou reaparece.** Se o `fsync` do commit falha, o chamador recebe erro, mas a transação pode
   estar no banco depois de um reinício. Decisão da sessão principal (D-0053): depois de um erro de E/S no commit, o
   resultado é desconhecido. O erro diz isso, com classe própria, e o banco recusa toda gravação até o processo
   reiniciar; a leitura continua, porque o servidor deve seguir respondendo. Quem usa o pacote consegue saber desse estado
   (a F2 o mostrará na saúde e nos logs). Disco cheio e erros antes do commit continuam como hoje: nada foi gravado.
   Documentar em `docs/storage.md`.
4. **Baixas:** rotação das cópias pelo número da versão, e não pela data (`migrate.go:171`); permissão aberta em
   `udns.db.schema-<n>` corrigida com aviso (`store.go:152`); o texto "Nothing was changed" não vale quando há `-wal`
   (`store.go:203`); `udns.db` de 0 byte com `master.key` presente inicia como servidor novo sem aviso; byte de formato
   alterado no cabeçalho dá erro sem classe, e deveria dar `ErrCorrupt` (`errors.go:49`).
5. **Testes que faltam:** `_defensive` (`txn.go:30`), recusa quando o modo não é WAL (`store.go:267`) e, se houver modo
   simples, os `fsync` da chave, da pasta e da cópia.

## Critérios de aceite

- [ ] `TestInterruptedMigration` e `TestUpdateIsAllOrNothing` passam em 100 execuções com `-race` em macOS e em Linux, e o
      pacote inteiro em 20.
- [ ] Um commit com `fsync` falhando devolve o erro novo; as gravações seguintes são recusadas e as leituras funcionam; depois
      de reabrir, a transação está inteira ou ausente.
- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Nenhuma exceção de lint sem motivo escrito.
- [ ] Definition of Done (specs/002) atendida
