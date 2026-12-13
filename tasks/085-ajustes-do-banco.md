---
id: "085"
status: aberta
responsavel:
reservada-em:
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: ["077"]
arquivos: [internal/store/, docs/storage.md, CHANGELOG.md]
---

# Ajustes do banco, da revisão da 081

## O que fazer

Achados baixos da revisão da 081 (`12bc8ab`, aprovada):

1. **Cabeçalho com versão de escrita ou leitura desconhecida** (bytes 18 e 19 diferentes de 1 e 2): o banco abre e só falha na
   primeira gravação. Recusar no início com `ErrCorrupt`, lendo o arquivo antes de existir conexão SQLite no processo.
2. **`BEGIN` fora do prazo:** com outro processo segurando a trava, a gravação volta só depois de 5 s e com `ErrIO`, e não com
   o erro do contexto (`txn.go:152`).
3. **`Close` com transação longa:** operações novas ficam presas até ela acabar, sem respeitar o prazo (`store.go:320`).
   Devem voltar com `ErrClosed` na hora.
4. **`EIO` na leitura vira "banco danificado"**, e `docs/storage.md` manda restaurar: mandar conferir antes o disco e o log do
   sistema.
5. **Testes:**
   - versão do esquema gravada na mesma transação da migração (`migrate.go:122`), com migração não idempotente e corte do log
     em cada quadro;
   - `_txlock=immediate` (`txn.go:39`);
   - `TestCommitSyncFails` nunca contém a transação: injetar a falha só no `fsync`, ou dizer a limitação no comentário;
   - conferir de novo o alvo do descritor logo antes de cada troca (`sync_linux_test.go:16`).

Se a 076 ou a 077 já tiver mudado alguma dessas linhas, confira se o achado ainda vale.

## Critérios de aceite

- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Definition of Done (specs/002) atendida
