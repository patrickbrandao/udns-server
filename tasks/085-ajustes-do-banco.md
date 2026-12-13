---
id: "085"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: []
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

Achados baixos da revisão da 077 (`153671a`, aprovada):

6. **Culpa do erro** (`edit.go:271`): excluir um CNAME que reativa um conjunto com problema devolve o erro sem índice nem campo.
   Culpar também itens de outro tipo no mesmo nome.
7. **Mensagem:** ao excluir um A ou AAAA que reativa um CNAME, o erro diz "use the name that the alias leads to", sem dizer
   que um CNAME inativo voltaria, nem a saída (excluir os dois na mesma edição).
8. **Testes** que faltam: excluir um conjunto em nome onde outro perde (`edit.go:238`) e o limite exato de 4096 chaves
   (`subscribe.go:73`).
9. **`docs/storage.md`:** pôr na tabela o pior caso de uma edição em zona de 50 mil conjuntos (todos com aviso: 309 ms de mediana,
   516 ms no máximo, 123 MB), e dizer que o registro no log ao receber é de quem chama `Apply`.

A 076, a 077 e a 089 mudaram muitas dessas linhas: confira se cada achado ainda vale.

## Critérios de aceite

- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Definition of Done (specs/002) atendida
