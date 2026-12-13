---
id: "097"
status: em-andamento
responsavel: dados
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/008-sincronizacao.md
depende-de: []
arquivos: [internal/store/, docs/storage.md, CHANGELOG.md]
---

# Ajustes da conciliação e da abertura do banco

Achados das revisões da 089 (`b426b52`, aprovada; itens 1 a 8) e da 085 (`551647b`, aprovada; itens 9 a 13).

## O que fazer

1. **Média, resumo preso** (`read.go:512-526`, `apply.go:406`): `Received` para no primeiro lote com segredo ausente. Se o único
   servidor que tinha o segredo se perde, ele nunca mais avança. Pela regra nova de specs/008, `Received` conta todo lote gravado, e
   outra leitura, com limite, devolve os lotes com parte sigilosa ausente, inclusive os marcados só na reserva. Um lote já recebido
   que chega com a parte sigilosa continua preenchendo o que falta. Expor a contagem de marcas, inclusive as da reserva.
2. **Média, custo** (mesmo lugar): `Received` percorre todos os lotes: 15,3 ms com 5.001. Não pode depender do número de lotes
   guardados; a leitura das marcas depende só do número de marcas.
3. **Baixa, reserva sem teto** (`apply.go:389-419`, `:439-450`): 2.000 lotes de um item, cada um sob criação mais antiga, deixam 1.999
   linhas e levam 59 s, porque cada oferta relê toda a reserva do item. Tirar o custo quadrático e pôr um teto por item, com aviso,
   alto o bastante para nenhum grupo de servidores corretos chegar a ele.
4. **Baixa, aviso** (`Result`): dizer quando a gravação anulou trabalho local: a recriação simultânea que perdeu e a exclusão que
   apagou uma recriação. A interface usa na F3.
5. **Baixa, histórico** (`read.go:405-455`): um conjunto que perdeu para a exclusão de zona que não o conhecia não aparece como
   `overridden`.
6. **Baixa, segurança** (`batch.go:306-309`): `PrivateOmitted` em tipo de item sem segredo é aceito, marca a zona e recusa a edição
   dela. Recusar o lote com `ErrPrivate`.
7. **Baixa, testes** (`order_test.go:687-690`): `TestRandomOrder` exige ter chegado à reserva e ao segredo que veio depois.
8. **Baixa, `docs/storage.md`:** um lote de qualquer origem pode ter de esperar, porque o relógio lógico leva a versão adiantada
   adiante; e a exclusão mais nova que a recriação vale, mesmo de quem não sabia dela (specs/007).

9. **Baixa, abertura com `-wal`** (`files.go:141`, `store.go:213`): o cabeçalho ruim é recusado mesmo quando o `-wal` tem a página 1 boa
   e o SQLite recuperaria o banco (20 de 52 combinações medidas). Com `udns.db-wal` maior que zero, deixar a recuperação decidir e
   conferir o cabeçalho depois dela. Uma queda real não chega a esse caso, mas recusar levaria o operador a restaurar e perder o que
   estava no log.
10. **Baixa, testes do cabeçalho** (`store_test.go:202`): primeira página zerada, com `-wal` íntegro, abre com os dados. Dois defeitos
    plantados nessa checagem passam hoje.
11. **Baixa, arquivo de 1 a 15 bytes com `-wal` cheio** (`store.go:208`): parte sem dados e com identidade nova. Tratar como o arquivo
    vazio com `-wal`, que é recusado, ou recuperar.
12. **Baixa, testes do contexto e de `Close`** (`txn.go:230-235`, `store.go:356-363`): caso determinístico do contexto que acaba logo depois
    do `BEGIN`, e `Close` que espera uma leitura em curso.
13. **Baixa, prazo curto** (`store_test.go:577-597`): `TestCloseWaitsForOperations` supõe que 50 ms bastam. Esperar até uma operação nova
    devolver `ErrClosed`.

As linhas citadas são dos commits revisados.

## Critérios de aceite

- [ ] Servidor perdido com o único segredo: os sobreviventes convergem, o resumo avança até o último lote, e a lista de ausentes
      mostra os itens. Caso fixo, e também no teste aleatório, com perda definitiva de servidor.
- [ ] `Received` custa o mesmo com mil e com dez mil lotes, provado pelo plano da consulta ou por contagem de linhas, sem medir tempo.
- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Definition of Done (specs/002) atendida
