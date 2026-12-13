---
id: "101"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/007-armazenamento.md
depende-de: []
arquivos: [test/crash/, scripts/check-crash.sh, test/check/selftest-compare.sh, docs/development.md, CHANGELOG.md]
---

# Lacunas do teste de interrupção da gravação

Achados da revisão da 080 (`4b9957b`, aprovada com ressalvas). Nenhum defeito do produto. Despachar quando houver vaga; a 096 também
muda `test/check/selftest-compare.sh`.

## O que fazer

1. **Alta, trava em vez de acusar** (`process.go:85-95`, `run.go:273-283`): uma confirmação sem `COMMIT` deixa o teste parado por até 30
   minutos, porque `until(markCommit)` consome a marca `done`. Tratar `done` antes de `commit` como erro, pôr prazo por marca e
   cobrir em `TestWriterFailure`. Reprodução: a cada 15 gravações depois da abertura, `write` em `internal/store/txn.go` faz
   `return tx.Rollback()`; semente 6357351218035819866.
2. **Média, caminhos nunca exercitados.** Quatro defeitos plantados passaram com 600 interrupções cada:
   - lote já conhecido que apaga conjuntos: reenviar o lote em andamento, como faz o outro servidor depois de uma queda, e lotes
     antigos;
   - reserva nunca gravada e segredo ausente nunca marcado: alteração sob criação anterior a uma exclusão, e lote sem a parte
     sigilosa seguido do que a traz;
   - `dropped_rrset` e `floor` nunca gravados: conferir por SQL, contra o modelo, `reserve`, `dropped_rrset`, `item.floor` e
     `private_missing`.
   - Também: lotes fora de ordem, e edição recusada seguida de morte.
3. **Média, interrupção da execução** (`run.go:114-116`, `:435-450`, `:462-469`): `SIGTERM` ou o limite de tempo viram falha falsa e
   deixam uma pasta de 15 MB. Devolver a causa do contexto e não guardar a pasta.
4. **Baixa:**
   - medir o ponto dos três tipos de abertura pelo que ficou no disco (cópia, migração, recuperação do log), e não só pela marca;
   - mínimo de mortes com parte de uma transação no log;
   - recusar `-n 0`;
   - pasta de falha removível em Linux, sem modo 0777;
   - conferir que a versão de um lote local em andamento não regrediu (`check.go:55`).

As linhas citadas são do commit revisado.

## Critérios de aceite

- [ ] Os cinco defeitos que passaram ou travaram são acusados, com mensagem que diz a causa.
- [ ] O tempo somado ao `make check-full` continua em poucos minutos.
- [ ] Definition of Done (specs/002) atendida
