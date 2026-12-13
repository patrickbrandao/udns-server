---
id: "109"
status: em-andamento
responsavel: dados
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: []
arquivos: [internal/store/, docs/storage.md, CHANGELOG.md]
---

# Lacunas dos testes do banco

Achados da revisão da 102 (`b0dda12`, aprovada). Nenhum defeito do produto. As linhas são desse commit.

## O que fazer

1. **Média, marca gravada por `Commit` sem teste** (`edit.go:118`, `apply.go:198-200`): com `ed.displaced = nil` antes de `ed.record(...)`, a
   suíte passa, e o servidor que editou perde a alteração que saiu da reserva. Cenário, com reserva de 1: cria a zona; recebe `www A` do
   servidor 5 duas vezes (versão t+90 sob criação t+70, e t+100 sob criação t+60); faz `Commit` de `www A`, com `Crowded`; recebe do
   servidor 6 a exclusão da zona com versão t+65. Esperado: `www` com t+90, como em quem recebe os mesmos lotes por `Apply`.
2. **Baixa, com `-race` escapa "repor contando um conteúdo anulado"** (`apply.go:553`, sem `!r.on.void(floor)`): caso fixo para zona e para
   conta, sem depender do sorteio.
3. **Baixa, `TestOpenRefusesWhatItCannotWrite` reprova como root** (`store_test.go:185`): o `Chmod` de volta vem antes do ramo de root.
4. **Baixa, `docs/storage.md:25-26`** promete mais do que o código faz (`files.go:175-177`): arquivo só de leitura com bits de grupo ou de
   outros vira 0600, com aviso, e o servidor inicia. Ajustar a frase.
5. **Baixa, defeitos em `explain` que escapam** (`store.go:212-213`, `files.go:193`, `:196`): nome do arquivo de teste fora de
   `leftoverName`, gravação de 1 byte em vez de 32 KB e explicação para erro que não é do SQLite. Testar com disco cheio de verdade, no
   tmpfs `/udns-full` que o `make check` já monta, e com a sobra.
6. **Baixa, nome do arquivo de teste já ocupado** (`files.go:197-198`): `explain` responde "file exists" como causa e remove o que estava
   lá. Não remover o que não criou, e não dar essa causa.

## Critérios de aceite

- [ ] Cada defeito citado nos itens 1, 2 e 5, plantado sozinho, reprova com `-race`, pelo mesmo comando do `make check`.
- [ ] O tempo de `internal/store` com `-race` não cresce mais que 10%.
- [ ] Definition of Done (specs/002) atendida
