---
id: "114"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-14
papel: revisor
fase: F2
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# Contexto da imagem de teste

Achados da revisão da 110 (`6f5b2b4`, aprovada com ressalvas). As linhas são desse commit. Nada pode apagar cache de construção do Docker (P-06).

## O que fazer

1. **Baixa, arquivo de outra árvore reaproveitado** (`check-image.sh:52-53`): o Docker guarda uma cópia do contexto por nome de pasta e só compara
   tamanho e data. Com o nome igual em toda árvore, um arquivo de mesmo caminho, tamanho e data, com outro conteúdo, não é reenviado, e os testes
   passam para o conteúdo antigo. Reproduzido com a data forçada; não com os fluxos do projeto. Garantir que o conteúdo testado é o da
   árvore, por exemplo conferindo dentro do estágio a soma do contexto.
2. **Baixa, pasta de verdade no lugar do link** (`:53`): `ln -sfn` cria o link dentro dela, e a pasta é construída sem aviso. Conferir o destino.
3. **Baixa, duas execuções na mesma worktree** (`:53`): `ln -sfn` não é atômico (52 falhas em 900) e vira `FAIL [image-test]` sem motivo.
4. **Baixa, o autoteste não cobre** o link, a imagem e os modos que `check-crash.sh` deixa, a volta a `docker build`, linha repetida em
   `SHA256SUMS`, a conferência antecipada das somas, nem a soma errada em versão de verdade.

## Critérios de aceite

- [ ] Duas árvores com arquivo de mesmo caminho, tamanho e data, e conteúdo diferente: cada uma recebe o próprio resultado.
- [ ] Três execuções simultâneas de `image-test` na mesma worktree passam.
- [ ] Cada defeito do item 4 reprova, plantado sozinho.
- [ ] Definition of Done (specs/002) atendida
