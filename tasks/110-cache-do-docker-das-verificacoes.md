---
id: "110"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [scripts/, test/crash/, test/compare/, test/check/, Makefile, docs/development.md, docs/docker.md, CHANGELOG.md]
---

# Cache do Docker deixado pelas verificações

Em 2026-12-13 as verificações deste projeto tinham cerca de 5,5 GB no cache de construção do Docker, e o disco da máquina chegou a 14 GB
livres. A 069 limitou os caches do Go, mas não este. A sessão principal apagou o que era comprovadamente nosso.

## O que fazer

1. **Média, o cache cresce a cada execução.** Medido: 93 camadas `COPY crash /crash` (1,87 GB), cópias do código no estágio `source`, binários
   de cada `make image` e `docker build`, e caches do autoteste com identificador próprio. Cada verificação remove ou deixa de criar o que
   só ela usa, ou há um limite medido, como o de `.cache/check-cache/`. O que acelera a próxima execução (módulos, `npm ci`) fica.
   **Nunca apagar cache de outro projeto:** nada de `prune` sem filtro que prove a posse; um filtro vazio ou recusado não apaga nada.
2. **Baixa, conferência que pode ser pulada** (`scripts/release.sh`, revisão da 104): `make image` só compara com `dist/SHA256SUMS` se ele existir, e
   não reconhece a linha no formato `soma *nome`. Reconhecer os dois formatos; soma de um nome esperado que não se acha no arquivo é erro;
   para uma versão de verdade, a ausência do arquivo também.
3. **Baixa, cache trocado pela versão** (107): `make image` roda o estágio de testes sem cache, e o Docker troca o cache de Go compartilhado por um
   vazio; o próximo `image-test` compila tudo de novo. Evitar, se for simples.
4. **Baixa, `docs/docker.md`** ("Checking the binary"): dar também o comando do macOS, `shasum -a 256 -c`.

## Critérios de aceite

- [ ] Duas execuções seguidas de `make check` e de `make crash` deixam no Docker o mesmo tamanho de cache deste projeto, com a medida no relatório.
- [ ] Um teste prova que o cache de outro projeto, criado pelo próprio teste, continua lá.
- [ ] Definition of Done (specs/002) atendida
