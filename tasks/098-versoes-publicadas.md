---
id: "098"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [Dockerfile, Makefile, scripts/release.sh, scripts/check-image.sh, scripts/check-cache.sh, test/check/, docs/development.md, CHANGELOG.md]
---

# Versões publicadas sem influência de cache nem do ambiente

## O que fazer

A 094 (`4e3d7d4`) fez `make dist` compilar sem caches compartilhados. `make image` ainda usa o cache de compilação do Docker
(`--mount=type=cache` no `Dockerfile`), o mesmo em que `image-test` grava: uma entrada velha ou adulterada chegaria à imagem.

Preferência: a imagem publicada leva exatamente os binários de `make dist`, com as mesmas somas de `SHA256SUMS`. Se isso não
servir, compilar com cache próprio e vazio. `docker build` de um clone do repositório continua funcionando sozinho, e
`image-test` continua rápido.

Achados da revisão da 094 (aprovada):

1. **Média, ambiente** (`release.sh:153-168`): `GOAMD64`, `GOARM64`, `GOFIPS140`, `GOEXPERIMENT` e, na interface, `NODE_ENV` mudam os binários,
   com código 0 e sem aviso. Só entra no ambiente o que está em uma lista de permissão, como em `scripts/check-env.sh`. Vale para
   `make dist` e `make image`.
2. **Baixa, sobra de `kill -9`** (`release.sh:100-107`): `.cache/release.*` fica para sempre, com centenas de MB e só leitura. Varrer as que
   não têm dono vivo, sem tocar na de outra execução em curso.
3. **Baixa, npm** (`release.sh:165-170`): `npm run build` escreve no cache npm do usuário, e o cache próprio do npm não tem teste.
4. **Baixa, `CDPATH`** (`Makefile:255`, `scripts/check-cache.sh:33`): exportado, quebra os alvos avulsos com mensagem enganosa.
5. **Baixa, caixa do nome** (`gocache/main.go:234`): `GO-2` não vazia, em disco que não distingue maiúsculas, faz toda execução falhar sem
   dizer o que remover.
6. **Baixa, documentação:** quando o Go instalado é o do `go.mod`, `make dist` o usa sem conferir. Dizer isso.

As linhas citadas são do commit `4e3d7d4`.

## Critérios de aceite

- [ ] Entrada plantada no cache de compilação do Docker não chega à imagem de `make image` (cache só do teste, nunca o real).
- [ ] O binário de cada arquitetura na imagem tem a soma conhecida, igual em duas execuções.
- [ ] Cada variável do item 1 deixa as somas iguais às da execução limpa.
- [ ] As verificações de contêiner de specs/003 passam.
- [ ] Definition of Done (specs/002) atendida
