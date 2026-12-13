---
id: "098"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F1
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["080"]
arquivos: [Dockerfile, scripts/release.sh, scripts/check-image.sh, test/check/, docs/development.md, CHANGELOG.md]
---

# Imagem publicada sem cache compartilhado

## O que fazer

A 094 (`4e3d7d4`) fez `make dist` compilar sem caches compartilhados. `make image` ainda usa o cache de compilação do Docker
(`--mount=type=cache` no `Dockerfile`), o mesmo em que `image-test` grava: uma entrada velha ou adulterada chegaria à imagem.

Preferência: a imagem publicada leva exatamente os binários de `make dist`, com as mesmas somas de `SHA256SUMS`. Se isso não
servir, compilar com cache próprio e vazio. `docker build` de um clone do repositório continua funcionando sozinho, e
`image-test` continua rápido.

Acrescentar aqui os achados da revisão da 094 que couberem.

## Critérios de aceite

- [ ] Entrada plantada no cache de compilação do Docker não chega à imagem de `make image` (cache só do teste, nunca o real).
- [ ] O binário de cada arquitetura na imagem tem a soma conhecida, igual em duas execuções.
- [ ] As verificações de contêiner de specs/003 passam.
- [ ] Definition of Done (specs/002) atendida
