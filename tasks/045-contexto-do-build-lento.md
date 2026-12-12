---
id: "045"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [.dockerignore, docs/docker.md, CHANGELOG.md]
---

# O contexto do build leva de 10 a 15 segundos para carregar

Medição da tarefa 039 (item 10), com `docker buildx build --target test --output type=cacheonly --progress plain`:

| Caso | "load build context" | transferido |
|---|---|---|
| árvore com `web/node_modules` (256 MB, 20.438 arquivos) | 10,2 s e 11,0 s | 6,10 kB |
| árvore sem `web/node_modules` | 0,1 s | 6,10 kB |
| cópia com o `.dockerignore` atual | 14,9 s e 14,4 s | 6,10 kB |
| cópia sem as 21 negações com curinga | 0,3 s e 0,2 s | 6,10 kB |

A causa não é o volume transferido: as negações com curinga (`!web/**/...`, `!cmd/**/...` etc.) obrigam o BuildKit
a percorrer `web/node_modules` inteiro. Desde a tarefa 031 a imagem é construída em todo `make check` e em todo
envio, então o custo se repete em cada verificação.

## O que fazer

1. O `.dockerignore` deixa de obrigar a varredura de `web/node_modules` (e de outras pastas grandes excluídas:
   `web/dist`, `web/coverage`, `.cache`, `.tools`, `.git`), sem mudar NADA do que entra e do que fica fora do
   contexto. A forma é do implementador (negações que não possam casar dentro de pastas excluídas, exceções por
   caminho, ordem das linhas); a medição da 039 não testou a variante "excluir `web/node_modules` na última linha".
2. `docs/docker.md` e os cabeçalhos dos dois arquivos de exclusão acompanham, se a convenção mudar. O `.gitignore`
   só muda se for preciso para manter os dois arquivos coerentes.

## Critérios de aceite

- [ ] "load build context" abaixo de 2 s com `web/node_modules` presente (duas medições, antes e depois).
- [ ] O contexto exportado e o estágio `source` são idênticos, arquivo a arquivo, aos de antes da mudança, com a
      árvore limpa e com as iscas das tarefas 037, 041 e 044 plantadas (0 diferenças).
- [ ] `make containers` (que exporta o contexto e confere a lista fixa), `docker build --no-cache --target test .`
      e `make check` passam no commit entregue, depois do rebase final.
