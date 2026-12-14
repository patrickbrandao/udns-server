---
id: "115"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# Código sem conferência na geração de uma versão

Achados da revisão da 107 (`e1aa86e`). Vem antes da 0.0.2: os itens 1 a 3 são de segurança. As linhas são desse commit. Nada pode apagar
cache de construção do Docker (P-06).

## O que fazer

1. **Média, segurança, objeto Git adulterado** (`release.sh:205-206`, `:108`): `clone --shared` lê `.git/objects` sem refazer o hash. Um blob regravado com
   outro conteúdo chega aos binários, que carregam o hash do commit conferido, com `git status` limpo e sem erro. Todo objeto do commit
   precisa ter o hash refeito antes de compilar, por exemplo com cópia pelo transporte do Git e sem objetos emprestados.
2. **Média, segurança, `node` de pasta acima** (`:243-246`, `:279`): `npm run` põe no `PATH` o `node_modules/.bin` de cada pasta acima de `web/`, fora do
   commit. Um `node` plantado ali roda em `tsc` e `vite`. Hoje o binário não importa `web`; vai importar. Conferir também a busca de
   módulos do Node em pastas acima.
3. **Baixa, segurança, `core.fsmonitor`** (`:106-138`): os comandos Git antes da cópia leem a configuração do usuário e a do repositório, que podem executar
   programas. Procurar outras chaves com o mesmo efeito (filtros, `log.showSignature`, `gpg.program`, ganchos).
4. **Baixa, limpeza do ambiente pulada de propósito** (`:48-52`): `sh -c 'exec sh scripts/release.sh "--clean-environment=$$" ...'` mantém `GOFLAGS`.
   Fechar ou corrigir o comentário e `docs/development.md`.
5. **Baixa, garantias sem teste:** varredura que não remove a imagem da execução morta (M16); sem `trap ... INT TERM` (M17); `check-image.sh always`
   sem reprovar quando não há resultado (M25); `norace` sem `-timeout` (N4).
6. **Baixa, `go env` que falha** (`:225`) encerra o script sem dizer por quê.

## Critérios de aceite

- [ ] Os roteiros dos itens 1 a 3 reprovam ou não executam nada plantado, cada um com caso no autoteste que reprova sem a correção.
- [ ] Cada defeito do item 5 reprova, plantado sozinho.
- [ ] Todos os casos `release-*` e `test-norace` passam, um por um, no commit entregue.
- [ ] `make dist` gera, duas vezes, os mesmos bytes, iguais aos de antes da mudança para o mesmo commit.
- [ ] Definition of Done (specs/002) atendida
