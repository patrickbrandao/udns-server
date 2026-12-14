---
id: "129"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/011-interface-web.md
depende-de: ["116"]
arquivos: [cmd/, internal/api/, web/*.go, scripts/release.sh, Dockerfile, test/containers/, test/check/, docs/, README.md, CHANGELOG.md]
---

# Interface embutida no binário

## O que fazer

1. `serve` entrega a interface em `/`, com a política de segurança de conteúdo, compressão e cache corretos; `/api` nunca cai na página da interface.
2. Interface ligada ou desligada pela configuração, se a specs/016 prevê; senão, relatar.
3. `make dist` e `make image` geram os mesmos bytes em duas execuções, com a interface dentro. Só depois da 116 (segurança da geração).
4. Decidir o HSTS, que a 122 deixou de fora: errado, ele tranca o operador que volta para HTTP.
5. Atualizar `README.md`, que ainda descreve a F0.

Da 133: `web.NewHandler(fs)` já existe; `web/scripts/serve` aceita `-dir` e `-api`.

## Critérios de aceite

- [ ] A interface abre no binário e na imagem, nos três modos da specs/003.
- [ ] Duas execuções de `make dist` dão a mesma soma.
- [ ] Tamanho do binário e memória em repouso medidos, antes e depois.
- [ ] Definition of Done (specs/002) atendida
