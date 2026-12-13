---
id: "104"
status: em-andamento
responsavel: api
reservada-em: 2026-12-13
papel: api
fase: F1
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [cmd/, internal/config/, Dockerfile, deploy/, scripts/release.sh, scripts/check-image.sh, test/check/, docs/, CHANGELOG.md]
---

# Mesmo binário na imagem e na release

## Contexto

D-0027 (aceita) manda fazer a imagem do mesmo binário. Hoje o perfil da imagem é escolhido na compilação
(`-X main.profile=container`), e o arquivo é outro, com outra soma. D-0053 foi corrigida: o perfil passa a ser reconhecido na execução.

## O que fazer

1. Um binário só. Os padrões da imagem (specs/016) valem quando existe um arquivo marcador que só a imagem traz, em caminho fixo, fora da
   pasta de configuração e da pasta de dados, de dono root e sem escrita para o usuário do servidor. Remover `main.profile`.
2. Valem também para `docker exec` e para `healthcheck`, qualquer que seja o ponto de entrada. Não usar variável `ENV`: ela passaria por
   cima do arquivo de configuração (D-0053).
3. Marcador ilegível ou com conteúdo inesperado: erro claro, e não troca silenciosa de portas. Sem marcador: instalação comum.
4. `make image` usa os mesmos binários de `make dist`, com as somas de `SHA256SUMS`, e `docker build` comum dá o mesmo arquivo no mesmo
   commit. Simplificar `scripts/release.sh` no que deixar de ser necessário, sem perder nenhuma proteção da 098.
5. Documentação: como conferir que o binário da imagem é o da release.

## Critérios de aceite

- [ ] A soma do binário da imagem é a de `SHA256SUMS`, nas duas arquiteturas, com teste.
- [ ] Os padrões de specs/016 valem na imagem e fora dela, com teste dos casos do item 3.
- [ ] As verificações de contêiner de specs/003 passam.
- [ ] Definition of Done (specs/002) atendida
