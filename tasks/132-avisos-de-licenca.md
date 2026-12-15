---
id: "132"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["129"]
arquivos: [cmd/, scripts/, Makefile, Dockerfile, test/containers/dockerfile_want_test.go, docs/, README.md, CHANGELOG.md]
---

# Avisos de licença de terceiros

O binário leva código e dados de terceiros (módulos Go, biblioteca padrão, pacotes da interface e, desde a 120, uma lista de senhas sob MIT). As licenças pedem que
o aviso acompanhe a distribuição, e nada no projeto faz isso hoje, nem nas versões 0.0.1 e 0.0.2.

## O que fazer

1. Reunir os avisos do que entra de fato no binário, em Go e na interface, por um programa da verificação, sem lista escrita à mão.
2. Entregá-los com o binário (por exemplo, `udns-server licenses`) e com a imagem, e citar no README.
3. Recusar na verificação uma dependência sem licença conhecida ou com licença incompatível com a Apache 2.0.

Da 136: recolher também `internal/auth/rules/nfc.LICENSE.txt`.

## Critérios de aceite

- [ ] Dependência nova, em Go ou na interface, aparece no aviso sem edição manual.
- [ ] Dependência sem licença e com licença incompatível reprovam, plantadas.
- [ ] Definition of Done (specs/002) atendida
