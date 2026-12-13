---
id: "079"
status: aberta
responsavel:
reservada-em:
papel: revisor
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: ["073", "074"]
arquivos: [test/, scripts/, Makefile, docs/development.md, CHANGELOG.md]
---

# Comparação com outros servidores e fuzzing

## O que fazer

- Ambiente em Docker com pelo menos dois servidores autoritativos independentes, imagens fixadas por digest, na mesma
  zona que o nosso código responde; um programa faz as mesmas consultas aos três e compara.
- Zonas de teste que cobrem cada linha da tabela de respostas; cada diferença aceita tem motivo escrito, e uma
  diferença nova reprova.
- `make check-full` ganha a comparação e o fuzzing longo, com duração definida e corpus versionado.

## Critérios de aceite

- [ ] Um defeito plantado na resposta é acusado pela comparação.
- [ ] Nenhum servidor de comparação nem biblioteca DNS entra no produto.
- [ ] Definition of Done (specs/002) atendida
