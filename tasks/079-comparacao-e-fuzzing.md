---
id: "079"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [test/, scripts/, Makefile, docs/development.md, CHANGELOG.md]
---

# Comparação com outros servidores e fuzzing

## O que fazer

- Ambiente em Docker com pelo menos dois servidores autoritativos independentes, imagens fixadas por digest, na mesma
  zona que o nosso código responde; um programa faz as mesmas consultas aos três e compara.
- Zonas de teste que cobrem cada linha da tabela de respostas; cada diferença aceita tem motivo escrito, e uma
  diferença nova reprova.
- `make check-full` ganha a comparação e o fuzzing longo, com duração definida e corpus versionado.
- Diferenças já explicadas na revisão da 073, a declarar como aceitas com o motivo: letras da resposta, ANY, cadeia acima
  de 8 CNAME, laço de CNAME (BIND responde SERVFAIL), curinga vazio (BIND responde NXDOMAIN), alvo em outra zona daqui, `TC`
  sem registros, DS de zona filha hospedada sem a delegação na pai.

## Critérios de aceite

- [ ] Um defeito plantado na resposta é acusado pela comparação.
- [ ] Nenhum servidor de comparação nem biblioteca DNS entra no produto.
- [ ] Definition of Done (specs/002) atendida
