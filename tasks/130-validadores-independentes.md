---
id: "130"
status: aberta
responsavel:
reservada-em:
papel: revisor
fase: F2
spec: specs/006-dnssec.md
depende-de: ["126"]
arquivos: [test/compare/, test/check/, scripts/, Makefile, docs/development.md, CHANGELOG.md]
---

# Validadores independentes nas zonas assinadas

## O que fazer

1. Pelo menos dois validadores de projetos diferentes (por exemplo, `delv` do BIND e `unbound` ou `drill`) em `make check-full`, contra o nosso servidor, com as
   zonas de teste assinadas: dados, NXDOMAIN, ausência de dados, curingas e delegações, com NSEC3 e com NSEC.
2. Troca de chave e desativação acompanhadas por um resolvedor validador, com tempo simulado ou TTLs curtos.
3. Comparação das respostas assinadas com as de BIND, Knot e NSD, com cada diferença aceita e o motivo.
4. Automatizar o que a 121 fez à mão: `dnssec-verify`, `kzonecheck`, `ldns-verify-zone`, `delv` e `unbound`, sobre zonas difíceis e zonas estragadas. Diferenças já
   conhecidas, que não são nossas: BIND em `a.hollow.example.com`, e NSD 4.12.0 em 4 nomes da zona NSEC com duas chaves (só um caso foi explicado; explicar os outros três).

## Critérios de aceite

- [ ] Uma assinatura errada, uma prova faltando e uma cadeia com um nome a menos reprovam, plantadas uma a uma.
- [ ] As imagens têm versão fixa por digest; nenhuma consulta sai para a internet.
- [ ] Definition of Done (specs/002) atendida
