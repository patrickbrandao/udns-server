---
id: "108"
status: aberta
responsavel:
reservada-em:
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: ["106"]
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Gravação sem resposta

Achados das tarefas 106 e 103. Despachar depois da revisão da 106, para juntar os achados dela.

## O que fazer

1. **Média, gravação sem resposta nenhuma** (rede caída) ou com 502 ou 504 de um proxy ainda mostra "Nothing was saved", embora possa ter
   sido feita. Dizer que pode ter sido feita, como já é com a resposta ilegível, sem apagar o que foi digitado: recarregar a página
   não pode ser a única saída. A nova tentativa não pode repetir às cegas: a versão lida (specs/009) acusa o que já foi gravado.
   Falha anterior ao envio, quando for possível saber, continua "nothing was saved".
2. **Baixa, teste que estoura o prazo com a máquina carregada** (`web/src/pages/zone/zone.test.tsx:74`, "shows the current value beside the
   typed one when somebody else saved first"): passou dos 30 s de `testTimeout` em um gancho. Ver primeiro por que é o mais lento; o
   prazo serve só para acusar travamento, e pode crescer, com a medida em comentário.

## Critérios de aceite

- [ ] Rede caída, 502 e 504 em cada gravação: a mensagem não afirma o que não se sabe, e o texto digitado continua lá.
- [ ] Tentar de novo depois de uma gravação que tinha sido feita não grava por cima em silêncio, com teste.
- [ ] Definition of Done (specs/002) atendida
