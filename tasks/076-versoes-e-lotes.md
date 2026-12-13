---
id: "076"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: ["081", "083"]
arquivos: [internal/store/, specs/004-dados-e-retencao.md, CHANGELOG.md]
---

# Versões, lotes, exclusões e histórico

## O que fazer

- Relógio lógico híbrido da specs/007, gravado no banco, com relógio injetável nos testes.
- Lotes com todos os limites e campos da spec; gravação inteira ou nada; edição com a versão lida; marcas de exclusão;
  zona excluída e recriada; serial do SOA que nunca diminui; incompatibilidade de tipos conforme D-0017.
- Aplicar um lote recebido é idempotente e independe da ordem. A conexão entre servidores é da F3.

## Critérios de aceite

- [ ] Os mesmos lotes em ordens aleatórias, com repetição, dão o mesmo estado final.
- [ ] Um servidor com relógio 1 hora adiantado não faz nenhuma edição posterior ser ignorada.
- [ ] Edição com versão antiga recusa o lote inteiro e devolve o valor atual.
- [ ] Definition of Done (specs/002) atendida
