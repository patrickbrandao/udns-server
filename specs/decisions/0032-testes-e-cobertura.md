# D-0032 — Comparar com outros servidores e cobertura por área

Status: aceita
Data: 2026-12-11

## Contexto

O protocolo DNS é próprio (D-0024) e o MVP depende dos testes (D-0007).

## Decisão

Os testes comparam respostas com as de outros servidores autoritativos e conferem o DNSSEC com ferramentas conhecidas, usadas só nos testes. Há também testes de unidade e fuzzing. Cobertura mínima: 90% em protocolo DNS, DNSSEC, sincronização e permissões; 70% no resto.

## Motivo

Comparar com implementações independentes revela erros de interpretação que testes próprios repetiriam.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só exemplos das RFCs: repete nossos erros de interpretação.
- Só uma biblioteca DNS nos testes: cobre menos o comportamento.
- 80% em tudo: trata telas e DNSSEC como se tivessem o mesmo risco.
- Sem mínimo: fraco, dado o critério de sucesso do MVP.

## Consequências

- O ambiente de testes precisa de Docker para subir os servidores de comparação.
