---
id: "138"
status: em-andamento
responsavel: dados
reservada-em: 2026-12-15
papel: dados
fase: F2
spec: specs/007-armazenamento.md
depende-de: ["134", "136"]
arquivos: [internal/store/, docs/storage.md, CHANGELOG.md]
---

# Restauração de zona grande excluída — achados da revisão da 123 e da 124

As linhas citadas são do commit d9fd03e.

## O que fazer

1. **Média:** uma zona excluída com mais de 1000 conjuntos não volta pela exclusão: o pedido inteiro é grande demais, e o de um conjunto responde que não existe, porque
   `batch()` (`internal/store/restore.go:274-282`) descarta a exclusão da zona com escopo `rrset`. Depois da retenção do histórico (90 dias), nenhum caminho sobra, embora
   os conjuntos continuem em `dropped_rrset`. Aceitar o escopo `rrset` sobre o lote que excluiu a zona, e restaurar em partes, como a D-0053 (tarefa 119) promete.
   A mensagem de erro passa a dizer algo que funciona.
2. **Baixa:** `editor.changes` (`internal/store/edit.go:236-242`) carrega o valor atual de todos os conflitos de um lote, até 148 MB em um pedido. Carregar só o que é usado.
3. **Baixa, regras sem teste.** Testar com o número da spec escrito no teste: assinatura em até 10 s (`sign.go:83`) e até 10 chaves por zona (`dnssec.go:130`).

## Critérios de aceite

- [ ] O roteiro da revisão (1200 conjuntos, exclusão, 90 dias de limpeza simulados) traz a zona inteira de volta, em partes, com teste que falha no código atual.
- [ ] Cada regra do item 3, desfeita, reprova.
- [ ] O pico de memória do item 2 é medido antes e depois.
- [ ] Definition of Done (specs/002) atendida
