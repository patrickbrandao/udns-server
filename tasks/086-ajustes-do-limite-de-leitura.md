---
id: "086"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, docs/dns.md, CHANGELOG.md]
---

# Ajustes do limite de leitura de mensagens, da revisão da 082

## O que fazer

Achados da revisão da 082 (`2055c1b`, aprovada). Só em `name.go`, `message.go` e testes; a 073 altera outros arquivos do
pacote em paralelo.

1. **Média, mensagem válida recusada.** `nameCost.add` (`name.go:345`) memoriza só o alvo do primeiro ponteiro. Um UPDATE do
   miekg/dns com compressão, que aponta para vários níveis do alvo de um HTTPS ou SVCB, passa do limite e recebe FORMERR
   (8 níveis de um nome de 33 etiquetas: 235 bytes, 264 passos). Memorizar também cada etiqueta seguinte do trecho, cujos
   passos já foram pagos. Corrigir a afirmação em `name.go:291` e em `docs/dns.md`. Incluir o caso em `legitimate()`, montado no
   teste, sem a biblioteca.
2. **Baixa, teste.** Nada reprova se a tabela for consultada em todo salto (`name.go:268`), e isso faria aceitar mensagem que a
   leitura simples recusa. Contraexemplo em hexadecimal:
   `1234080b0001000a00000000017101710000010001c01000400001000000000000c01500010001000000000000c00e000e000100000000000b`
   `c02d03787878027878c039c02100100001000000000000c00c00110001000000000004c010c02dc01500110001000000000004c044c021c06c`
   `004000010000000000020101c039000e0001000000000004c021c044c08c00020001000000000002c039c022000e0001000000000004c03fc0`
   `9c`. `checkKnownNames` deve comparar o erro, não só se há erro.
3. **Baixa, erro estável.** Nome que passa de 255 bytes e de 127 ponteiros dá um erro na leitura simples e outro com tabela
   (`name.go:271`).
4. **Baixa.** Retorno inalcançável em `message.go:125`; nenhum teste reprova se a pergunta não for relida em `unpackCostly`.

As metas de custo da 082 continuam valendo: 1,5 ms de CPU em 64 KB e 30 µs em 1232 bytes.

## Critérios de aceite

- [ ] O UPDATE do item 1 é aceito com até 24 níveis, e a pior mensagem hostil continua dentro das metas, medidas de novo.
- [ ] As duas leituras dão o mesmo resultado e o mesmo erro em teste diferencial.
- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Definition of Done (specs/002) atendida
