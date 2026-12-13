---
id: "091"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/tsig.go, internal/dns/tsig_test.go, docs/dns.md, CHANGELOG.md]
---

# Ajustes do TSIG

## O que fazer

Achados baixos da revisão da 087 (`2093b64`, aprovada):

1. **Custo igual:** nenhum teste reprova se `VerifyTSIG` (`tsig.go:263`) responder BADKEY antes de calcular o HMAC com a chave
   falsa. Fixar isso em teste.
2. **`TestTSIGConstantTime`** (`tsig_test.go:417`) não vê uma comparação feita por função auxiliar ou apelido de ponteiro, e reprova
   código correto com os argumentos trocados. Fechar o contorno, e dizer no comentário o que o teste exige do estilo do código.
3. **`docs/dns.md`:** avisar que o `HMAC_SHA256_128` e o `HMAC_SHA512_256` do dnspython são outros nomes de algoritmo, recusados com
   BADKEY; com ele, usar `hmac-sha256` ou `hmac-sha512`.

## Critérios de aceite

- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Definition of Done (specs/002) atendida
