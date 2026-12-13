---
id: "087"
status: aberta
responsavel:
reservada-em:
papel: dns
fase: F1
spec: specs/013-acme-e-dns-update.md
depende-de: []
arquivos: [internal/dns/, docs/dns.md, CHANGELOG.md]
---

# Ajustes do TSIG, da revisão da 072

## O que fazer

Achados da revisão da 072 (`cbca3d3`, aprovada). Só em `tsig.go` e nos testes dele.

1. **Média, MAC truncado.** `Sign` (`tsig.go:421`) responde sempre com o MAC inteiro, e `dig` e `nsupdate` 9.20.30 com chave
   truncada (`hmac-sha256-128`) recusam a resposta: num UPDATE, o cliente veria falha depois de a alteração ser aplicada.
   Responder com o MAC no tamanho do MAC do pedido (RFC 8945, seção 7: ao menos esse tamanho). Ajustar `TSIG.Len`, o vetor e
   `docs/dns.md`.
2. **Baixa, ordem.** Chave desconhecida com MAC de tamanho inválido recebe FORMERR (`tsig.go:249`); a RFC 8945, 5.2, confere a
   chave antes: BADKEY. O custo continua igual para os dois casos.
3. **Baixa, estado contra repetição.** `Digest()` e `Time()` continuam disponíveis depois de BADTIME (`tsig.go:360`). Se a F3 os
   gravasse, um relógio adiantado bloquearia a chave. A API deve impedir esse uso.
4. **Baixa, textos.** O custo é de 6 a 10 vezes o de `Unpack`, e não "about as much" (`tsig.go:217`).
5. **Baixa, teste.** Nada protege a comparação em tempo constante: ao menos um teste ou regra de lint que reprove se
   `hmac.Equal` sair.

## Critérios de aceite

- [ ] `dig` e `nsupdate` 9.20 aceitam a resposta com chave truncada e inteira (contêiner, fora do repositório).
- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Definition of Done (specs/002) atendida
