---
id: "125"
status: aberta
responsavel:
reservada-em:
papel: dns
fase: F2
spec: specs/006-dnssec.md
depende-de: ["112", "121", "123"]
arquivos: [internal/server/, internal/dns/, internal/dnssec/, docs/dns.md, CHANGELOG.md]
---

# Respostas com DNSSEC

## O que fazer

1. Com `DO`: RRSIG dos dados, DNSKEY, DS e sua negação na delegação, NXDOMAIN, ausência de dados, curinga com prova e CNAME, com NSEC3 e com NSEC.
   Sem `DO`, as respostas de hoje.
2. As assinaturas estão prontas antes da consulta. Edição de um conjunto assina só o que mudou, inclusive os vizinhos na cadeia.
3. Tamanho: resposta assinada que não cabe liga `TC`, conforme a specs/005. O limite de respostas conta o tamanho que sai.
4. Assinatura vencida nunca é servida em silêncio: aviso e sinal nas métricas.
5. Memória: 50 mil registros assinados nos 256 MB, com início em até 10 segundos (specs/007, RNF-01).

## Critérios de aceite

- [ ] Cada linha da tabela de respostas da specs/005 tem teste com `DO`, com NSEC3 e com NSEC, conferido pela implementação à parte da 121.
- [ ] Editar um conjunto em zona de 10 mil registros: tempo medido, e compatível com a propagação em 1 segundo.
- [ ] Memória e partida medidas em contêiner com 1 CPU e 256 MB.
- [ ] Definition of Done (specs/002) atendida
