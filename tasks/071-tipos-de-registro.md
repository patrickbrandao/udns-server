---
id: "071"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: ["070"]
arquivos: [internal/dns/, docs/, CHANGELOG.md]
---

# Tipos de registro em texto e em binário

## O que fazer

Os tipos de D-0045 (SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, DS, TLSA, SSHFP, SVCB, HTTPS) e os gerados
pelo servidor (DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM), em binário e em texto, conforme a RFC de cada um.

- Forma canônica (RFC 4034, seção 6) exposta para o DNSSEC da F2.
- Texto com mensagens de erro que dizem o campo e o motivo, sem repetir a entrada inteira: elas chegam à API e à tela.
- Conjunto de registros: mesmo nome, tipo e TTL, sem duplicatas, até 32 KB.

## Critérios de aceite

- [ ] Cada tipo: texto → binário → texto e binário → texto → binário estáveis; exemplos das RFCs.
- [ ] Entradas inválidas de cada tipo têm teste; fuzzing de texto e de binário por tipo.
- [ ] SVCB e HTTPS: parâmetros em ordem, repetidos e `mandatory` conferidos (RFC 9460).
- [ ] Definition of Done (specs/002) atendida
