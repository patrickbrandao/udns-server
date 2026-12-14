---
id: "121"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-14
papel: dns
fase: F2
spec: specs/006-dnssec.md
depende-de: []
arquivos: [internal/dnssec/, internal/dns/, docs/dns.md, CHANGELOG.md]
---

# DNSSEC: chaves, assinaturas e negação

## O que fazer

Pacote `internal/dnssec`, sem banco nem rede, com a criptografia da biblioteca padrão:

1. Chave CSK ECDSA P-256 (algoritmo 13), DNSKEY, etiqueta da chave e DS com SHA-256. A parte privada tem tipo próprio, que não se imprime nem se serializa.
2. RRSIG sobre a forma canônica: ordem, TTL original, curingas, nomes em minúsculas onde a RFC 4034 e a 6840 mandam.
3. Cadeias de NSEC3 (SHA-1, zero iterações, sem salt, sem opt-out, RFC 9276) e de NSEC, com nomes intermediários vazios e delegações.
4. Conferência de assinatura e de negação, para os testes e para o uso futuro: escrita à parte do código que assina.
5. Assinar uma zona em partes, para a renovação espalhada e a edição de poucos conjuntos.

## Critérios de aceite

- [ ] Exemplos das RFCs 4034, 5155, 6605 e 4509 passam.
- [ ] Assinaturas conferidas também por uma implementação independente, de fora do produto (ver `test/compare`).
- [ ] Assinar 50 mil registros: tempo e memória medidos e escritos em `docs/dns.md`.
- [ ] Fuzzing nas funções que leem dados de fora.
- [ ] Definition of Done (specs/002) atendida
