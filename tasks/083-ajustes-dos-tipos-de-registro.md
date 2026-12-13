---
id: "083"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, docs/dns.md, CHANGELOG.md]
---

# Ajustes dos tipos de registro, da revisão da 071

## O que fazer

Achados da revisão da 071 (`6b70c96`, aprovada, todos baixos):

1. `NewRRset` guarda as fatias de quem chama, e `Records()` devolve as internas (`rrset.go:74`, `:142`): alterar uma delas
   muda o conjunto já validado. Copiar na entrada, em uma alocação, e documentar ou impedir a escrita na saída.
2. Letras Unicode viram ASCII por causa de `strings.ToUpper` (`types.go:184`, `fields.go:247`, `:374`): `ParseType("ſOA")`
   devolve SOA. Dobrar só ASCII.
3. Aceitar `ech` em SVCB e HTTPS, em Base64 (RFC 9848), como a D-0053 passou a prever. Conferir o texto da RFC.
4. Modo alias de SVCB e HTTPS com parâmetros: recusar, com mensagem clara (RFC 9460, 2.4.2).
5. O limite de texto é menor que o texto de um NSEC válido com todos os tipos (`data.go:10`): corrigir limite e comentário.
6. Lacunas de teste achadas por mutação: DS com SHA-384 de 47 bytes (`data.go:308`), etiqueta de CAA acima de 255
   (`fields.go:271`), `ipv4hint` e `ipv6hint` vazios em binário (`svcb.go:267`, `:271`).

## Critérios de aceite

- [ ] Cada correção tem teste que reprova sem ela, e as mutações do item 6 reprovam.
- [ ] Um conjunto não muda quando quem o criou, ou quem leu os registros dele, altera as próprias fatias.
- [ ] Definition of Done (specs/002) atendida
