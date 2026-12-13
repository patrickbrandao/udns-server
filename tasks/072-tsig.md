---
id: "072"
status: aberta
responsavel:
reservada-em:
papel: dns
fase: F1
spec: specs/013-acme-e-dns-update.md
depende-de: ["070"]
arquivos: [internal/dns/, CHANGELOG.md]
---

# TSIG

## O que fazer

Assinar e conferir mensagens com TSIG (RFC 8945), só com a criptografia da biblioteca padrão, nos algoritmos que a
specs/013 lista. Comparação em tempo constante, janela de tempo, erros BADKEY, BADSIG e BADTIME, resposta assinada
com o MAC da consulta. A chave nunca aparece em erro, log nem `String()`.

## Critérios de aceite

- [ ] Vetores conferidos contra uma implementação independente, gerados no ambiente de teste.
- [ ] Mensagem alterada em cada byte, hora fora da janela, chave e algoritmo errados: todos recusados.
- [ ] Definition of Done (specs/002) atendida
