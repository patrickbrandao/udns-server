---
id: "096"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [test/compare/, test/check/, scripts/check-fuzz.sh, docs/development.md, CHANGELOG.md]
---

# Pontos cegos da comparação e do fuzzing

## O que fazer

Achados da revisão da 079 (`9f8233d`, aprovada). Sete dos 12 defeitos plantados pelo revisor passaram sem acusação.

1. **Média, transporte** (`ask.go:111-125`, `:155`): o cliente repete até 6 vezes e abre conexão nova a cada erro. Contar as repetições
   feitas ao nosso servidor e reprovar acima de zero em TCP e de um limite pequeno em UDP. Enviar várias consultas na mesma conexão
   TCP, em sequência e de uma vez, e exigir todas as respostas nela. Conferir o fechamento depois de FORMERR.
2. **Média, limites de tamanho** (`example.zone`, `rules.go:34`): respostas com exatamente o limite e o limite mais 1, em 512, 900 e 1232
   bytes, e EDNS entre 1 e 511.
3. **Média, memória no fuzzing** (`check-fuzz.sh:42-44`): medir a memória de cada alvo e reprovar acima de um teto. A specs/005 pede
   "nem consumo de memória sem limite".
4. **Baixa, seção adicional** (`accepted.go:299` a `:340`): `onlyOurs` e `moreAdditional` só pedem que o nosso tenha mais. Cada registro
   adicional nosso tem de ser de um conjunto inteiro, igual ao que o servidor devolve em pergunta direta, de nome citado nos dados.
5. **Baixa, letras** (`questions.txt:48-55`): nomes com `` ` ``, `{`, `|`, `}` e `~`, e perguntas com `@`, `[`, `\`, `]` e `^`, que não são iguais a eles.
6. **Baixa, respostas só com cabeçalho** (`messages.go:64-133`): variantes com `RD` ligado; operação desconhecida com 5 registros
   anunciados e outra com o corpo cortado.
7. **Baixa, dono do registro** (`rules.go:64-66`): o dono igual ao nome perguntado repete as letras da pergunta, byte a byte.
8. **Baixa, textos:** são 14 alvos de fuzzing, e não 13 (`development.md:443`; melhor não escrever o número); o motivo da exceção do DS
   de zona filha não delegada (`accepted.go:271-278`) não é da RFC 4035, e sim escolha nossa.
9. **Cobertura:** IPv6 (`::1`), referência por TCP que não cabe em 64 KB, HTTPS em modo alias, tipo MAILA, e nome com mais de 127
   ponteiros.

10. **Baixa, cache do fuzzing** (revisão da 094, `check-fuzz.sh:72-76` e `:143` em `4e3d7d4`): o limite não vê subpastas, e um nome com
    espaço faz o `awk` apagar outro arquivo; o corpus de um alvo vivo é apagado depois de 90 dias sem entrada nova, porque a cópia
    devolve a data antiga à pasta.

As linhas citadas nos itens 1 a 8 são de `9f8233d`. A 095 (`f9c6db8`) mudou a referência por TCP.

## Critérios de aceite

- [ ] Os sete defeitos que passaram (descritos nos itens 1, 2, 4, 5 e 6) são acusados, e entram no `selftest-compare.sh` os que
      couberem em pouco tempo.
- [ ] Um alvo de fuzzing que retém memória sem limite é acusado.
- [ ] Definition of Done (specs/002) atendida
