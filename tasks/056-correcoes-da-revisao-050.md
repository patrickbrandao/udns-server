---
id: "056"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 050

A revisão da 050 (`d5f37d8`, `ab7ae0b`) aprovou a entrega: nenhuma chave que era redigida passou a sair em claro
(21.479.165 chaves contra a `isSecretKey` de `de3bb7b`, 0 diferenças, macOS e Linux), nenhum caminho copia ou
emite valor de chave secreta, o teto de memória se mantém (77,33 MiB de heap com 115,99 MiB cobrados, teto 116),
o caminho típico não ficou mais lento e `make check` passou. Ficaram quatro achados baixos. Material em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev050-work/` (`ztests/`, `mutate.py`, `mut-results.txt`,
`m15-orig.txt`, `m15-mut.txt`).

## Achados

1. **Baixa — lacuna de teste em função de segurança** (`redact.go:332`): nenhum teste fixa o `trimDigits` de
   `splitGlued`. Trocar `s.splitWord(s.trimDigits(w), longFirst, out)` por `s.splitWord(w, longFirst, out)` passa
   o pacote inteiro, e com a mutação saem em claro `passhash1`, `adminpass2`, `tokensid3`, `userpw1`,
   `otpcode2`, `recoverycode1`, `sessionids2`, `pwhash9`, `pinhash1`, `authdata7`, `ADMINPASS2`, `x_adminpass2`;
   `ratelimitkey1` e `passwordset1` passam a redigidos.
2. **Baixa — nada prova que `Log` consulta a tabela de vereditos** (`encode.go:166`): `switch verdictUnknown {`
   no lugar de `switch v.of(key) {` passa o pacote (a saída é a mesma; só o tempo muda).
3. **Baixa — quadro de pilha grande** (`encode.go:166` e `:68`): com `isSecretKey` embutida,
   `keyVerdicts.secret` tem 11.864 B de locais e `encoder.isSecret` 23.736 B. Toda goroutine que registra um
   registro acima de 65.556 B cresce a pilha, mesmo com todas as chaves na tabela: 8,1 a 19 KiB por goroutine,
   contra 2,0 a 4,1 KiB em `de3bb7b`.
4. **Baixa — custo de pior caso na goroutine de quem chama** (`logger.go:286`, `encode.go:166-174`): chaves sem
   veredito guardado (acima de 64 B, que nunca entram na tabela, e curtas que o despachante ainda não viu) pagam
   `isSecretKey` a cada registro grande. 63 chaves `strings.Repeat("id",63)+NN` mais um valor de 1 MiB: 7,1 ms por
   chamada (5,8 µs em `de3bb7b`); 63 chaves de 66 letras `a`: 0,92 ms (7 µs); 64 chaves secretas de 70 B com
   1 MiB cada: 274 a 304 µs (154 a 211 µs em `de3bb7b`). O produto hoje não usa chaves assim.

## O que fazer

1. Casos de teste (tabela com os nomes do achado 1, nos dois sentidos, e no `golden_test.go` se couber) que
   reprovam com a mutação do `trimDigits`.
2. Teste que reprova quando `Log` deixa de consultar a tabela (por contagem de chamadas de `isSecretKey` através
   de um contador só de teste, ou por alocações/tempo com margem larga: escolha o que for determinístico).
3. O caminho com veredito na tabela não paga o quadro grande: a análise lenta fica numa função à parte, não
   embutida; a pilha de uma goroutine que registra registros grandes com chaves conhecidas volta à ordem de
   `de3bb7b`. Teste ou medição no relatório.
4. O custo de pior caso por chamada fica limitado e documentado: reduza-o se houver forma simples que não mude a
   saída nem os tetos de memória (por exemplo, a tabela aceitar chaves mais longas, ou um limite de trabalho por
   chamada depois do qual os valores restantes são tratados como os de um registro que não cabe, com
   `truncated`); se não houver, documente em `docs/logging.md` o custo medido e a recomendação (chaves de até
   64 bytes). Em nenhum caso a saída de um registro cujo texto cabe em `textBudget` pode mudar, nem um segredo
   sair em claro, nem um valor de chave secreta ser copiado.

## Critérios de aceite

- [ ] As mutações dos achados 1 e 2 morrem por falha de teste em menos de 60 s.
- [ ] Saída idêntica à de `ab7ae0b` nos conjuntos `zd48` (2.000 casos, modos fresh e full) e `golden_test.go`;
      equivalência de `isSecretKey` com `de3bb7b` reexecutada (`rev050-work/ztests/zr50eq_test.go`).
- [ ] Pilha e custo dos achados 3 e 4 medidos antes e depois, em macOS e Linux; caminho típico sem regressão.
- [ ] `make check` no commit entregue.
