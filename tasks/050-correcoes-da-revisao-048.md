---
id: "050"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 048

A revisão da 048 (`de3bb7b`) aprovou a entrega (saída idêntica à do commit pai da 042 em 684 + 3.638 linhas,
nenhum segredo visível, sem corrida, heap/cobrado ≤ 1,011) com três achados baixos. Material em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev048-work/` (`zd48_test.go`, `zrev048_test.go`, `mutate48.py`,
`mut-results.txt`, `cost-*.txt`).

## Achados

1. **Mutações que sobrevivem no código final** (12 de 63):
   - `encode.go:83-85`: publicar na tabela de vereditos a chave sem `strings.Clone` — a tabela passa a reter o
     bloco de textos do registro (68,3 MiB retidos com o logger ocioso depois de 1.000 registros de 60 KiB com
     chaves novas, contra 4,4 MiB); nenhum teste fixa que a tabela guarda cópias;
   - `encode.go:178`: `n > maxSecretKey` trocado por `>=` — o valor de um campo público some da linha; falta o
     caso de 128 letras numa chave com mais de 128 bytes;
   - `logger.go:271`: caminho rápido com `textBudget+1`, com `<`, ou desligado;
   - `encode.go:116`: `verdictSlots = 8192` (o teste usa a própria constante);
   - `encode.go:120`: `longKeyScan = 200` ou `1 << 30`;
   - `redact.go:361`: sem `trimDigits` em `isVisibleName` (a forma `key_path1` do comentário não tem teste);
   - `redact.go:151`: `splitGlued(words, false)` nas duas leituras;
   - `limits_test.go` sob `-race` (fila de 4 MiB): cobrar metade do texto sobrevive (8,3 MiB contra 20,1).
2. **Chave sem veredito: cópia de até 64 KiB por campo, em toda chamada** (`logger.go:292-293`,
   `encode.go:154-158`). Chaves de 65 a 128 bytes nunca ganham veredito, nem chaves com mais de 128 bytes cujas
   letras passam dos primeiros 4 KiB. Medido: `password_` + 60 letras com valor de 1 MiB → 73.920 B cobrados por
   chamada (com `password`: 336); 64 campos de 1 MiB com chaves sem veredito → 4,0 MiB alocados e cobrados por
   chamada, 128 a 363 µs (máximo 2,46 ms; no pai 2 µs); um registro de segurança assim é cobrado 4.194.304 (o
   teto) com carga real de 4.198.480, 4.176 B acima do teto da fila; registro DESCARTADO por memória com 64
   chaves de 1.000 separadores: 147 a 164 µs por chamada (pai 0,5 µs), porque a varredura vem antes da
   cobrança. E `docs/logging.md:243-244` diz que um nome com mais de 128 letras e dígitos "is always known as a
   secret": com 4.000 separadores e depois 129 letras o veredito é 0.
3. **`TestKeyVerdictSlots` pode não terminar** (`copy_test.go`, laço `for i := 0; ; i++`): com as duas posições
   iguais o teste roda até o tempo limite do `go test` em vez de reprovar.

## O que fazer

1. Testes que matam as oito mutações do achado 1 (os números documentados ficam fixos no teste, não a constante).
   Sob `-race`, o teste do teto de memória reprova também com a cobrança pela metade.
2. Nenhuma chave fica para sempre sem veredito: toda chave que `Log` pode receber tem, a partir do segundo
   registro (ou já no primeiro), uma decisão que evita copiar o valor que será redigido. A cobrança de um registro
   nunca passa do teto da fila, por nenhum byte, e a carga real nunca passa da cobrada. O registro descartado
   custa a mesma ordem do pai (a checagem de espaço vem antes de qualquer varredura proporcional ao tamanho das
   chaves). `Log` continua sem trava, com no máximo 1 alocação por registro aceito e 0 quando descarta, e a saída
   continua idêntica à de `de3bb7b` (os 684 registros do `zdump`, o `golden_test.go` e o conjunto de 2.000 casos
   de `zd48_test.go`). A frase da documentação fica verdadeira.
3. O laço do teste tem limite e mensagem.

## Critérios de aceite

- [ ] As mutações do achado 1 e a `kv-one-slot` morrem por falha de teste, em segundos.
- [ ] Os padrões do achado 2 medidos de novo: cobrança por chamada, alocação e tempo (macOS e Linux), com a
      comparação contra `de3bb7b` e contra `749f096^`; nenhum registro cobrado ou retido acima do teto.
- [ ] Saída idêntica à de `de3bb7b` nos três conjuntos; heap/cobrado ≤ 1 com população grande; pior caso com os
      quatro destinos travados ≤ 116 MiB.
- [ ] `go test -race -shuffle=on ./internal/log/`, `-cpu 1 -count=2` e `GOMAXPROCS=1`, em macOS e Linux; o tempo
      do pacote não sobe.
- [ ] As provas valem no commit entregue.
