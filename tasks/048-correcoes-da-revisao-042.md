---
id: "048"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 042

A revisão da 042 (`749f096`) aprovou a entrega com um achado médio (regressão) e três baixos. Material em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev042-work/` (`zrepro42_test.go`, `zdump_test.go`,
`dump-old.txt`, `dump-new.txt`, `o.txt`, `n.txt`, `more-new.txt`, `mut-results.txt`, `mutate42.py`, `mutate42b.py`).

## Achados

1. **Média — regressão: campos perdidos sem a marca `truncated`.** Um valor redigido consome o `textBudget` sem
   ser escrito (lidos N bytes, escritos 10: `[redacted]`); o mesmo vale para chave com mais de 128 letras. Os
   campos seguintes perdem chave e valor. `Log(..., "login failed", String("password", 70000 letras),
   String("user","alice"), Int("port",53), String("name","example.com."))` saía com os quatro campos e agora sai
   `"password":"[redacted]","":"","_2":53,"_3":""`. Em 684 registros comparados byte a byte com o commit pai, 36
   linhas diferem, todas por isso. Não vaza segredo; perde cliente e usuário justamente no registro com um
   cabeçalho `Authorization` ou `Cookie` grande. Regra: registro cortado leva `truncated` (D-0053) e a frase de
   `docs/logging.md:235`.
2. **Baixa — redação aberta além do pedido** (`redact.go:79-91`, `aboutWords`, `keyAboutWords`). Em relação a
   `5b31f25` passaram de redigido para visível nomes que a tarefa não pedia: resumos de chave secreta
   (`api_key_hash`, `apiKeyHash`, `secret_key_hash`, `private_key_hash`, `private_key_digest`, `master_key_hash`,
   `backup_key_hash`, `tsig_key_hash`, `api_key_fingerprint`), pedaços do segredo (`token_start`, `secret_start`,
   `password_start`, `api_key_start`, `key_start`, `cookie_start`, `jwt_start`, `otp_start`, `seed_start`,
   `token_left`, `password_left`) e cerca de 150 outros (`password_error`, `token_path`, `secret_user`,
   `master_key_path`, `UDNS_ADMIN_PASSWORD_PATH`, `session_id_length`...). Curiosidades: `proofs` visível e
   `proof` redigido; `waterproof` redigido; `encryption_object_key` visível.
3. **Baixa — `TestMemoryBoundedWithStuckDestination` não consegue mais falhar pelo heap**
   (`limits_test.go:282-372`): `generalMemory = 4 << 20` vale em toda execução (o relatório dizia só sob
   `-race`), e os 80 registros retêm no máximo 5,9 MiB contra um limite de 20 MiB.
4. **Baixa — mutações que sobrevivem:** `rotateRetry / 2` (`file.go:569`); `maxCachedKeys = 8192`
   (`encode.go:60`, o teste compara com a própria constante); `maxSecretKey = 129` (`redact.go:112`, falta o caso
   de 128 e 129 letras que a documentação promete); `textBudget = 2*MaxRecordSize` (nada fixa que não se copia
   além do que a linha mostra); desempate de `splitWord` (`redact.go:265`).

## O que fazer

1. A saída volta a ser idêntica, byte a byte, à do commit pai da 042 (`749f096^`) para os 684 registros de
   `zdump_test.go`, e para registros com valor redigido de 1 B a 1 MiB em qualquer posição, com chave longa, e com
   vários campos redigidos. O texto que não será escrito (valor de chave secreta; o excesso de uma chave longa)
   não é copiado nem cobrado além do que a linha mostra, e não gasta o orçamento dos campos seguintes. A decisão
   de redigir continua no despachante se for o caso; a forma é do implementador, mas `Log` continua sem trava,
   com no máximo 1 alocação por registro aceito e 0 quando descarta, e a razão heap/cobrado continua ≤ 1.
2. Regra "na dúvida, redige" (D-0053): voltam a ser redigidos todos os nomes do achado 2. As aberturas do item 6
   da tarefa 042 ficam restritas aos pares pedidos lá, sem generalizar por palavra: `hash`, `digest` e
   `fingerprint` não abrem nome que tenha palavra secreta; `start` e `left` só nos pares pedidos (`session_start`,
   `tokens_left`, `recovery_codes_left`). Compare a lista inteira de nomes (as das revisões 020, 024, 033 e as
   duas listas `o.txt` × `n.txt`) com `5b31f25`: só mudam de lado os nomes que a tarefa 042 pediu, e a tabela de
   `docs/logging.md` continua conferida pelo teste nos dois sentidos. Relate cada nome que ficar visível e não
   estava pedido, com o motivo.
3. `TestMemoryBoundedWithStuckDestination` volta a reprovar se o teto de memória falhar (registros suficientes
   para passar do limite sem o teto; prove com a mutação que desliga a cobrança), em tempo aceitável sob `-race`.
4. Testes para as cinco lacunas do achado 4; as mutações morrem.

## Critérios de aceite

- [ ] Comparação byte a byte com `749f096^` para o conjunto de `zdump_test.go`: 0 linhas diferentes além das
      mudanças intencionais da 042 (escape da zona), em macOS e Linux.
- [ ] Nenhum nome das listas de segredo das revisões 020, 024 e 033 fica visível; os nomes do achado 2 redigidos.
- [ ] `TestEntryChargeMatchesHeap` e os padrões da revisão 033: razão ≤ 1 com população grande; pior caso com os
      quatro destinos travados ≤ 116 MiB.
- [ ] `go test -race -shuffle=on ./internal/log/`, `-cpu 1 -count=2` e `GOMAXPROCS=1`, em macOS e Linux.
- [ ] As provas valem no commit entregue.
