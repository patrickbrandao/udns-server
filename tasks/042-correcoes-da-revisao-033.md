---
id: "042"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["038"]
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 033

Achados da revisão do commit `5b31f25`. A entrega foi aprovada: com textos próprios, nenhum padrão de registro
retém mais que o cobrado (razão máxima 1,000); nenhum nome de segredo esperado pelas specs chega a um destino sem
redação; pior caso medido de 82,4 MiB de heap com cerca de 113 MiB cobrados. Material do revisor (fora do
repositório; leia e reaproveite): `/private/tmp/claude-502/s/629229712361/scratchpad/rev033-work/` (`zrev033_test.go`, `zrev033b_test.go`,
`zrev033c_test.go`, `mutate33.py`, `mut-results.txt`).

## O que fazer

1. **Média.** Um texto que é visão de um bloco maior segura o bloco inteiro com cobrança mínima:
   `String("data", s[10:20])` com `s` de 1 MiB → 180 B cobrados por registro e 268 MiB de heap vivo com 256
   registros (razão 5.826); o mesmo para a mensagem; `strings.Builder` com folga: 1,29 a 1,58. Nenhuma chamada do
   produto faz isso hoje, mas o código de DNS vai registrar pedaços de pacotes. Regra (D-0053, "Textos dos
   registros de log"): o registro não retém memória de quem chama. O texto da mensagem e dos valores de texto (e
   de erro) é copiado na entrada para memória que pertence ao registro, cobrada pelo que o alocador entrega; a
   forma é sua (um bloco por registro, por exemplo), desde que o heap retido nunca passe do cobrado nos padrões
   da tabela do revisor e que `Log` continue sem bloquear. Meça o custo no caminho quente (`TestPerformance`:
   tempo e alocações por evento, antes e depois) e relate; se o teste fixa zero alocações em `Log`, o novo número
   fixo é o menor que a regra permite, com a justificativa no commit. Os tetos e as capacidades não mudam; refaça
   a tabela de `docs/logging.md` com a cobrança nova.
2. **Baixa.** Chaves criadas em tempo de execução são cobradas a menos (64 chaves de 9 B por registro: razão 1,09)
   e ocupam o cache de redação. Ou entram na cópia do item 1, ou o contrato de `Field` (comentários de `String`,
   `Log`, `Err` e `doc.go`) diz que a chave é uma constante do código, e um teste fixa o que acontece com chave
   dinâmica (cobrança e limite do cache).
3. **Média.** "Linha de até 450 bytes e até 10 campos" promete mais do que o código garante: o pior registro com
   esses números custa 1.122 B na entrada (59.811 de 65.536 na geral; 3.738 de 4.096 na de segurança), e um
   registro de consulta real com nome de 150 caracteres (linha de 460 B) custa 1.032 B (65.027 de 65.536). Regra
   (D-0053, "Registro típico", texto novo): o registro típico é o de uma consulta ou de um login com os campos de
   specs/014, com nome consultado de até 100 caracteres (IPv6 por extenso, zona de 30 caracteres; linha de cerca
   de 410 bytes). Cada teto comporta a capacidade inteira da fila com ele. `docs/logging.md` troca a frase geral
   por essa, e a tabela passa a mostrar registros de consulta reais (nome de 64, 100, 150 e 253 caracteres:
   linha, cobrança, quantos cabem em cada fila), recalculada por teste a partir do código. Os testes de capacidade
   usam o registro de consulta e o de login reais, não o preenchimento num único valor.
4. **Baixa.** `TestShutdownFlushesEverything` (`logger_test.go:168-203`) depende do escalonador: põe 10.000
   registros gerais num destino cuja parte geral comporta 8.192; falhou em 5 de 5 execuções com um processador
   (`GOMAXPROCS=1`, `-cpu 1`) e uma vez sob carga. Corrigir o teste (quantidade dentro do que as filas comportam,
   ou destino que consome) sem afrouxar o que ele prova: tudo o que foi aceito é escrito no encerramento.
5. **Baixa.** Nomes de segredo ainda visíveis (`redact.go`):
   - colados com a palavra secreta no início: `passhash`, `pwhash`, `pwdhash`, `adminpass`, `keypem`,
     `keymaterial`, `keydata`, `keybytes`, `keyvalue`, `secretvalue`, `tokenvalue`, `tokenhash`, `tokenprefix`,
     `eabhmac`, `keypair`, `authcode`;
   - finais que podem carregar o segredo: `token_set`, `secret_set`, `session_set`, `cookie_set`, `password_used`,
     `token_used`, `key_used`, `token_result`, `key_result`, `secret_result`, `password_result`, `session_state`,
     `token_state`, `auth_state`;
   - prefixo `is`/`has` seguido de nome que carrega valor (`has_secret_value`, `is_token`): só fica visível quando
     o resto do nome não termina em palavra de valor;
   - caixa alternada (`pASSWORD`, `PaSsWoRd`, `sECRET`): a documentação diz "in any case";
   - não ASCII: só letras e dígitos (Unicode) contam como parte da palavra; U+200B e demais separam;
   - `proof` e `channel_proof` (prova do segredo do grupo, D-0012) passam a ser redigidos.
   Ficam visíveis por decisão: `tsig_mac`, `nsec3_salt`, `ds_digest`, `nonce`.
6. **Baixa.** Redação em excesso de nomes prováveis das próximas fases; passam a ficar visíveis, sem abrir nenhum
   nome do item 5 nem das listas das revisões 020 e 024:
   - fatos sobre a chave, coerentes com os já visíveis: `key_path`, `key_dir`, `key_length`, `key_len`, `key_alg`,
     `key_algo`, `key_ttl`, `key_flags`, `key_status`, `key_role`, `key_error`, `key_fingerprint`, `key_digest`,
     `key_hash`;
   - chave pública: `public_key`, `pubkey`, `public_key_pem`, `DNSKey`, `dnsKey`, `dns_key`;
   - nomes de chave que não são segredo: `config_key`, `unknown_key`, `duplicate_key`, `missing_key`, `object_key`,
     `s3_key`, `backup_object_key`, `cache_key`, `rate_limit_key`;
   - tokens e contas: `token_zones`, `token_role`, `token_owner`, `token_user`, `auth_user`, `auth_scheme`,
     `session_user`, `tokens_left`, `token_bucket`;
   - `secret_rotated`, `secret_rotation`; `session_timeout`, `session_ttl`, `session_start`, `session_max`,
     `session_idle`, `sessions_active`, `active_sessions`; `password_policy`, `password_length`,
     `password_min_length`, `password_attempts`, `recovery_codes_left`; `cookie_domain`, `cookie_path`;
     `private_network`, `private_address`, `private_addr`.
   Continuam redigidos: `key` sozinho, `challenge_token`, `key_authorization`. Na dúvida, redige.
   `docs/logging.md` diz que um nome com mais de 128 letras e dígitos é sempre redigido.
7. **Baixa.** Mutações que sobrevivem (13 de 78; lista em `mut-results.txt`): slice de campos cobrado por `len` em
   vez de `cap` e sem o cabeçalho de ponteiros (falta caso com 16 campos); em `redact.go`, sem caso de teste:
   `turnkey`, `lackey`, final `files`, o `s` sozinho depois de sigla (`IDs`), `recoverycodes`, `pairing`,
   `verify`, dígitos na palavra de flag e na final (`has1_x`, `key_id2`). `TestRedactionListsInDocs` passa a
   provar os dois sentidos (toda palavra das listas da documentação está no código, e vice-versa), por lista e não
   por ocorrência em qualquer ponto do arquivo.

Acréscimo (revisão da tarefa 038, commit `cb2b109`, todos baixos; enviado por mensagem ao agente em 2026-12-12):

8. Mutações de `removeStaleProbe` que sobrevivem: tirar o teste de arquivo regular (falta caso de FIFO vazio e
   antigo) e `staleProbeAge` de 59 s e 61 s (faltam casos na fronteira).
9. `pruneAge`: um nome rotacionado trocado por pasta não vazia faz o `Remove` falhar, e o `break` deixa de expirar
   por idade os rotacionados seguintes (medido: arquivo de 8 h com `max_age` de 7 h continuou na pasta). Uma falha
   ao apagar um nome não impede de apagar os demais vencidos (specs/004).
10. `docs/logging.md`: linha com 163 caracteres; o `.editorconfig` pede no máximo 120.

## Critérios de aceite

- [ ] Os padrões da tabela do achado 1 (substring de 4 KiB, 64 KiB e 1 MiB; mensagem; dois substrings; `Builder`)
      ficam com heap retido ≤ cobrado, em macOS e Linux.
- [ ] As quatro filas comportam a capacidade inteira com o registro de consulta de nome de 100 caracteres e com o
      registro de login; a tabela da documentação é conferida por teste.
- [ ] `go test -cpu 1 -count=3 ./internal/log/` e `GOMAXPROCS=1 go test ./internal/log/` passam.
- [ ] Cada nome dos itens 5 e 6 tem caso de teste, em snake, kebab, colado, camelCase e MAIÚSCULAS.
- [ ] As mutações do item 7 passam a reprovar.
- [ ] O pacote não fica mais lento que hoje no `make check`; `make check` passa; Definition of Done atendida.
