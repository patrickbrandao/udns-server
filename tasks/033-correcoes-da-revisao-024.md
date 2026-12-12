---
id: "033"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["028"]
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 024

Achados da revisão do commit `70da1aa`. Os oito itens da tarefa 024 estão corrigidos e nenhum segredo chega a um
destino pelos nomes de campo que as specs levam a esperar. Um achado é de severidade média (item 1).

## Regra (D-0053, "Tetos de memória por registro típico")

Os tetos ficam como estão (64 MiB, 4 MiB e, por destino, 8 MiB e 4 MiB; 116 MiB no pior caso). A memória cobrada por
registro é a que ele de fato retém, e é maior que a linha escrita. Cada teto comporta a capacidade da fila com o
registro típico: linha de até 450 bytes e até 10 campos. Com registros maiores a memória enche antes da contagem, e o
excesso é descartado e contado.

## O que fazer

1. **Média.** Nenhuma das quatro filas comporta a capacidade com linhas de 1 KiB: uma linha de 1024 bytes com os
   campos de consulta custa 1570 bytes na fila de entrada (42744 aceitos de 65536; 2671 de 4096 na de segurança) e
   1104 bytes nas de saída (7598 de 8192; 3799 de 4096). A maior linha que ainda permite a capacidade inteira é de
   478 bytes na entrada com 10 campos, 678 com 6, e 896 nas saídas. Os tetos não sobem (regra acima). Alinhar o
   código, os testes e `docs/logging.md` à regra: os testes de capacidade provam as quatro capacidades com o registro
   típico da regra (linha de 450 bytes, 10 campos), além do registro de 1 KiB "como cobrado" que já existe; a
   documentação traz a tabela do que cabe em cada fila por tamanho de linha e número de campos, com valores medidos.
2. **Baixa.** Nas filas de entrada a memória retida passa do cobrado por percentual: a cobrança soma o `len` das
   strings e o alocador arredonda para a classe de tamanho. Com a fila geral cheia (teto de 64 MiB), o heap vivo
   chega a 79,8 MiB com um valor de 32769 bytes por registro (1,25 vez o cobrado), 74,5 MiB com valores de 4097 bytes,
   70,9 MiB com 64 campos de 33 bytes. Cobrar pelo que o alocador de fato entrega, de modo que o retido nunca passe
   do cobrado por mais que uma margem fixa pequena, e provar por medida de heap nos padrões da revisão.
3. **Baixa.** Nomes plausíveis de segredo que não são redigidos: compostos sem separador terminados em `key`
   (`privkey`, `tsigkey`, `masterkey`, `backupkey`, `accesskey`, `s3key`); sigla seguida de minúscula, dividida errado
   (`TSIGkey`, `APIkey`); com dígito no fim (`key1`, `token1`, `secret2`); e `pem`, `creds`, `cred`, `psk`, `pw`,
   `user_pw`, `passcode`, `sessions`, `recovery_code`, `invite_code`, `reset_code`, `otp_code`,
   `verification_code`, `session_ticket`. Passam a ser redigidos. Continuam visíveis: `hash` sozinho, `code` sozinho,
   `rcode`, `dnskey`, `keytag`, `monkey` e os demais da tabela da tarefa 024.
4. **Baixa.** Redação em excesso de nomes úteis ao diagnóstico: `key_file`, `https.key_file`, `key_algorithm`,
   `key_type`, `key_size`, `key_bits`, `key_state`, `key_created`, `key_usage`, `auth_method`, `auth_result`,
   `auth_failed`, `auth_ok`, `auth_zone`, `token_expires`, `token_scope`, `token_last_used`, `password_set`,
   `password_expired`, `secret_version`, `session_expires`, `private_ip`, `pass_through`. Passam a ficar visíveis, por
   palavra final que indica um fato sobre o segredo. `token_prefix` continua redigido, salvo se specs/010 definir o
   prefixo do token como identificador público.
5. **Baixa.** `docs/logging.md` passa a dizer que a redação é por nome: um segredo posto num campo de nome inocente
   (`value`, `header`, `url`, `error`) é escrito como está, e quem registra é responsável por não pôr segredo ali.
6. `writerSink.close` chamado com o corte na escrita do próprio `close` não põe o `\n` final; pelo `Logger` isso não
   acontece hoje. Cobrir o caso, para não depender da ordem das chamadas.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes; as tabelas dos itens 3 e 4 viram casos de teste.
- [ ] Medida de heap com as filas cheias, por padrão de registro, antes e depois; os 116 MiB continuam verdadeiros.
- [ ] Definition of Done (specs/002) atendida.
