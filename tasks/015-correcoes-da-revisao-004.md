---
id: "015"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-11
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, docs/logging.md]
---

# Correções da revisão da tarefa 004

Achados da revisão do commit `2549a8e`. Os testes que reproduzem cada um estão, fora do repositório, em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev004_zz_review_test.go` (pacote `log`); se o arquivo não existir
mais, reproduza pelo texto abaixo.

## O que fazer

1. **Severidade média.** Registro perdido por erro de escrita conta como `Written`: o registro vai para um buffer e é
   contado; quando a descarga falha, o buffer é descartado e só `LastError` muda. Stdout com erro em toda escrita, 100
   registros: `Written:100 Failed:0`. `service.log` em `/dev/full`: idem. Disco cheio: linha truncada. Contar como
   `Failed` todo registro que não chegou ao destino, e não gravar linha parcial (specs/001 e 014: "descarta e conta").
2. **Severidade média.** Falha na rotação (`rename` com a pasta somente leitura) deixa o arquivo ativo crescer sem
   limite, e a idade deixa de valer: com `MaxSize` de 20000, `service.log` chegou a 632109 bytes. O limite de
   specs/004 ("7 dias ou 1 GB") vale sempre: sem conseguir rodar, parar de escrever e contar como `Failed`.
3. **Severidade média.** Um registro maior que o datagrama (UDP, ou syslog local `unixgram`) é tratado como falha de
   conexão: desconecta e espera 1 s ou mais, e os registros seguintes, inclusive os de segurança, viram `Failed`.
   Um registro grande pode vir de entrada externa. Respeitar o tamanho do datagrama (RFC 5426): truncar o registro de
   forma que continue JSON válido, com marca de truncado, sem derrubar o destino.
4. **Severidade baixa.** `Log` concorrente com `Shutdown` deixa registro na fila sem escrever nem contar (57 de 300
   iterações). Todo registro aceito é escrito ou contado como descartado.
5. **Severidade baixa.** `Shutdown` com contexto já vencido não fecha os destinos: sobram goroutines e o buffer não é
   descarregado nem o arquivo fechado.
6. **Severidade baixa.** As filas são limitadas em número de registros, sem limite de bytes: com um destino travado
   e registros de 64 kB, o heap cresceu 4,5 GB; uma mensagem de 64 MiB é codificada inteira. Limitar o tamanho de cada
   registro (truncando com marca) e a memória total das filas, de modo que o processo caiba nos 256 MB do contêiner
   (specs/003) com qualquer destino travado. O que não couber é descartado e contado.
7. **Severidade baixa.** A rede de `[redacted]` não cobre nomes comuns: `password_hash`, `passphrase`, `pwd`,
   `secret_key`, `tokens`, `cookies`, `session`, `session_id`, `privatekey`, `private-key`, `PrivateKey`, `apikey`,
   `x-api-key`, `key`, `tsig_key`, `master_key`, `dnssec_key`, `credentials`. Ampliar, sem diferenciar maiúsculas,
   hífen e sublinhado. Continua sendo rede de segurança: quem registra não passa segredo.
8. **Severidade baixa.** Campos com a mesma chave saem repetidos no JSON (`"user":"alice","user":"root"`). Garantir
   chaves únicas (a repetida ganha sufixo ou é recusada), inclusive contra os nomes reservados.
9. **Regra nova (D-0053).** Registros de segurança nunca são desligados em silêncio: com `log.service` vazio, vão para
   a saída padrão. Ao passar do limite conjunto de tamanho, os arquivos rotacionados de consulta e de debug são
   apagados antes dos de serviço e segurança, para que uma enxurrada de consultas não apague a auditoria.

A API pública do pacote é usada por `cmd/` (tarefa 005): mantenha-a compatível.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes; os de arquivo e de datagrama rodam também em Linux.
- [ ] Com um destino travado e registros grandes, o heap do processo fica abaixo de um limite fixado no teste.
- [ ] Para todo destino: registros aceitos = escritos + descartados + falhos, inclusive durante o `Shutdown`.
- [ ] Definition of Done (specs/002) atendida.
