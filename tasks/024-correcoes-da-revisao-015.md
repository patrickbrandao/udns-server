---
id: "024"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["020"]
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 015

Achados da revisão do commit `bcb5cc9`. Os nove itens da tarefa 015 estão corrigidos e não resta falha de segurança
aberta. O primeiro achado é de severidade média; os demais, baixa.

## O que fazer

1. **Média.** Depois de uma rajada de registros grandes, os buffers de até 8 KiB voltam ao pool e são reusados por
   registros pequenos; `recordSize` (`output.go`) cobra `cap(r.buf)`, cerca de 8272 bytes por registro, e a parte de
   segurança da fila de saída passa a caber 253 registros em vez de 4096 (3747 de 4000 descartados no macOS). O mesmo
   vale para a parte geral. specs/014: "durante uma enxurrada de consultas, nenhum registro de segurança é perdido".
   A cobrança reflete o tamanho do registro, e a memória de fato retida continua limitada pelo teto.
2. Chaves repetidas custam tempo cúbico no despachante (`appendKey`/`repeated`, `encode.go`): 2000 campos com a mesma
   chave levam 8,7 s, contra 7,7 ms com chaves distintas, e a fila descarta enquanto isso. Limite de campos por
   registro (64; o excedente é cortado, com a marca `"truncated":true`) e custo no máximo quadrático dentro do limite.
3. As chaves `"\xff"` e `"�"` saem duplicadas no JSON, porque a comparação usa a forma antes da codificação.
   Comparar a forma escrita.
4. Redação por nome de campo: casar por palavra (separadores e mudança de caixa), não por trecho.
   - Redigir: `secret_value`, `secret_b64`, `secret_hash`, `token_value`, `token_hash`, `token_plain`, `key_data`,
     `key_material`, `key_hex`, `cookie_value`, `keys`, `api_keys`, `auth`, `basic_auth`, `auth_header`, `jwt`, `otp`,
     `totp`, `pin`, `hmac`, `private`, `seed`, `pass`, `sid`, `xsrf`, além de tudo o que já é redigido.
   - Não redigir: `dnskey`, `cdnskey`, `monkey`, `hockey`, `has_password`, `password_changed`, `password_age_days`,
     `credential_id`, e os que já passam (`key_id`, `key_tag`, `zone_key_tag`, `token_id`, `session_count`,
     `key_name`, `tsig_key_name`). Dados públicos do DNS (`signature`, `sig`, `mac`) não são redigidos.
   - `cmd/udns-server` registra a lista de chaves da configuração no campo `keys`: se a regra nova o redigir, relate à
     sessão principal em vez de alterar `cmd/` ou abrir exceção.
   - A tabela inteira vira teste. `docs/logging.md` descreve a regra.
5. O critério de specs/014 ("um teste confirma que senhas, tokens e chaves não aparecem em nenhum destino, inclusive
   em debug") só tem teste no codificador. Teste com os quatro tipos de log e os quatro destinos (saída padrão,
   arquivo, syslog local e remoto), lendo o que chegou a cada um.
6. Uma enxurrada de consultas ainda apaga arquivos de serviço: sem rotacionado de consulta ou debug para apagar,
   `makeRoom` (`file.go`) apaga o mais antigo de serviço. Regra (D-0053): consulta e debug nunca causam a exclusão de
   arquivo de serviço ou de segurança; sem espaço, o registro de consulta ou debug é descartado e contado.
7. Com o `rename` falhando, o servidor para de escrever ao atingir `max_age`, mas os registros vencidos ficam no
   arquivo ativo (30 h com `max_age` de 7 h). Regra (D-0053): o prazo de specs/004 vale também quando a rotação
   falha; o arquivo ativo vencido é truncado.
8. Na saída padrão, a linha parcial deixada por uma escrita interrompida é encerrada com `\n` também no fechamento.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes da correção.
- [ ] `go test -race -shuffle=on -count=5 ./internal/log/` passa, em macOS e em Linux.
- [ ] Definition of Done (specs/002) atendida.
