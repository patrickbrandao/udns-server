# D-0064 — DNSTAP em Go puro, métricas otimizadas, CLI operacional e higiene de segredos

Status: aceita
Data: 2026-12-24

## Contexto

A análise comparativa contra o NLnet Labs NSD destacou recursos de observabilidade, integração operacional e segurança em memória amplamente adotados em servidores DNS autoritativos de produção: telemetria DNSTAP, contenção de cardinalidade no Prometheus, validação/estimativa offline na CLI, notificação de prontidão para systemd e limpeza explícita de buffers com segredos. Em entrevista (2026-12-24), o usuário aprovou esses recursos para a fase **F17** (`0.13.0`).

## Decisão

1. **Exportação DNSTAP (`014`, `016`, `004`):** adicionar `dnstap` como destino adicional de `log.query`, emitindo mensagens `AUTH_QUERY` e `AUTH_RESPONSE` sobre Unix Domain Socket, TCP ou TLS/mTLS.
   - **Governança (`D-0038`):** permanece integralmente vinculado ao controle sob demanda do registro de consultas (desligado por padrão; teto de 72 h no modo global; opcionalmente contínuo por zona; aviso na interface; fila não-bloqueante com descarte contabilizado).
   - **Implementação:** o framing Frame Streams (`fstrm`) e o encoder Protobuf wire do subconjunto `Dnstap` serão escritos em **Go puro sem novas dependências externas** (zero CGO, sem `google.golang.org/protobuf` nem `golang-framestream`).
2. **Métricas Prometheus otimizadas (`014`, `016`):** adicionar `metrics.inhibit_zero` (omite séries zeradas de tipos/rcodes pouco usados para evitar explosão de cardinalidade) e novos contadores/gauges (`answers_without_aa`, `truncated`, `rx_failed`, `tx_failed` e `zone_memory_bytes`).
3. **CLI operacional e systemd (`003`, `006`, `016`):**
   - `udns-server zone check <arquivo>`: validador offline de arquivos de zona/importação sem precisar de servidor em execução.
   - `udns-server zone mem <zona|arquivo>`: estimativa de uso de memória por zona (alinhada ao requisito de memória de [006](../006-dnssec.md)).
   - `udns-server completion bash|zsh`: geração de script de autocompletar de shell.
   - Notificação de prontidão `sd_notify` (`READY=1` via `NOTIFY_SOCKET` em Go puro, sem `libsystemd`) para uso com `Type=notify` no systemd.
4. **Higiene de segredos em memória (`003`, `006`, `007`):** zeragem explícita (`clear()`) de buffers `[]byte` temporários contendo chaves privadas DNSSEC, segredos TSIG, `master.key` e `backup.key` imediatamente após o uso.

## Motivo

Oferece telemetria padrão da indústria DNS (compatível com Vector, FluentBit, ClickHouse e Wireshark) sem violar a política de privacidade de `D-0038` nem inflar o binário com dependências externas, melhora a ergonomia operacional em produção e reduz exposição de material criptográfico em dumps de memória.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- OCSP Stapling para DoT e HTTPS: descartado por baixa prioridade após a descontinuação de OCSP pela Let's Encrypt.
- DNSTAP como stream contínuo independente do controle sob demanda de `D-0038`: preterido para manter governança única de privacidade/IPs em `log.query`.
- Usar pacotes Go de terceiros (`google.golang.org/protobuf` + `golang-framestream`) para DNSTAP: preterido em favor de encoder wire + framing `fstrm` em Go puro zero-dependência.

## Consequências

- Cria-se a fase **F17** (`0.13.0`) em [PLAN.md](../PLAN.md).
- Atualizam-se `003`, `004`, `006`, `007`, `014` e `016`.
