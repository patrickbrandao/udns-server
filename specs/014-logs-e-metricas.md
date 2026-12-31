# 014 — Logs e métricas

Status: aprovada
Depende de: 001, 016

## Contexto

O servidor recebe milhares de consultas por segundo. Registrar eventos não pode atrasar respostas, nem durante um
ataque.

## Requisitos

- RF-01: escrever logs por uma fila circular em memória, descarregada por uma thread própria.
- RF-02: enviar para um ou mais destinos: arquivo, syslog local, syslog remoto, saída padrão e, na F17 (`D-0064`), **DNSTAP** (`fstrm` + Protobuf em Go puro) para o registro de consultas.
- RF-03: ligar o registro de consultas para o servidor todo, por prazo, ou por zona, por prazo ou sem prazo.
- RF-04: oferecer modo debug, com todas as requisições e respostas.
- RF-05: expor métricas Prometheus e verificação de saúde.
- RNF-01: com registro de consultas ligado e destino travado, o servidor mantém as metas de desempenho de
  [000](000-visao-geral.md).

## Comportamento

### Filas

- **Fila geral:** serviço, consultas e debug. Capacidade de 65536 registros.
- **Fila de segurança:** login, permissões, TSIG, sincronização recusada e auditoria. Capacidade de 4096 registros.
- Escrever na fila nunca bloqueia. Com ela cheia, o registro novo é descartado e contado.
- Cada fila tem também um teto de memória, e um registro tem no máximo 64 KiB (D-0053). O que passa do teto é
  descartado e contado; o registro maior é cortado, com marca.
- Cada destino tem a própria fila de saída: um destino lento não atrasa os outros.
- Ao encerrar, o servidor descarrega as filas por até 5 segundos.
- Auditoria e registros de acesso também são gravados no banco, por caminho próprio, e não dependem destas filas.

### Destinos

| Destino | Detalhes |
|---|---|
| Arquivo | um por tipo (`service.log`, `query.log`, `debug.log`), com rotação por tamanho e idade |
| Syslog local | soquete do sistema |
| Syslog remoto | RFC 5424, por UDP, TCP ou TLS |
| Saída padrão | uma linha JSON por registro |
| DNSTAP (F17, `D-0064`, somente `log.query`) | `AUTH_QUERY` e `AUTH_RESPONSE` via Frame Streams (`fstrm`) + Protobuf wire em Go puro zero-dependência, sobre Unix Domain Socket, TCP ou TLS/mTLS; respeita integralmente o liga/desliga sob demanda (`D-0038`) e a fila de saída não-bloqueante com descarte contabilizado |

Cada tipo de log pode ir para destinos diferentes. O padrão é a saída padrão para o serviço e o arquivo para
consultas e debug.

### Formato

JSON, uma linha por registro (NDJSON), com `time` (UTC), `level`, `type`, `msg`, `server` e campos próprios. Registro de
consulta: origem, porta, transporte, zona, nome, tipo, código de resposta, tamanho, duração, view e, opcionalmente na F13 (`D-0060`), `ecs` (prefixo cliente truncado no máximo em `/24` IPv4 ou `/56` IPv6, somente quando ECS estiver habilitado na zona).

Na F9 (D-0056), a API, a CLI e a interface web oferecem exportação dos registros de consulta em NDJSON e CSV com
filtros por zona, nome, tipo, código de resposta, transporte e intervalo de tempo.

### Registro de consultas

| Alcance | Prazo |
|---|---|
| Servidor todo | obrigatório, até 72 horas |
| Uma zona | opcional; pode ficar ligado sem prazo |

- Desligado por padrão. Só administradores ligam.
- A escolha por zona é sincronizada; a do servidor todo é local.
- A tela avisa enquanto houver registro ligado, porque ele guarda IPs.

### Modo debug

Registra todas as requisições e respostas DNS, com o conteúdo decodificado, e as da API, sem senhas, tokens,
corpos com segredos nem dados pessoais desnecessários (como e-mails de contas); corpos da API são sanitizados
antes de truncados em 16 KiB. Desliga sozinho em até 72 horas.

### Métricas

Em `/metrics`, na porta 2055, só em 127.0.0.1 por padrão. Prefixo `udns_`. No mínimo:

- consultas por transporte, tipo e código de resposta; tempo de resposta; respostas limitadas;
- estado da sincronização, atraso e última confirmação por servidor;
- edições por origem, conflitos e registros inativos;
- assinaturas a vencer e validade do certificado (`udns_tls_cert_*`, compartilhado por HTTPS e DoT);
- registros de log descartados, por fila e destino;
- último backup com sucesso, por destino;
- transferências AXFR/IXFR/XoT/XoQ (saída e entrada), envios de NOTIFY, tempo restante até expiração de zonas Secondary, contagem de membros de Catalog Zones e encaminhamentos de DNS UPDATE (F15, [019](019-transferencias-secundarias-e-catalogo.md));
- contadores operacionais adicionais (F17, `D-0064`): `udns_answers_without_aa_total` (delegações), `udns_responses_truncated_total`, `udns_socket_rx_errors_total`, `udns_socket_tx_errors_total` e gauge `udns_zone_memory_bytes` (quando métricas por zona estiverem ativas ou no total consolidado);
- certificados automáticos por zona/registro (F23, [025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`): `udns_zone_certificates_total{status}`, `udns_zone_certificate_expiry_seconds`, `udns_zone_certificate_issuance_total{profile,result}`, `udns_zone_certificate_delegation_checks_total{mode,result}` e `udns_zone_certificate_downloads_total{artifact,status}`.

Na F7 ([018](018-dot-e-doh.md)), os transportes `dot` e `doh` somam-se a `udp` e `tcp` nos logs de consulta e nas métricas DNS; na F14 (`D-0061`), acrescentam-se `doq` e `doh-h3`, e na F15 (`D-0062`), `xot` e `xoq` para transferências. Nomes de zona só entram em métricas se o operador ativar, para não criar séries demais. Na F17 (`D-0064`), a opção `metrics.inhibit_zero` permite omitir séries zeradas de tipos/rcodes pouco usados para reduzir cardinalidade no Prometheus.

### Saúde

`/healthz` responde se o processo está ativo; `/readyz`, se o DNS está respondendo com a cópia completa.

## Interfaces e contratos

Configuração em [016](016-configuracao-e-cli.md). Ligar e desligar pela API, pela tela ou pela CLI.

## Dados

Prazos e limites em [004](004-dados-e-retencao.md).

## Critérios de aceite

- [ ] Com cada destino travado, um por vez, as metas de desempenho se mantêm e os descartes são contados.
- [ ] Durante uma enxurrada de consultas, nenhum registro de segurança é perdido.
- [ ] Um teste confirma que senhas, tokens e chaves não aparecem em nenhum destino, inclusive em debug.
- [ ] O registro por prazo desliga sozinho, inclusive após reinício.

## Fora de escopo

- Envio de alertas, rastreamento distribuído e painéis prontos.

## Decisões relacionadas

D-0036, D-0038, D-0039, D-0060, D-0061, D-0062, D-0064, D-0074
