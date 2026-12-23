# D-0056 — PROXY Protocol, Unix Domain Sockets, Firewall DNS e exportação de query logs

Status: aceita
Data: 2026-12-23

## Contexto

O Capítulo 8 do relatório técnico de referência listou recursos de rede e operação compatíveis com o núcleo: PROXY Protocol v1/v2 (UDP/TCP), Unix Domain Sockets (HTTP/API/DoH), Firewall DNS na borda (`DropSilently`) e exportação NDJSON/CSV de logs de consulta.

## Decisão

Adotar PROXY Protocol v1/v2 em UDP e TCP (restrito a proxies confiáveis; DoT permanece direto conforme `018-dot-e-doh.md`), Unix Domain Sockets opcionais para HTTP/API/DoH, Firewall DNS local na borda (`dns.firewall` em YAML + `UDNS_*`, recarregável via `SIGHUP`, com descarte silencioso por CIDR, QTYPE e padrão de QNAME) e exportação NDJSON/CSV de registros de consulta via API, CLI e interface web.

## Motivo

Preserva o IP real de clientes atrás de balanceadores/proxies L4 (`D-0028`), simplifica implantação atrás de proxies locais via UDS, complementa o RRL contra abusos na borda seguindo `D-0030` (configuração local em YAML/env) e facilita auditoria e ingestão em SIEMs.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Liberar PROXY Protocol no DoT (alterando `018`): não selecionado na entrevista (2026-12-23).
- Gerenciar regras de Firewall DNS como entidade sincronizada no banco/API: preterido em favor de configuração local YAML/env (`D-0030`) na entrevista (2026-12-23).

## Consequências

- `003`, `005`, `009`, `014`, `016` e `018` são atualizadas para a fase F9.
