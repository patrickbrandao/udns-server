# D-0028 — Portas diretas, redirecionadas ou atrás de proxy

Status: aceita
Data: 2026-12-11

## Contexto

O servidor roda direto no host, em Docker e, na parte HTTP, atrás do Traefik.

## Decisão

HTTP e HTTPS funcionam direto em 80 e 443, em portas alternativas (2080 e 2443) ou atrás de proxy reverso. DNS em 53 e 853 é sempre direto, aberto no host ou redirecionado pelo Docker. No contêiner, o processo escuta em 2053, 2853, 2080, 2443 e 2054. Pastas: `/etc/udns/server` e `/var/lib/udns/server/` no host; `/data/` no contêiner.

## Motivo

Pedido do usuário: cobrir os modos comuns de instalação.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Obrigar a rede do host no Docker: impede quem prefere portas redirecionadas.
- Obrigar portas publicadas: pode esconder o IP de origem e quebrar views.

## Consequências

- Exceção ao padrão de contêineres: o host publica portas abaixo de 1024, porque o DNS exige a 53.
- O IP do cliente por cabeçalho só vale se vier de proxy listado na configuração; por padrão, nenhum.
- A documentação recomenda a rede do host para quem usar views.
