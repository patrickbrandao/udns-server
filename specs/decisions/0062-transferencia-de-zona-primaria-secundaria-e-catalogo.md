# D-0062 — Transferência de zona (Primary e Secondary), Update Forwarding e Catalog Zones

Status: aceita
Data: 2026-12-24

## Contexto

Em `D-0003` e `D-0055`, transferências de zona (AXFR, IXFR, NOTIFY, XoT, XoQ), zonas secundárias (EDNS EXPIRE) e Catalog Zones estavam fora de escopo, pois o grupo `udns-server` sincroniza exclusivamente via protocolo P2P próprio (`008`). Em entrevista de revisão de RFCs (2026-12-24), o usuário reabriu explicitamente esse limite para permitir interoperabilidade completa com servidores DNS externos tanto como **Primary** quanto como **Secondary**.

## Decisão

Implementar o conjunto completo de transferência de zonas e catálogo definido na [019](../019-transferencias-secundarias-e-catalogo.md):
1. **Saída (Primary):** **AXFR (RFC 5936)**, **IXFR (RFC 1995)** com fallback automático para AXFR, **DNS NOTIFY (RFC 1996)** com debounce/retry, **XoT (RFC 9103, TCP/TLS 853, ALPN `dot`)** e **XoQ (RFC 9250, UDP/QUIC 853, ALPN `doq`)**. Seguro por padrão: transferências recusadas (`REFUSED`) até configurar `allow_transfer` (CIDR e/ou TSIG) na zona; TCP/53 permitido quando explicitamente autorizado na ACL. Serial SOA de zonas primárias passa a ser estritamente monotônico (`max(unix_sec, prev_serial + 1)`).
2. **Entrada (Secondary):** configuração da zona secundária (primários, protocolo TCP/TLS/QUIC, TSIG, ACL de NOTIFY, ZONEMD e política de encaminhamento) sincronizada via P2P; **RRsets transferidos, estado DNSSEC recebido e timers `Refresh`/`Retry`/`Expire` ficam locais em cada nó**, puxados independentemente do Primary externo. Suporte a **EDNS EXPIRE (RFC 7314)** e **Update Forwarding (RFC 2136)** de zonas Secondary para o Primary externo (TCP/TLS/QUIC).
3. **Catalog Zones (RFC 9432 v2):** suporte aos papéis **Producer** e **Consumer** usando exclusivamente propriedades padrão da RFC 9432 v2 (`version="2"`, `<unique-id>.zones`, `coo`, `group` mapeado para perfis locais), sem extensões proprietárias.

## Motivo

Habilita interoperabilidade total com infraestruturas heterogêneas (BIND, NSD, Knot, PowerDNS, provedores anycast externos) preservando a arquitetura multi-master P2P sem SPOF para zonas primárias e evitando conflitos HLC/serial em zonas secundárias ao manter os dados transferidos locais por nó.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter AXFR/IXFR/NOTIFY/Secondary/Catalog fora de escopo: o usuário decidiu explicitamente reabrir `D-0003` e `D-0055`.
- Sincronizar RRsets transferidos de zonas Secondary pelo P2P: cria conflitos de serial/HLC entre nós puxando do mesmo Primary externo e quebra a semântica local de `EDNS EXPIRE`.
- Recusar DNS UPDATE em zonas Secondary sem Update Forwarding: o usuário optou por encaminhar atualizações autorizadas ao Primary externo.
- Adotar extensões proprietárias `*.ext.*` do Technitium em Catalog Zones: preterido em favor de interoperabilidade estrita com RFC 9432 v2 (`group` mapeado localmente).
- Proibir AXFR/IXFR por TCP/53 mesmo com ACL explícita: preterido em favor do modelo seguro por padrão (`REFUSED` sem ACL, permitindo TCP/53, XoT ou XoQ conforme configurado na zona).

## Consequências

- Cria-se a especificação dedicada [019-transferencias-secundarias-e-catalogo.md](../019-transferencias-secundarias-e-catalogo.md).
- Atualizam-se `000`, `004`, `005`, `007`, `009`, `013`, `014`, `016` e `018` para cobrir seriais estritamente monotônicos, retenção de histórico IXFR, tabelas locais de Secondary, Update Forwarding e métricas/CLI.
- A entrega entra na fase **F15** (`0.11.0`), após a fundação QUIC da **F14**.
