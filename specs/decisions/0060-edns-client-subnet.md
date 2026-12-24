# D-0060 — EDNS Client Subnet (RFC 7871) opt-in para Views e GeoIP

Status: aceita
Data: 2026-12-24

## Contexto

Em `005`, `017` e `D-0055`, o EDNS Client Subnet (ECS, RFC 7871) havia sido deixado fora de escopo, fazendo com que Views por IP e por país usassem apenas o IP do resolvedor recursivo. Em entrevista de revisão de RFCs (2026-12-24), o usuário decidiu reabrir esse limite para melhorar a precisão de Views/GeoIP públicos mantendo proteção contra vazamento de views privadas e preservação de privacidade.

## Decisão

Implementar **EDNS Client Subnet (RFC 7871)** como recurso **opt-in por zona e por view**, aplicável apenas a views públicas (nunca avaliado em views marcadas como privadas/internas). O prefixo recebido do cliente é truncado no máximo em `/24` (IPv4) e `/56` (IPv6) para avaliação e eventual registro no query log sob demanda. A resposta inclui opção ECS com `SCOPE PREFIX-LENGTH` derivado da rede da view ou do prefixo da base MMDB correspondente (ou `0` quando `SOURCE PREFIX-LENGTH = 0` ou a zona não usa ECS).

## Motivo

Permite roteamento geográfico e por rede preciso mesmo atrás de resolvedores públicos globais com ECS (como Google Public DNS), sem permitir falsificação de acesso a views de split-horizon privado e respeitando minimização de dados pessoais (`004`).

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter ECS fora de escopo: limita a eficácia de GeoIP na F6 diante de resolvedores públicos globais.
- Habilitar ECS por padrão em views GeoIP ou em views privadas: risco de spoofing de IP de origem em ambientes split-horizon.
- Aceitar e registrar prefixos até `/32` (IPv4) e `/128` (IPv6) sem truncamento: exposição desnecessária de endereço individual de usuário final.

## Consequências

- `specs/005-protocolo-dns.md`, `specs/017-views-e-geoip.md`, `specs/004-dados-e-retencao.md`, `specs/009-api-http.md` e `specs/014-logs-e-metricas.md` são atualizadas para especificar o comportamento ECS, a marcação de view privada e a retenção do campo `ecs` no query log.
- DNSSEC continua integralmente pré-assinado por view, sem assinatura na consulta.
- RRL continua baseado no endereço do cliente de transporte (resolvedor), não no prefixo ECS.
- A entrega entra na fase **F13** (`0.9.0`).
