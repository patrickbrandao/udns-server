# D-0057 — Produtividade de zonas, DNS UPDATE granular, Weighted RR, Auto-PTR e Templates

Status: aceita
Data: 2026-12-23

## Contexto

O Capítulo 8 do relatório técnico de referência listou recursos de produtividade e roteamento avançado (enable/disable de zonas e registros, comentários por RRset, `ExpiryTtl`, clonagem de zona, helper PEM→TLSA, auto-hints `SVCB`/`HTTPS`, sincronização opcional de `PTR` em `A`/`AAAA`, DNS UPDATE granular, DDNS HTTP `request-ip`, Weighted Round Robin, Auto-PTR dinâmico e Zone Alias/Templates).

## Decisão

Incorporar todos esses recursos nas fases F10 e F11 mantendo compatibilidade estrita com DNSSEC pré-assinado (`006-dnssec.md`):
- Registros desabilitados são omitidos da zona assinada; `ExpiryTtl` dispara um lote normal de remoção (sincronizado via HLC e restaurável no histórico), com linha própria em `004-dados-e-retencao.md`.
- DNS UPDATE mantém o preset ACME (`_acme-challenge` TXT) e adiciona regras opcionais `(padrão de nome, tipos permitidos)` em chaves TSIG e tokens de API; DDNS HTTP aceita `request-ip` em `A`/`AAAA`.
- Weighted Round Robin pré-assina cada candidato/pool em zonas com DNSSEC e sorteia diretamente em `[0, totalWeight)` com CSPRNG.
- Auto-PTR dinâmico opera exclusivamente em zonas reversas sem DNSSEC.
- Zone Alias e Templates (Default Records) são sincronizados no cluster e pré-compilados em memória.

## Motivo

Entrega toda a produtividade operacional do Capítulo 8 sem comprometer a arquitetura multi-master P2P, a assinatura pré-gerada de `006` nem a ausência de parsing no hot path.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Assinatura DNSSEC on-the-fly para Auto-PTR dinâmico: rejeitada para preservar `006-dnssec.md`.

## Consequências

- `004`, `006`, `007`, `008`, `009`, `011`, `012`, `013` e `017` são atualizadas para as fases F10 e F11.
