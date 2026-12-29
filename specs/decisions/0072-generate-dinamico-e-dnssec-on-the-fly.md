# D-0072 — Diretiva `$GENERATE` dinâmica direto ↔ reverso e DNSSEC on-the-fly RFC 4470

Status: aceita
Data: 2026-12-28
Emenda: D-0016, D-0057

## Contexto

O `Auto-PTR` da F11 (`D-0057`) cobria apenas `PTR` simples em zonas reversas sem DNSSEC, não suportava sintaxe `$GENERATE` do BIND nem geração vinculada de registros diretos (`A`/`AAAA`) e reversos (`PTR`). O usuário solicitou suporte completo a `$GENERATE` direto e reverso com vinculação automática bidirecional sem popular a zona, precedência absoluta de registros explícitos sem duplicação e reabriu explicitamente `D-0057` para suportar DNSSEC também em zonas com `$GENERATE` dinâmico de faixas ilimitadas.

## Decisão

Adotar regras `$GENERATE` dinâmicas pré-compiladas em $O(1)$ (sintaxe BIND completa + modo bloco CIDR IPv4/IPv6) sem popular a zona, com vinculação automática bidirecional direto ↔ reverso (`linked_pair`) e precedência estrita de registros explícitos sem duplicação — com `suppress_paired_override: true` por padrão (quando um `PTR` explícito substitui um destino do `$GENERATE`, o `A`/`AAAA` sintético órfão pareado também é suprimido automaticamente, configurável por regra). Reabrir `D-0057` e emendar `D-0016`/`006-dnssec.md` exclusivamente para zonas com síntese dinâmica (`$GENERATE` ou `Auto-PTR`) + DNSSEC ativo: essas zonas passam a suportar **assinatura DNSSEC *on-the-fly* na consulta** para registros sintetizados e provas negativas via **Minimally Covering NSEC (RFC 4470 — White Lies)**, protegidas por cache LRU limitado em memória e limitador dedicado de taxa de assinaturas por CPU/origem contra ataques *water torture*. Zonas sem síntese dinâmica preservam 100% o modelo de pré-assinatura total (`NSEC3`/`NSEC`) de `006-dnssec.md`.

## Motivo

Permite atender blocos massivos (inclusive IPv4 `/16` e IPv6 `/48`–`/64`) com FCrDNS automático, zero explosão de banco/RAM e validação DNSSEC completa sem quebrar a pré-assinatura de zonas estáticas.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Restringir `$GENERATE` a zonas sem DNSSEC ou limitar a expansão estática de 4.096 registros: rejeitada explicitamente pelo usuário na entrevista de 2026-12-28 ao reabrir `D-0057`.
- Manter o `A`/`AAAA` sintético órfão ativo por padrão quando o usuário cria um `PTR` explícito divergente (`suppress_paired_override: false` como padrão): quebraria consistência FCrDNS por padrão (permanece disponível apenas como opção por regra).

## Consequências

- Cria a spec `023-generate-dinamico-direto-e-reverso.md` (fase F21, versão `0.18.0`).
- Emenda `D-0016` e `D-0057` e atualiza `000`, `004`, `005`, `006`, `007`, `009`, `011`, `012`, `016`, `019` e `PLAN.md`.
- Zonas com `$GENERATE`/`Auto-PTR` + DNSSEC ativo operam com RFC 4470 NSEC dinâmico (em vez de cadeia NSEC3 completa), mantêm a chave privada CSK ativa em memória para assinatura sob demanda com cache LRU e limitador de taxa de CPU, e limpam a chave com `clear()` ao desativar ou encerrar (`D-0064`).
