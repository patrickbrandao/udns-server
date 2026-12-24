# D-0003 — Produto, MVP e limites

Status: aceita
Data: 2026-12-11

## Contexto

Era preciso separar o que forma a primeira versão do que vem depois.

## Decisão

Servidor DNS somente autoritativo, de código aberto, em binário único, para domínios públicos e DNS reverso. MVP: DNS por UDP e TCP, DNSSEC, sincronização, ACME DNS-01, API, web, CLI e MCP. Depois: views por IP e por país, DoT e DoH.

## Motivo

DNSSEC e sincronização são as partes de maior risco e definem o produto, então entram cedo.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Atender apenas nomes internos: o foco são domínios públicos e reversos.
- MVP sem DNSSEC: os domínios públicos precisam de assinatura desde o início.
- MVP de um só servidor: deixaria por último a parte que define o produto.
- Todos os recursos no primeiro lançamento: sem entregas intermediárias.
- Importação por arquivo de zona ou AXFR no MVP: o cadastro é feito pela interface ou pela API.

## Consequências

- Fora do projeto: recursão e cache. *(Nota 2026-12-24: os limites originais de DNS sobre QUIC e de transferência de zona AXFR/IXFR/NOTIFY/Secondary/Catalog foram explicitamente reabertos pelo usuário em `D-0061` e `D-0062`.)*
- Sem versão prevista, mas não excluídos: autocadastro, cobrança e troca de resposta por monitoramento.
- MVP não importa zonas existentes (importação universal introduzida na F10 via `D-0055`).
