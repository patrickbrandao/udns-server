# 013 — ACME DNS-01 e DNS UPDATE

Status: aprovada
Depende de: 005, 007, 010

## Contexto

Clientes ACME provam o controle de um domínio gravando um TXT em `_acme-challenge`. Há dois caminhos: API e DNS
UPDATE com TSIG.

## Requisitos

- RF-01: aceitar DNS UPDATE conforme a RFC 2136, com os cuidados da RFC 3007.
- RF-02: exigir TSIG (RFC 8945) em todo DNS UPDATE.
- RF-03: restringir tokens e chaves TSIG a registros TXT em `_acme-challenge`.
- RNF-01: o TXT fica visível em todos os servidores conectados dentro da meta de propagação.

## Comportamento

### Restrição ACME e políticas granulares (F11)

Um token ou chave com o preset ACME só altera registros TXT cujo primeiro nome seja `_acme-challenge`, nas zonas
permitidas e, se definido, abaixo de um nome específico. Chaves TSIG com `acme_only: true` ou com regras granulares
(`rules`) não podem ser usadas para transferências de zona (`AXFR`/`IXFR`/`XoT`/`XoQ`), `EDNS EXPIRE` ou `DNS NOTIFY`.

Na F11 (D-0057), chaves TSIG e tokens de API aceitam opcionalmente uma lista de regras granulares (`rules`), cada uma
definindo um padrão de nome (exato ou curinga `*.sub`) e uma lista de tipos de registro permitidos (ex.: apenas `A` e
`AAAA` em `home.example.com`). O preset ACME continua disponível e inalterado.

### TSIG

- Algoritmos: HMAC-SHA-256 (padrão) e HMAC-SHA-512. Tolerância de relógio de 300 segundos.
- A chave é gerada pelo servidor com gerador criptográfico e mostrada uma única vez; a partir da F20 ([020](020-gestao-de-chaves-privadas.md), `D-0071`), também suporta importação de segredo existente (Base64/BIND), atualização de escopo/regras, rotação e exportação controlada sob reautenticação ou `export_private_keys: true`, além de gestão via API/MCP quando o token possuir `manage_keys: true`.
- Cada chave pertence a uma zona e à conta que a criou. Se a conta for desativada (`active: false`) ou perder papel `Editor` (ou superior) na zona, a chave é imediatamente removida do cache TSIG em memória e para de valer em todas as operações autenticadas por TSIG (`DNS UPDATE`, `AXFR`/`IXFR`/`XoT`/`XoQ`, `EDNS EXPIRE`, `NOTIFY` e consultas DNS assinadas), respondendo `NOTAUTH` (`BADKEY`).
- Chaves TSIG não podem ser usadas entre zonas diferentes (exceto a herança legítima de chaves sem restrição — `acme_only: false` e sem `rules` — da zona `owner_catalog` por membros `secondary` provisionados por um Catalog Consumer em [019](019-transferencias-secundarias-e-catalogo.md)).

### DNS UPDATE

| Situação | Resposta |
|---|---|
| Sem TSIG | REFUSED |
| TSIG inválido | NOTAUTH, com o erro de TSIG |
| Fora do alcance da chave | REFUSED |
| Zona não hospedada | NOTAUTH |
| Pré-requisito não atendido | o código previsto na RFC 2136 |
| Aceito | NOERROR, depois de gravado |

- Cada mensagem vira um único lote, aplicado por inteiro.
- SOA e NS da raiz não são alterados por DNS UPDATE em zonas primárias.
- Em zonas `primary`, é aceito em qualquer servidor do grupo, sem encaminhamento (multi-master P2P).
- Em zonas `secondary` (F15, [019](019-transferencias-secundarias-e-catalogo.md), `D-0062`), quando `update_forwarding` estiver habilitado, o servidor valida a política configurada e encaminha o DNS UPDATE ao Primary externo sobre TCP, TLS ou QUIC, devolvendo a resposta ao cliente e disparando refresh imediato em caso de `NOERROR`; quando desabilitado, responde `REFUSED`.
- Registros gerados por DNSSEC não podem ser alterados.

### Várias validações ao mesmo tempo

Um nome pode ter mais de um TXT, como no pedido de um domínio e do seu curinga. Dois clientes que acrescentam TXT ao
mesmo nome, em **servidores diferentes** e no mesmo instante, disputam o mesmo conjunto, e só o mais novo fica. A
documentação orienta cada cliente a usar sempre o mesmo servidor.

### Limpeza

O cliente externo remove o TXT ao terminar. Os que sobrarem há mais de 24 horas aparecem em um aviso na tela da zona; nada de clientes externos é apagado sozinho. Já os valores TXT criados pelo próprio motor interno de certificados da F23 ([025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`) são adicionados sem sobrescrever TXTs de clientes externos e removidos atomicamente pelo próprio servidor ao concluir ou falhar a validação.

## Interfaces e contratos

- API: rotas de registros de [009](009-api-http.md), com token restrito.
- DNS UPDATE: na mesma porta do DNS, por UDP e TCP.
- `docs/` traz exemplos para clientes ACME comuns.

## Dados

Chaves TSIG cifradas no banco. Alterações em `_acme-challenge` ficam 7 dias no histórico.

## Critérios de aceite

- [ ] Dois clientes ACME independentes obtêm certificado em um emissor de teste, um por API e outro por DNS UPDATE.
- [ ] Uma chave restrita não altera nenhum outro nome ou tipo.
- [ ] Mensagens repetidas, com hora fora da tolerância ou assinatura alterada são recusadas.

## Fora de escopo

- `SIG(0)`, atualização sem TSIG em zonas primárias e alteração de `SOA`/`NS` do apex via DNS UPDATE (mantidos descartados na revisão de 2026-12-24).
- *(Nota: a restrição original de `D-0006` contra emissão de certificados para domínios hospedados foi reaberta pelo usuário em `D-0074` e especificada na F23 em [025-certificados-automaticos-e-chaves-pqc.md](025-certificados-automaticos-e-chaves-pqc.md).)*

## Decisões relacionadas

D-0006 (emendada por D-0074), D-0020, D-0029 (emendada por D-0074), D-0057, D-0062, D-0067, D-0071, D-0074
