# 017 — Views por IP e por país

Status: aprovada
Depende de: 005, 006, 007

## Contexto

Uma view é uma versão da zona servida só a certas origens. Entra na fase F6, depois do MVP. O modelo de dados já
reserva o campo desde a F1.

## Requisitos

- RF-01: escolher a view pelo IP de origem, com listas de redes.
- RF-02: escolher a view pelo país de origem, com uma base MMDB fornecida pelo operador.
- RF-03: assinar cada view com a mesma chave da zona.
- RNF-01: manter as metas de desempenho com 5 views por zona.

## Comportamento

- Cada zona tem a view padrão e, opcionalmente, outras, em ordem de prioridade.
- Uma view tem redes, países ou os dois; basta uma condição ser atendida.
- Vale a primeira que corresponder; senão, a padrão.
- Uma view contém só os conjuntos que mudam; o resto vem da padrão.
- A origem é o IP que fez a consulta, quase sempre o do resolvedor e não o do usuário final. A documentação explica
  esse limite.
- A base é recarregada quando o arquivo muda. Sem ela, as condições por país não correspondem a ninguém, e a tela
  avisa.
- Cada servidor usa a própria base; versões diferentes podem levar a respostas diferentes.
- Tokens restritos a desafios ACME (`acme_only`) e tokens restritos por regras granulares (`rules`, F11) operam exclusivamente na view padrão; pedidos com parâmetro `view` (API HTTP ou MCP) ou para rotas `/views` são recusados (`403 credential_not_accepted` para `acme_only`; `403 forbidden` para `rules`) antes de consultar a existência da view, impedindo acesso ou enumeração de views nomeadas e privadas.
- **Permissões granulares por view (F19, [022](022-multi-tenancy-e-views-granulares.md), `D-0070`):** contas e tokens podem receber acesso independente por view específica (`@default` e cada view nomeada), com isolamento *fail-closed* (`404` em views ocultas, sem vazar registros herdados da view padrão quando o usuário não tem acesso a `@default`, sem permissão de alterar redes/países/prioridade sem `manage_views`, e segregação em `KindScopedPermission` durante rolling upgrade `D-0034`).
- **Grupos de registros e `$GENERATE` por view (F18/F21):** views nomeadas também podem vincular grupos de registros ([021](021-grupos-de-registros.md)) e regras `$GENERATE` ([023](023-generate-dinamico-direto-e-reverso.md)).

## Interfaces e contratos

A chave `geoip.file` e os campos de view na API serão definidos no início da F6, como mudança de contrato aprovada
pelo usuário.

## Dados

Views são sincronizadas como os demais itens. A base GeoIP é local e não é distribuída com o projeto.

## Critérios de aceite

- [ ] Cada view responde e valida com DNSSEC, inclusive nas provas de inexistência.
- [ ] Um banco criado no MVP passa a usar views sem perda de dados.
- [ ] (F13) Consultas com opção ECS (RFC 7871) selecionam a view pública correta e devolvem `SCOPE PREFIX-LENGTH` adequado; views marcadas como privadas ignoram ECS; prefixos acima de `/24` (IPv4) ou `/56` (IPv6) são truncados; `SOURCE PREFIX-LENGTH = 0` ecoa `SCOPE = 0`.

## Fora de escopo

- Escolha por ASN, cidade (GeoDistance) ou latência.

## Decisões relacionadas

D-0003, D-0013, D-0043, D-0044, D-0057, D-0060, D-0068, D-0069, D-0070, D-0072

### Extensão F11 — Weighted Round Robin

Sobre o modelo de views e zonas pré-compiladas em memória, a F11 (D-0057) permite configurar pesos (`weight > 0`)
exclusivamente em conjuntos `A` e `AAAA` (não se aplica a `CNAME`, pois um conjunto `CNAME` admite um único destino por
nome conforme a RFC 1034 §3.6.2). O sorteio ocorre diretamente no intervalo `[0, totalWeight)` com gerador criptográfico,
sem parsing no caminho quente e com pré-assinatura por candidato/pool quando DNSSEC estiver ativo.

### Extensão F13 — EDNS Client Subnet (RFC 7871, `D-0060`)

- **Opt-in por zona e view:** ECS fica desligado por padrão (`ecs_enabled: false`). Uma zona pode habilitar `ecs_enabled: true`, e cada view nomeada informa `private: true|false` (views privadas/split-horizon **nunca** avaliam ECS e sempre usam exclusivamente o IP de transporte/proxy confiável).
- **Truncamento de privacidade:** quando a consulta trouxer opção EDNS(0) código `8` (`ECS`), o servidor mascara o endereço cliente para no máximo `/24` em IPv4 e `/56` em IPv6 (`effective_prefix = min(source_prefix, 24 ou 56)`), descartando os bits de host antes da seleção de view e antes de eventual registro no query log ([004](004-dados-e-retencao.md)).
- **`SOURCE PREFIX-LENGTH = 0` ou zona sem ECS:** não aplica ECS à escolha de view (usa a view padrão ou o IP de transporte conforme a regra da zona) e, se o cliente enviou ECS, devolve opção ECS com `SCOPE PREFIX-LENGTH = 0` (RFC 7871 §7.2.2) quando `ecs_enabled` estiver ativo, ou omite/ecoa `SCOPE = 0` sem vazar granularidade.
- **Cálculo de `SCOPE PREFIX-LENGTH` (RFC 7871 §7.3.1, respeitando o teto de privacidade `max_priv` = `/24` IPv4 / `/56` IPv6 de `D-0060`):**
  - Para impedir que o truncamento de entrada (`D-0060`, que zera bits de host além de `max_priv`) case falsamente sub-redes mais estreitas que `/24` (IPv4) ou `/56` (IPv6), uma condição pública só casa via ECS quando seu comprimento de prefixo (CIDR ou entrada MMDB) não excede `max_priv`. Quando o endereço ECS truncado cair dentro de uma view pública mais específica que `SOURCE` (`SOURCE < prefixo_da_view <= max_priv`), essa view casa normalmente e devolve `SCOPE >= prefixo_da_view` (`SCOPE > SOURCE`, conforme RFC 7871 §7.3.1), impedindo que a resposta da view padrão ou de uma view mais ampla envenene o cache dessa sub-rede. Views mais estreitas que `max_priv` (ignoradas sob `D-0060`) continuam participando do cálculo de `SCOPE` até `max_priv`.
  - View pública `views[i]` casada por rede CIDR: `base = menor cidr_prefix_len elegível que casa` (`<= max_priv`); o `SCOPE` retornado é `max(base, prefixo_distinguidor(views[:i]))` (limitado a `max_priv`, **não** reduzido a `SOURCE`, permitindo `SCOPE > SOURCE` conforme RFC 7871 §7.3.1) para nunca autorizar cache sobre views públicas de maior prioridade.
  - View pública `views[i]` casada por país via MMDB: `base = mmdb_network_prefix_len` (`<= max_priv`); o `SCOPE` retornado é `max(base, prefixo_distinguidor(views[:i]))` (limitado a `max_priv`).
  - View privada `views[i]` casada pelo IP de transporte: nunca vaza a granularidade da própria view privada (`base = 0`), mas devolve `SCOPE = prefixo_distinguidor(views[:i])` sobre eventuais views públicas de maior prioridade (retornando `0` quando não há views públicas acima).
  - Fallback para view padrão: menor prefixo (limitado a `max_priv`, **não** reduzido a `SOURCE`, permitindo `SCOPE > SOURCE` conforme RFC 7871 §7.3.1) que distingue o endereço ECS truncado das views públicas aplicáveis — usando a profundidade real da árvore MMDB inclusive para IPs sem país cadastrado (ou `max_priv` quando a fonte GeoIP não informar profundidade de prefixo), e `0` somente quando nenhuma view pública puder divergir.
- **Segurança e desempenho:** RRL ([005](005-protocolo-dns.md)) continua baseado exclusivamente no IP de transporte do cliente (resolvedor), nunca no prefixo ECS. DNSSEC permanece 100% pré-assinado por view, sem assinatura na consulta. Opções ECS malformadas (família desconhecida ou comprimento incoerente) retornam `FORMERR` conforme RFC 7871 §6.
