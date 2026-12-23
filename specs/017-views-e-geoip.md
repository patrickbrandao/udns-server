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

## Interfaces e contratos

A chave `geoip.file` e os campos de view na API serão definidos no início da F6, como mudança de contrato aprovada
pelo usuário.

## Dados

Views são sincronizadas como os demais itens. A base GeoIP é local e não é distribuída com o projeto.

## Critérios de aceite

- [ ] Cada view responde e valida com DNSSEC, inclusive nas provas de inexistência.
- [ ] Um banco criado no MVP passa a usar views sem perda de dados.

## Fora de escopo

- Client Subnet (RFC 7871), escolha por ASN, cidade ou latência.

## Decisões relacionadas

D-0003, D-0013, D-0043, D-0044, D-0057

### Extensão F11 — Weighted Round Robin

Sobre o modelo de views e zonas pré-compiladas em memória, a F11 (D-0057) permite configurar pesos (`weight > 0`) em
conjuntos `A`, `AAAA` e `CNAME`. O sorteio ocorre diretamente no intervalo `[0, totalWeight)` com gerador criptográfico,
sem parsing no caminho quente e com pré-assinatura por candidato/pool quando DNSSEC estiver ativo.
