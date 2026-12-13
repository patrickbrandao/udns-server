---
id: "073"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, internal/server/, docs/, CHANGELOG.md]
---

# Zona imutável em memória e resposta às consultas

## O que fazer

- Em `internal/dns`: uma zona imutável, montada a partir de conjuntos de registros, com busca por nome, curingas
  (RFC 4592), nomes intermediários vazios, delegações e glue; e a validação de zonas da specs/005.
- Em `internal/server`: a função que recebe uma mensagem e devolve a resposta, para todas as linhas da tabela
  "Respostas" da specs/005, lendo zonas por uma interface pequena. Sem DNSSEC, que é da F2, mas com o lugar dele previsto.
- Nenhum pânico derruba o processo (RF-03).

## Critérios de aceite

- [ ] Cada linha da tabela de respostas e cada regra de validação tem teste.
- [ ] Busca medida em uma zona de 50 mil registros; nenhuma alocação proporcional à zona por consulta.
- [ ] Definition of Done (specs/002) atendida
