---
id: "142"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-16
papel: revisor
fase: F2
spec: specs/006-dnssec.md
depende-de: ["111"]
arquivos: [test/compare/, test/check/, docs/development.md, CHANGELOG.md]
---

# Cache da troca de chave nos validadores — achados da revisão da 130

Antes do fechamento da F2. As linhas citadas são do commit d60d811. Nenhum defeito do produto.

## O que fazer

1. **Média:** na troca de chave, assinar os dados só com a chave antiga passa em toda a etapa `validate`; só os testes de unidade acusam.
   - No ciclo (`lifecycle.go`, `cycle`), acrescentar o pior cache dessa espera: dados da zona guardados até logo antes da retirada da chave antiga, com um `unbound` novo
     atrás dele.
   - Com duas chaves, exigir uma assinatura de cada uma por conjunto e por registro da cadeia.
   - Corrigir `docs/development.md:550`, que promete um cache para cada espera.
2. **Baixas:**
   - quando o ciclo para por erro, mostrar as respostas erradas já vistas (`lifecycle.go:484` volta antes do `show`);
   - conferir o TTL de NSEC e NSEC3: o menor entre o do SOA e o `minimum` (RFC 9077);
   - `docs/development.md:541`: a etapa levou até 5m14s com a máquina carregada, e não "less than three minutes";
   - `peers.go`: em "NSEC num alias", a RFC 6840, 4.3, diz que não prova nada, mas o `delv` aceita a resposta: acertar o texto.

## Critérios de aceite

- [ ] Os defeitos plantados na revisão (dados só com a chave antiga; TTL da cadeia em 86400) reprovam na etapa.
- [ ] A etapa passa sem defeito três vezes seguidas.
- [ ] Definition of Done (specs/002) atendida
