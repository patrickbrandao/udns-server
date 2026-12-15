---
id: "134"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-14
papel: dns
fase: F2
spec: specs/000-visao-geral.md
depende-de: []
arquivos: [internal/dns/, internal/dnssec/, internal/store/, internal/server/, internal/api/bench_test.go, docs/dns.md, docs/storage.md, docs/performance.md, docs/README.md, CHANGELOG.md]
---

# Edição em zona grande dentro das metas

A revisão da 077 mandou medir na F2 antes de decidir. Medido na 124, em contêiner de 1 CPU e 256 MB, sem DNSSEC, com uma zona de 49 mil conjuntos: leituras com p99
de até 254 ms (meta: 100), gravações de até 472 ms (meta: 300) e respostas DNS de até 58 ms (meta: 5, RNF-03). Cada edição, também em simulação, refaz a zona
inteira: cerca de 35 ms de CPU, que atrasam todo o resto em 1 CPU.

## O que fazer

1. Medir onde vai o tempo (perfil), e se o atraso do DNS vem da edição, do coletor de lixo ou do agendador.
2. Aplicar a edição só ao que muda: conjuntos do lote, nomes pai e delegações afetadas. A zona servida continua imutável para quem a lê, e a troca é inteira ou
   nenhuma. A simulação usa o mesmo caminho.
3. O resultado de cada edição é igual ao da zona refeita do zero, inclusive os problemas apontados, o SOA e os conjuntos inativos.
4. Se a edição parcial não resolver sozinha o atraso do DNS, limitar a CPU das edições seguidas, sem perder nenhuma.

5. Da 126: a renovação das assinaturas leva o p99 das consultas de 6 para 41 ms em 1 CPU, com 400 mil assinaturas. Deixar a renovação ceder a vez às
   consultas, sem passar do prazo. O `RNF-03` vale também durante renovação e edições.

## Critérios de aceite

- [ ] Teste com edições aleatórias compara, a cada passo, a zona parcial com a refeita: conteúdo, problemas e respostas, também com DNSSEC. Cortes de zona, DNAME,
      curingas, nomes vazios intermediários e exclusão do último conjunto de um nome entram na mistura.
- [ ] Um defeito plantado em cada regra de propagação reprova nesse teste.
- [ ] No cenário acima, as três metas passam em três rodadas seguidas, com os números em `docs/performance.md` e a referência da máquina na mesma execução.
- [ ] O pico de memória não passa do atual (141 MB).
- [ ] Definition of Done (specs/002) atendida
