---
id: "131"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-16
papel: revisor
fase: F2
spec: specs/000-visao-geral.md
depende-de: ["134", "137"]
arquivos: [test/, scripts/, Makefile, docs/development.md, docs/performance.md, docs/README.md, CHANGELOG.md]
---

# Desempenho e matriz de papéis de ponta a ponta

## O que fazer

1. Carga em `make check-full`: 10 mil consultas por segundo em contêiner com 1 CPU e 1 GB (a referência da specs/000), e também com os 256 MB da specs/003, com 500 zonas e 50 mil registros assinados, e 99% das respostas em até
   5 ms de processamento (specs/000, RNF-02 e RNF-03). Medir também com edições e logins ao mesmo tempo.
2. API: 99% das leituras em até 100 ms e das gravações em até 300 ms, na mesma escala.
3. Matriz de papéis contra o servidor real, pela rede, com a lista de rotas tirada do `openapi.yaml`.
4. A medida diz a máquina e não reprova por lentidão de fora: comparar com uma referência medida na mesma execução.

Da 124: cenário de uma zona só com 49 mil conjuntos, com DNSSEC, além das 500 zonas. Sem DNSSEC, ele não cumpria as metas antes da 134. Com `%2F` na URL atrás de proxy.

Da 122, não exercitado: proxy real na frente, login pela porta publicada do Docker (deve ser recusado) e 100 logins simultâneos com o limite de memória automático.

## Critérios de aceite

- [ ] As metas passam em três execuções seguidas, com os números em `docs/performance.md`.
- [ ] Uma rota nova sem linha na matriz reprova.
- [ ] Uma regressão plantada de 2 vezes no tempo de resposta reprova.
- [ ] Definition of Done (specs/002) atendida
