---
id: "103"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [scripts/check-tests.sh, Makefile]
---

# Tempo dos testes do banco na verificação

## O que fazer

`internal/store` leva cerca de 50 s sozinho com `-race`. Com duas suítes juntas e a máquina carregada, chegou a 589 s em `b0dda12`. O limite
padrão do Go é de 600 s por pacote: com um pouco mais de carga, o gancho reprova sem defeito, e a F2 acrescenta testes.

1. Medir a suíte da máquina e a de Linux em sequência e ao mesmo tempo, e ficar com a forma que termina antes sem chegar perto do
   limite com a máquina carregada.
2. Rodar `internal/store` sem `-race` no `make check-full`: os testes aleatórios ficam maiores nesse modo (79 s medidos).

Se, mesmo assim, o limite por pacote ficar perto com a máquina carregada, definir um `-timeout` explícito, com a medida que o justifica: ele
só existe para acusar um teste travado. Nenhum teste ou cobertura é afrouxado.

## Critérios de aceite

- [ ] Tempos antes e depois no relatório, medidos com a máquina livre e carregada.
- [ ] Definition of Done (specs/002) atendida
