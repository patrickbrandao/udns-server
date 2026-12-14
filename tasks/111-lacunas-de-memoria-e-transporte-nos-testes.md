---
id: "111"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-14
papel: revisor
fase: F2
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [scripts/check-fuzz.sh, scripts/check-image.sh, test/compare/, test/crash/, test/check/, docs/development.md, CHANGELOG.md]
---

# Lacunas de memória e de transporte nos testes

Achados da revisão da 105 (`81c617c`, aprovada com ressalvas). Nenhum defeito do produto; o critério de saída da F1 está provado sem eles. As
linhas são desse commit.

## O que fazer

1. **Média, memória guardada por entrada distinta não é vista** (`check-fuzz.sh:144-191`): um mapa global indexado pelo conteúdo passa, porque a
   medição repete as mesmas entradas. A specs/005 proíbe memória sem limite a partir da rede. Medir também com entradas sempre novas.
2. **Média, limite de 128 bytes por execução** (`check-fuzz.sh:39`): um vazamento de 96 bytes passa (121 medidos); sem defeito, o observado vai de
   1 a 24. Baixar o limite, com a margem medida.
3. **Média, conexão sem uso** (`test/compare/connections.go:251-259`): fechada em 25 s, passa; a specs/005 diz 10 s. Reduzir a tolerância de 20 s ao
   que a máquina lenta pede, ou descontar a lentidão medida, e dizer a tolerância em `docs/development.md` e no `CHANGELOG.md`.
4. **Média, gotejamento** (`connections.go:182-190`): um cliente que manda um byte a cada poucos segundos não é exercitado. Incluir o caso e
   corrigir o comentário de `pauses()`. O teste de unidade é da 112.
5. **Baixa, `make crash` passa com zero mortes durante escrita e commit** (`run.go:213`, `:228-235`, `:780-782`): reprovar com zero na soma desses pontos.
6. **Baixa, roteiro do `crash`** (`script.go:520-540`): combinar conflito de CNAME com zona anulada, e CNAME no topo da zona.
7. **Baixas, da revisão da 114** (`scripts/check-image.sh`, commit 635be9b):
   - arquivo velho que quebra a construção antes dos testes reprova a árvore certa, e repetir não resolve (`:132-135`): sem as somas, tentar uma vez com outro nome;
   - falha falsa quando outra worktree roda entre a falha dos testes e o cálculo das somas (`:129-137`);
   - o autoteste não percebe somas que deixam de fora o que não está em `internal/` (`:88`): trocar também um arquivo de outra pasta, ou conferir que a lista cobre todas;
   - em Linux com `dash`, conferir se um `SIGHUP` deixa a pasta da execução (suspeita).

Também: `docs/development.md`, em "Interrupted writes", ainda não cita as restaurações que a 123 acrescentou; e medir por que `internal/store` leva cerca de 7 minutos com `-race`.

## Critérios de aceite

- [ ] Os cinco defeitos que passaram na revisão reprovam, plantados um a um, com caso no autoteste para os itens 1 a 4.
- [ ] O fuzzing e a comparação passam sem defeito plantado com a máquina carregada, em três execuções seguidas.
- [ ] Definition of Done (specs/002) atendida
