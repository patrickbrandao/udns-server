---
id: "038"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["033"]
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 028

Achados baixos da revisão do commit `1920b12`. Os sete itens da 028 estão atendidos: não resta caminho em que o
servidor escreve, trunca, renomeia ou apaga algo fora da pasta de logs por causa de um link simbólico, e nenhum teste
encurtado deixou de provar o que provava.

## O que fazer

1. `removeStaleProbe` (`file.go`) apaga na partida qualquer arquivo regular com prefixo `.write-check-` e pelo menos
   1 minuto, mesmo com conteúdo (`logs/.write-check-notas.txt` some). As sobras da sondagem são arquivos vazios:
   remover só arquivo regular VAZIO com o prefixo, e `docs/logging.md` dizer isso.
2. `docs/logging.md` (parágrafo "A failure after the start…") diz que, com um link posto no lugar de um arquivo de
   log depois da partida, os registros contam como falha. O observado: com o arquivo aberto, os registros seguem
   para o arquivo original pelo descritor; na rotação seguinte o próprio link é renomeado para o nome rotacionado
   (contado com o tamanho do arquivo real, não o do link, até vencer) e um arquivo regular novo é criado; o registro
   só conta como falha se o link estiver no nome ativo com o arquivo fechado. O alvo nunca muda. Corrigir o texto e
   contar o link rotacionado com o tamanho do próprio link.
3. Nenhum teste fixa os valores literais de D-0053: sobrevivem as mutações 65536→65535, 4096→4095, 8192→8191 e os
   tetos para cima (64→65 e 64→128 MiB, 4→5, 8→9 e 8→64, 4→5). Acrescentar um teste com os literais: capacidades
   65536, 4096, 8192 e 4096; tetos 64, 4, 8 e 4 MiB; pior caso de 116 MiB.
4. Hard link (D-0053, "Arquivos de log e links simbólicos"): um arquivo de log com mais de um nome não é barrado.
   `docs/logging.md` passa a dizer isso e o motivo.
5. Se a tarefa 031 acusar `internal/log/nofollow_other.go` como arquivo que nenhum alvo verificado compila: o
   produto só roda em Linux (D-0027) e a verificação cobre darwin e linux. Remover o arquivo, de modo que o pacote
   só compile onde `O_NOFOLLOW` existe, e remover a exceção que a 031 tiver criado para ele (avisar na entrega).

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes; as mutações do item 3 passam a reprovar.
- [ ] Definition of Done (specs/002) atendida.
