---
id: "034"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [internal/config/, cmd/udns-server/, docs/configuration.md, docs/cli.md, CHANGELOG.md]
---

# Marca de ordem de byte repetida na configuração (prioridade máxima: segurança)

Achados da revisão do commit `2bc626b` (tarefa 030). Os dois já existiam antes da 030. O item 1 é falha de
segurança, de severidade média, e vem antes de qualquer outra tarefa do papel.

## Regra (D-0053, "Marca de ordem de byte")

O arquivo de configuração pode começar com uma única marca de ordem de byte UTF-8, que é descartada. Qualquer outro
U+FEFF, em qualquer ponto do arquivo, impede o carregamento, com mensagem que não repete o conteúdo. A mesma regra
vale para todo arquivo de texto que a configuração lê.

## O que fazer

1. **Média, segurança.** Um arquivo que começa com DUAS marcas de ordem de byte UTF-8 (`EF BB BF EF BB BF`) é
   aceito, e a biblioteca YAML passa a descartar o primeiro caractere de cada linha do início do arquivo
   (`go.yaml.in/yaml/v4`, `internal/libyaml/scanner.go`, `isBOM` testa os três primeiros bytes do buffer e ignora
   a posição). Efeitos medidos pelo revisor, com o binário:
   - linhas comentadas na coluna 0 (`#log:`, `#  level: debug`, `#admin:`, `#  password: <M>`,
     `#sync:`, `#  new_group: true`) viram configuração: o `config check` responde que a configuração é válida,
     com `log.level debug`, `admin.username`, a senha e `sync.new_group true` vindos do arquivo;
   - uma configuração aceita como válida mostra a senha dentro do valor de `log.file.dir`: a linha vazia é
     engolida, a biblioteca numera uma linha a menos e a verificação de várias linhas olha a linha errada;
   - recusas saem com a posição errada, ou com a chave sem a primeira letra.
   Os arquivos de reprodução estão fora do repositório, em
   `/private/tmp/claude-502/s/629229712361/scratchpad/rev030-work/bom/` (`a.yaml`, `leak.yaml`). Não copie valores
   deles para o repositório: gere os casos no teste, com marcador de baixa entropia.
   Corrigir pela regra acima, antes de entregar o texto à biblioteca. Conferir também: marca no meio de uma linha,
   dentro de comentário, dentro de valor entre aspas, depois de `---`, três ou mais marcas, marca depois de
   brancos, e os arquivos `*_file` (segredo lido de arquivo: a marca inicial única é descartada? uma segunda é
   recusada sem mostrar o conteúdo?).
2. **Baixa.** `cmd/udns-server/configcheck.go` (`writeConfigCheck`): o `config check` em texto alinha todas as
   linhas pela largura do maior valor e escreve o enchimento direto na saída, sem buffer. Com um arquivo válido de
   1 MiB (lista de 95 mil endereços) leva 18,5 s e, com 64 KB, gera 3,87 MB de saída; com `--json` leva 0,03 s.
   Escrever com buffer e limitar a largura do alinhamento, de modo que um valor longo não alargue as outras linhas.
   O custo e o tamanho da saída ficam proporcionais ao tamanho da configuração.

## Critérios de aceite

- [ ] Teste para cada efeito do item 1, falhando antes da correção; nenhuma mensagem, aviso ou `Entries()` mostra o
      marcador.
- [ ] As mutações do pacote passam a incluir U+FEFF em posições aleatórias: nunca aceito fora do início.
- [ ] Os dois arquivos de `deploy/` continuam válidos, com e sem a marca inicial única, em LF e CRLF.
- [ ] Prova por contagem, sem relógio, de que a saída do `config check` em texto é proporcional à entrada.
- [ ] `docs/configuration.md` descreve a regra.
- [ ] Definition of Done (specs/002) atendida.
