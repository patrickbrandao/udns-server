---
id: "021"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: ["018"]
arquivos: [internal/config/, docs/configuration.md, CHANGELOG.md]
---

# Mensagens de configuração sem valores

**Segurança, prioridade máxima.** Achados da revisão do commit `5503021` (tarefa 016), de severidade baixa: com erro
de estrutura no arquivo, um segredo ainda chega a `Error()`, ao `config check` (texto e `--json`), à saída de erro do
`serve` e ao log de serviço no SIGHUP. specs/003 e specs/016 dizem que um segredo nunca aparece em log, erro nem saída.

## Regra (D-0053)

Uma mensagem de erro ou de aviso da configuração nunca repete um valor lido do arquivo ou de uma variável de ambiente,
de nenhuma chave, nem o nome de uma chave desconhecida do arquivo. A mensagem cita a chave conhecida, a origem
(arquivo com linha e coluna, ou nome da variável), o motivo e, quando ajudar, os valores aceitos. Continuam
aparecendo: nomes de chaves conhecidas, nomes de variáveis de ambiente e o caminho do próprio arquivo de configuração.
`Entries()` continua mostrando o valor efetivo das chaves não secretas de uma configuração válida.

## O que fazer

1. Valor de chave não secreta que engole a linha do segredo é ecoado (`invalid user name "root password: ..."`,
   `unknown log level "info ..."`, `invalid server name "..."`), por aspa não fechada, escalar de várias linhas ou
   bloco. Tirar o valor de todas as mensagens de validação (`quote(s)` em `schema.go` e demais).
2. Nome de chave desconhecida é ecoado inteiro (`admin.<segredo>: unknown key`, `admin.password=<segredo>: unknown
   key`). A mensagem passa a dar a seção conhecida, a linha e a coluna.
3. Mensagens sobre URL e endereço (`schemeAndHost`/`quoteURL`) mostram a senha quando ela cai na posição de host ou
   porta (`https://user:<segredo>`, `<segredo>:443`). Deixam de mostrar o valor: citam a chave, o índice do item em
   listas e o motivo.
4. Um segredo colado na forma `_file` aparece como caminho (`cannot read the secret file .../<segredo>`). A mensagem
   cita a chave ou a variável e o motivo, sem o caminho e sem o texto do erro do sistema que o contenha.
5. `TestYAMLNeverEchoesValues` passa a cobrir a regra inteira: o marcador como valor de cada chave do esquema (secreta
   ou não, válido ou inválido para o tipo), como nome de chave, engolido pela chave vizinha (aspa não fechada, várias
   linhas, bloco), em cada posição de uma URL e como caminho `_file`, por arquivo e por variável. O marcador não
   aparece em `Error()`, nos `Problem` nem em `Warnings()`. O comentário do teste diz o que ele cobre.
6. `docs/configuration.md` descreve o que as mensagens mostram.

## Critérios de aceite

- [ ] Cada entrada mínima da revisão vira caso de teste que falhava antes.
- [ ] Ponta a ponta: `config check` (texto e `--json`) e `serve` (partida e SIGHUP) não mostram o marcador.
- [ ] Definition of Done (specs/002) atendida.
