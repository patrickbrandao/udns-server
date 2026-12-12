---
id: "027"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [internal/config/, docs/configuration.md, CHANGELOG.md]
---

# Valores de várias linhas e nomes com caracteres de controle

**Segurança, prioridade máxima.** Achados da revisão do commit `a6ef214` (tarefa 021). Em configuração inválida não
foi achado vazamento (30 mil mutações de arquivo, 15 mil combinações de variáveis, 23 releituras por SIGHUP). Resta
um caso em configuração VÁLIDA, de severidade média.

## Regra (D-0053)

No arquivo, um valor escalar que ocupa mais de uma linha é recusado, em qualquer chave: nenhuma chave da configuração
precisa de valor de várias linhas, e é assim que uma aspa não fechada engole as linhas seguintes. O valor de uma chave
não secreta, de arquivo ou de variável, não pode conter caractere de controle. A mensagem não repete o valor.

## O que fazer

1. **Média.** Uma aspa não fechada numa chave de caminho engole a linha do segredo e a configuração continua válida,
   porque `checkPath` (`schema.go`) aceita qualquer texto sem NUL. Com
   `data_dir: "<pasta>/d\nadmin:\n  username: root\n  password: <M>"\n`, o `config check` sai com 0 e mostra
   `data_dir   <pasta>/d admin: username: root password: <M>`, também no `--json`; o `serve` parte e cria a pasta com
   esse nome; o usuário e a senha do administrador somem sem aviso. O mesmo vale para `log.file.dir`,
   `https.cert_file`, `https.key_file` e `backup.s3.prefix` (`checkS3Prefix`). Aplicar a regra a todas as chaves, na
   leitura do arquivo, e não chave por chave.
2. **Baixa.** Um valor com quebra de linha em chave de caminho (bloco `|`) falsifica linhas na tabela do
   `config check`. Fecha com a mesma regra.
3. **Baixa.** O nome de uma variável `UDNS_*` desconhecida vai para a mensagem sem neutralizar caracteres de controle
   (`UDNS_X\n  ...: forged line\033[31m` falsifica uma linha e passa o ESC cru na saída em texto). O nome só é
   mostrado quando tem apenas letras maiúsculas, dígitos e `_`; senão, a mensagem diz que há uma variável de prefixo
   `UDNS_` com nome inválido, sem mostrá-lo.
4. **Baixa, usabilidade.**
   - tabulação na indentação: a mensagem de sintaxe cita a tabulação;
   - aspa não fechada: a mensagem aponta onde a aspa abriu, não o fim do arquivo;
   - `dns: dns must be a mapping of keys` repete o nome;
   - os problemas saem em ordem de linha e coluna.
5. `TestLongPeerListIsLinear` (`hardening_test.go`) reprova por tempo com a máquina carregada (11,3 s contra o limite
   de 10 s; isolado leva 2 s). Provar a linearidade sem asserção de relógio.
6. Os testes sistemáticos de `novalues_test.go` passam a cobrir configuração válida: o marcador engolido por cada
   chave do esquema não aparece em `Entries()` nem no `config check`, e nenhuma chave some sem erro.

## Critérios de aceite

- [ ] As entradas mínimas da revisão viram casos de teste que falhavam antes.
- [ ] Ponta a ponta: `config check` (texto e `--json`) sai com 1 para a entrada do item 1, sem o marcador; o `serve`
      não parte nem cria pasta.
- [ ] `deploy/examples/config.yaml` e `deploy/dev/config.yaml` continuam válidos, sem aviso novo.
- [ ] Definition of Done (specs/002) atendida.
