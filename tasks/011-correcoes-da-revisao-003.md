---
id: "011"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [internal/config/, docs/configuration.md, deploy/examples/config.yaml]
---

# Correções da revisão da tarefa 003

Achados da revisão do commit `8e4fa18`. O item 1 é de segurança (segredo em mensagem de erro): prioridade máxima.

## O que fazer

1. **Segurança, severidade média.** Credencial embutida em URL aparece na mensagem de erro. `checkS3Endpoint`
   (`schema.go`) só recusa credenciais quando `url.Parse` tem sucesso; quando falha, `parseURL` (`parse.go`) ecoa o
   valor inteiro. Exemplo: `UDNS_BACKUP_S3_ENDPOINT=https://USER:PASS@s3.example.net:xx` e
   `https.acme.directory: ftp://u:PASS@acme.example.net`. Nenhuma mensagem pode ecoar a parte de credenciais de uma
   URL, válida ou não. Cobrir com teste todos os campos de URL e de endereço.
2. **Severidade média.** O carregamento trava com FIFO: `os.Open` vem antes da verificação de arquivo regular
   (`load.go`). Trava com FIFO em `_FILE`, em `_file` e em `--config`. Recusar com "onde e por quê", sem bloquear,
   como já acontece com diretório e `/dev/zero`. Teste com prazo.
3. **Severidade baixa.** Arquivo de segredo, ou de configuração com segredo, legível pelo grupo (0640, 0660) não gera
   aviso: o teste é `Perm()&0o007`. specs/003 fixa 0600: avisar para qualquer bit de grupo ou de outros.
4. **Severidade baixa.** Chave pontilhada plana (`dns.listen: ":1053"` no nível de topo) é aceita, sem estar em
   specs/016, e em conflito com a forma aninhada gera mensagem falsa ("the secret is defined twice ... dns.listen_file").
   Recusar a forma plana como chave desconhecida (D-0053).
5. **Severidade baixa.** Saída de erro sem limite: um arquivo abaixo de 1 MB gera `Error()` de 13 MB a 15 MB, e um
   valor de 900 KB é ecoado inteiro. Limitar o número de problemas relatados (dizendo quantos foram omitidos) e truncar
   valores ecoados.
6. **Severidade baixa.** `Secret` vaza quando a `Config` é guardada por valor em campo não exportado de outra struct
   e impressa com `%v`, `%+v`, `%#v` ou `slog` em texto: o `fmt` não chama `Format` em campo não exportado. Tornar o
   valor inalcançável pela impressão por reflexão (por exemplo, guardar o valor atrás de um ponteiro para tipo opaco ou
   de uma função), com teste do caso `struct{ cfg config.Config }`.
7. Variável de ambiente **vazia** conta como não definida (D-0053): hoje `UDNS_SYNC_GROUP_SECRET=""` apaga em silêncio
   o segredo do arquivo, e `UDNS_DNS_RATE_LIMIT=""` é erro. Documentar.
8. Etiquetas YAML explícitas (`!!int`, `!!binary`) hoje são ignoradas: recusar etiqueta que não combine com o tipo da
   chave. Arquivo de segredo com NUL ou com mais de uma linha: recusar. A checagem de duplicados em `sync.peers` é
   quadrática (40 mil itens levam 1 s): limitar o tamanho da lista ou tornar linear.

## Critérios de aceite

- [ ] Nenhuma mensagem de erro contém credencial de URL; teste com URL válida e inválida em cada campo.
- [ ] `Load` com FIFO retorna erro em menos de 1 segundo, nos três casos.
- [ ] Cada item acima tem teste.
- [ ] Definition of Done (specs/002) atendida.
