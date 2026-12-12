---
id: "016"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [internal/config/, docs/configuration.md]
---

# Segredo em mensagem de erro de YAML

Achados da revisão do commit `74b000f` (tarefa 011). Os itens 1 e 2 são falha de segurança: prioridade máxima.

## O que fazer

1. **Segurança, severidade média.** Um segredo sem aspas que começa com `!` é lido pelo YAML como etiqueta, e
   `checkTag` (`load.go`) ecoa a etiqueta: `password: !Tr0ub4dor&3-horse` gera
   `admin.password: the YAML tag "!Tr0ub4dor&3-horse" does not match ...`. Vale para todas as chaves secretas, para
   `!!valor` e para `!<tag:valor> x`. Regressão da tarefa 011.
2. **Segurança, severidade média.** Um segredo sem aspas que começa com `*` é lido como alias, e a mensagem
   "invalid YAML: %v" (`load.go`) repassa o texto da biblioteca: `password: *Tr0ub4dor3-horse-battery` gera
   `... unknown anchor 'Tr0ub4dor3-horse-battery' referenced`. Nenhuma mensagem de erro de sintaxe pode repetir
   conteúdo do arquivo: dar só posição (linha e coluna) e a categoria do erro, com texto próprio.
   Regra geral a garantir com teste: para **toda** chave secreta e para **todo** caractere inicial de valor (percorrer
   os 256 bytes, mais sequências como `!!`, `!<`, `&`, `*`, `|`, `>`, `%`, `@`, crase, aspas não fechadas), nenhuma
   parte do valor aparece em `Error()`, `Problem`, `Warnings()` nem `Entries()`.
3. **Severidade baixa.** Credencial na query de URL válida é aceita e exibida:
   `backup.s3.endpoint: "https://s3.example.net/?X-Amz-Signature=...&token=..."` aparece inteira em `Entries()`. O
   mesmo com `https.acme.directory`. Recusar query e fragmento nessas duas chaves (D-0053).
4. **Severidade baixa.** `withoutCredentials` (`echo.go`) mostra o que vem depois do último `@` quando ele está na
   query ou no caminho: `https://s3.example.net:xx/?token=abc@TOKSECRET` gera `invalid URL "https://[redacted]@TOKSECRET"`.
   Ao ecoar uma URL inválida, mostrar no máximo esquema e host; nunca caminho, query nem fragmento.
5. **Severidade baixa.** `group_secret: !!null valor` é aceito e descarta o valor em silêncio. Recusar `!!null` com
   conteúdo.

## Critérios de aceite

- [ ] O teste do item 2 (todas as chaves secretas, todos os inícios de valor) passa e falhava antes.
- [ ] Nenhuma mensagem de erro de sintaxe YAML contém texto do arquivo.
- [ ] Cada item tem teste.
- [ ] Definition of Done (specs/002) atendida.
