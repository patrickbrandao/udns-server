---
id: "003"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: ["001"]
arquivos: [internal/config/, deploy/examples/config.yaml, go.mod, go.sum]
---

# Configuração

## O que fazer

1. Implementar a leitura de YAML e variáveis conforme "Leitura" e "Chaves" de specs/016.
2. Escolher o leitor de YAML, conferindo na documentação atual se ele é mantido, e registrar a escolha no commit.
3. Implementar as formas `_file` e `_FILE` para segredos, e a validação com mensagens que digam onde e por quê.
4. Criar o exemplo comentado em `deploy/examples/config.yaml`, em inglês, sem valores secretos.

As chaves de partes ainda não feitas (backup, ACME, sincronização) são lidas e validadas já nesta tarefa.

## Critérios de aceite

- [ ] Cada chave tem teste de padrão, arquivo, variável e valor inválido.
- [ ] Chave desconhecida e segredo definido de duas formas são recusados.
- [ ] Imprimir a configuração nunca mostra um segredo.
- [ ] Definition of Done (specs/002) atendida.
