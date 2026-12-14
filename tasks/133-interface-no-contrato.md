---
id: "133"
status: em-andamento
responsavel: web
reservada-em: 2026-12-14
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Interface no contrato, com login, contas e tokens reais

Primeira parte da 128, separada para não esperar as rotas de zonas e de DNSSEC.

## O que fazer

1. Tipos em TypeScript gerados do contrato (specs/011), por programa do projeto, como `problem-codes.json` já é; arquivo gerado diferente do contrato reprova em
   `make check`. Os textos livres mantêm o tipo `Untrusted`.
2. Levar cliente, telas e simulador ao contrato. Diferenças (119):
   - códigos: nome repetido de conta, token ou chave é `user_exists` ou `name_in_use` (409), e não `invalid_request`; `errors[]` ganha `name` e `type`;
   - senha: `current_password` e `new_password`; conta: `last_sign_in_at`; criações respondem 201, e permissão nova envia `If-None-Match: *`;
   - zona: criar recebe `names` e devolve `{items}`; `rrset_count`, `inactive_rrset_count`, `content_version`; status: `pending_batches`,
     `query_log` e `debug` com `{enabled, until}`, `missing_secrets`, `warnings`;
   - conjunto: `editable`, `inactive_reason`, `updated_by` nulo; lote: excluir exige versão, e a resposta é `EditResult`; histórico: filtros exatos, `item` e
     `action`; restauração: `dry_run` na URL, `If-Match` com `content_version`, `value`;
   - DNSSEC: `next_step`, `allowed_actions`, `next_denial`, chaves `active`, `incoming` ou `outgoing`, DS com `record`; token e TSIG criados: `{token, secret}` e
     `{tsig_key, secret}`;
   - a geração dos tipos é a primeira leitura do contrato por outra ferramenta: um erro achado nela vira tarefa para `api`.
3. Login, troca de senha, sair, estado do servidor, contas, permissões e tokens funcionam contra o servidor real (`udns-server serve`), em navegador. O simulador
   continua para as outras telas, para os testes e para o desenvolvimento, e obedece ao contrato.
4. **Média, perda do que foi digitado:** alteração acrescentada enquanto outra gravação está em curso é descartada quando ela termina.
5. **Baixa:** selecionar uma linha entre 5.000 leva de 0,6 a 0,9 s; digitar no filtro com pausas, até 2 s.

## Critérios de aceite

- [ ] Um campo retirado do contrato, plantado, reprova na compilação da interface.
- [ ] Toda resposta do simulador usada nos testes é válida no contrato.
- [ ] Fluxo de primeiro acesso, conta nova com permissão em uma zona, token criado e revogado, e sessão expirada, em navegador contra o servidor real.
- [ ] O item 4 tem teste, com a gravação presa e solta pelo teste.
- [ ] Definition of Done (specs/002) atendida
