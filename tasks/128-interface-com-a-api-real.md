---
id: "128"
status: aberta
responsavel:
reservada-em:
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: ["113", "127"]
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Interface ligada à API

## O que fazer

1. Trocar o simulador pela API nas telas da F2: login e troca de senha, zonas, registros, zona reversa, DNSSEC, contas e tokens. Tipos gerados do
   `openapi.yaml`; arquivo gerado diferente do contrato reprova em `make check`.
2. Telas da F3 e da F4 saem do menu até a API existir. O simulador fica só para testes e desenvolvimento, fora da compilação final.
3. Diferenças entre protótipo e contrato (119):
   - códigos: `session_required` vira `authentication_required`, `invalid` vira `invalid_request`, `wrong_state` vira `dnssec_wrong_state`; conferir o resto com
     `x-problem-codes`; `errors[]` ganha `name` e `type`;
   - senha: `current_password` e `new_password`; conta: `last_sign_in_at`; criações respondem 201, e permissão nova envia `If-None-Match: *`;
   - zona: criar recebe `names` e devolve `{items}`; `rrset_count`, `inactive_rrset_count`, `content_version`; status: `pending_batches`,
     `query_log` e `debug` com `{enabled, until}`, `missing_secrets`, `warnings`;
   - conjunto: `editable`, `inactive_reason`, `updated_by` nulo; lote: excluir exige versão, e a resposta é `EditResult`; histórico: filtros exatos, `item` e
     `action`; restauração: `dry_run` na URL, `If-Match` com `content_version`, `value`;
   - DNSSEC: `next_step`, `allowed_actions`, `next_denial`, chaves `active`, `incoming` ou `outgoing`, DS com `record`; token e TSIG criados: `{token, secret}` e
     `{tsig_key, secret}`;
   - a geração dos tipos é a primeira leitura do contrato por outra ferramenta: um erro achado nela vira tarefa para `api`.
4. Simular antes de restaurar ou de gravar um lote, com os problemas ao lado de cada alteração.

## Critérios de aceite

- [ ] Cada tela da F2 tem teste em navegador contra o servidor real, no fluxo principal e em um de erro.
- [ ] Editor e leitor não veem ação que a API recusaria, conferido contra a matriz do contrato.
- [ ] Primeiro acesso em até 500 KB; acessibilidade sem falha grave.
- [ ] Nenhum dado de zona ou token fica guardado no navegador.
- [ ] Definition of Done (specs/002) atendida
