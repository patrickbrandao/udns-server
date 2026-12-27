# D-0066 — Rollback de migração de esquema e reingresso limpo em grupo multi-nó

Status: aceita
Data: 2026-12-26
Substitui: D-0043 (item "Migrações de banco")

## Contexto

Em `D-0043`, ficou definido que o servidor gera uma cópia automática `udns.db.schema-<n>` antes de aplicar migrações de esquema e que *"Voltar de versão é restaurar essa cópia"*. A auditoria da Rodada 1 (`tasks/closed/039`, item `P-10` em `tasks/PENDENCIAS.md`) demonstrou um impedimento real dessa regra em grupos multi-nó:

1. `Store.copyDatabase` grava `udns.db.schema-<n>` preservando `server.identity` (`ServerID`), `group_id` e o contador `origin.highest` (`S`) pré-migração.
2. Assim que a versão nova inicia em um grupo, `ensureSelfRegistered` grava automaticamente ao menos um lote `(ServerID, S+1)` atualizando `Software` em `KindServer`, além de eventuais edições do operador (`S+2..S+k`), replicados aos demais pares.
3. Restaurar `udns.db.schema-<n>` em um nó de grupo multi-nó e iniciar o binário anterior faz o servidor reutilizar o mesmo `ServerID` e a mesma faixa de sequências `S+1..S+k`, causando rejeição (`ErrSequence` / `WarningDuplicateIdentity`), *split-brain* permanente de sequência e perda de edições aceitas pós-rollback (inclusive silenciosa em pares na minor anterior).

Em 2026-12-26, o usuário reabriu explicitamente este item de `D-0043` e escolheu a política definitiva abaixo.

## Decisão

As migrações de banco continuam numeradas, aplicadas no início (cada uma em sua própria transação) e precedidas pela cópia automática `udns.db.schema-<n>` (mantendo as duas mais novas). O procedimento de volta de versão (rollback), porém, distingue explicitamente os dois cenários operacionais:

1. **Grupo multi-nó com pares saudáveis (caminho padrão):** voltar um servidor para a versão minor anterior (`D-0034`) é feito por **reingresso limpo** — parar o nó, remover `udns.db`, `udns.db-wal` e `udns.db-shm` (ou iniciar em pasta de dados limpa mantendo configuração e `sync.group_secret`), remover a identidade antiga da lista de servidores nos pares ativos e iniciar o binário anterior. O servidor sorteia uma nova `ServerID`, entra em espera (`waiting`) e recebe a cópia completa atualizada dos pares sem perda de dados (nem das edições feitas durante a versão nova) e sem reutilização de sequência.
2. **Servidor isolado (nó único, sem grupo) ou rollback total simultâneo do grupo inteiro:** restaurar `udns.db.schema-<n>` (removendo `udns.db-wal` e `udns.db-shm` da versão mais nova e mantendo `master.key`) continua válido, ciente de que alterações gravadas após a migração não constam nessa cópia. Em recuperação de desastre onde apenas um nó sobrevive e precisa reconstituir um grupo, utiliza-se restauração de backup com `--new-group` (`specs/015-backup.md`), que atribui nova `ServerID`.

O erro `ErrNewerSchema` e a documentação operacional devem orientar expressamente os dois caminhos, desaconselhando restaurar `udns.db.schema-<n>` em um nó individual de grupo multi-nó.

## Motivo

- Funciona imediatamente ao retornar para qualquer binário anterior já publicado (`D-0034`), sem depender de código novo no binário antigo.
- Elimina qualquer risco de reutilização de `(ServerID, seq)`, `WarningDuplicateIdentity` e perda silenciosa de edições em grupos multi-nó, preservando inclusive as edições feitas enquanto o nó rodou a versão nova.
- Alinha o rollback em grupo ao modelo já consolidado em `specs/015-backup.md` (*"Um servidor perdido: instalar de novo e entrar no grupo; a cópia vem dos outros"*).

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter o texto original de `D-0043` sem distinguir nó único de grupo multi-nó: induz o operador a provocar colisão de sequência e perda de edições em grupos multi-nó.
- Rotacionar automaticamente `ServerID` dentro de `udns.db.schema-<n>` no momento de `copyDatabase`: falha se a mesma cópia for restaurada duas vezes e deixa `KindServer` fantasma travando purga de retenção até remoção manual.
- Adicionar comando CLI offline dedicado de rollback com `--rotate-identity`: aumenta superfície CLI/contrato mantendo o risco de `KindServer` fantasma e não impede restauração manual incorreta.
- Apenas documentar a limitação sem atualizar `D-0043` nem a mensagem `ErrNewerSchema`: deixaria o binário sugerindo um procedimento destrutivo em grupo multi-nó.

## Consequências

- `D-0043` recebe nota de emenda no item "Migrações de banco" apontando para `D-0066`; os demais itens de `D-0043` seguem inalterados e aceitos.
- `internal/store/migrate.go` (`ErrNewerSchema`), `specs/007-armazenamento.md`, `specs/008-sincronizacao.md` e `docs/storage.md` passam a documentar os dois caminhos (reingresso limpo em grupo multi-nó vs. `udns.db.schema-<n>` apenas em nó único ou rollback total simultâneo).
- Em grupos multi-nó, o nó revertido permanece brevemente em estado `waiting` (`SERVFAIL`) até concluir a primeira cópia em streaming (`D-0068`), sem perda de dados.
- Encerra definitivamente a parte (a) da tarefa `039` e o item `P-10` de `tasks/PENDENCIAS.md`.
