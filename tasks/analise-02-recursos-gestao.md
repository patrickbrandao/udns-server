# Análise 02 — Recursos de gestão e operação

Data: 2026-12-22 · Commit: 489635d · Escopo: specs 003, 004, 009, 010, 012, 014, 015 e 016 e `openapi.yaml`, contra
`internal/{api,auth,mcp,config,metrics,cert,log,backup}`, `internal/store` (retenção e restauração), `cmd/` e `deploy/`

## Resumo

A gestão está quase toda implementada e ligada no processo real. Rotas, chaves de configuração, comandos da CLI,
ferramentas MCP e métricas batem com contratos e documentação. As lacunas se concentram em dois pontos: as views da F6
não chegaram ao histórico, à restauração nem ao MCP; e o MCP recusa um campo que o próprio padrão reserva, o que
impede o uso por parte dos clientes. O backup perde o estado e o envio pendente ao S3 quando o processo reinicia.
Nenhum achado crítico ou alto. As provas usaram binário e testes em cópia própria, em 127.0.0.1.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 0 |
| Média | 4 |
| Baixa | 9 |
| Informativa | 5 |

"Novo" quer dizer que a busca por palavras em `tasks/ESTADO.md`, `tasks/PENDENCIAS.md`, `CHANGELOG.md` e D-0053 não
achou o assunto. O `ESTADO.md` não foi lido inteiro.

## Achados

### 02-01 — MCP recusa toda chamada que traz `_meta`

- **Severidade:** média · **Categoria:** recurso ausente
- **Confiança:** provado por execução
- **Onde:** `internal/mcp/protocol.go`, `handleToolsCall` (laço que só aceita `name` e `arguments`),
  `handleToolsList` (só `cursor`) e `handlePing` (nenhum campo)
- **Spec/decisão:** 012, RF-01 ("transporte HTTP do padrão MCP") e critério "um cliente MCP independente lista e usa
  todas as ferramentas"
- **Situação:** novo
- **Problema:** `_meta` é o campo que o padrão MCP reserva em `params` de qualquer requisição, por exemplo para
  `progressToken`. O servidor o trata como campo desconhecido e responde erro -32602. `initialize` o aceita, então a
  conexão parece boa e a falha só surge ao usar.
- **Evidência:** cliente do SDK oficial em Go (`go-sdk` v0.8.0) contra o binário:

  ```text
  -> tools/call {"name":"list_zones","arguments":{}}                                  <- ok
  -> tools/call {"_meta":{"progressToken":"p1"},"name":"list_zones","arguments":{}}
  <- calling "tools/call": Invalid params: unknown field.
  ```

  Por HTTP direto, `tools/list` e `ping` com `_meta` dão o mesmo erro. O cliente de `test/mcp` nunca envia `_meta`,
  por isso `make mcp` não pega o caso.
- **Impacto:** um cliente que peça progresso ou anexe metadados não consegue usar nenhuma ferramenta. O executável do
  Claude Code instalado nesta máquina contém as chaves `progressToken` e `claudecode/toolUseId`; que ele as envie em
  cada chamada é suspeita, não foi testado.
- **Sugestão:** aceitar e ignorar `_meta` em todos os métodos e manter a recusa dos demais campos. Incluir `_meta` no
  cliente de teste.

### 02-02 — Histórico e restauração não alcançam as views

- **Severidade:** média · **Categoria:** recurso ausente
- **Confiança:** provado por execução
- **Onde:** `internal/api/history.go:39` (`viewChange`) e `restoreZone`; `internal/store/read.go`, `History`
  (filtro `view = ?` com `q.View` vazio); `openapi.yaml`, `HistoryChange` e rotas `/history` e `/restore`
- **Spec/decisão:** 007, RF-04 e "Restauração" (conjunto, lote ou zona em um instante); 015, "erro em registros:
  restaurar pelo histórico"; D-0019
- **Situação:** novo. A 017 não trata de histórico, e `docs/api.md` e `docs/views.md` não avisam do limite
- **Problema:** o banco grava as alterações das views, e `Store.History` e `Store.Restore` já aceitam a view. A API
  sempre passa a view padrão e não oferece parâmetro para escolher outra.
- **Evidência:** zona com view `interna`, conjunto `app A` criado e alterado nela:
  - a tabela `change` tem 7 linhas de `view='interna'`, e `GET /zones/a.test/history` não mostra nenhuma;
  - `GET .../history?view=interna` e `POST .../restore?view=interna` respondem 400, parâmetro desconhecido;
  - `POST .../restore` com o lote da view responde 404, no escopo `rrset` e no `batch`;
  - depois de excluir a view (204), o histórico não registra a exclusão, e restaurar a zona em um instante anterior
    não a propõe de volta.
- **Impacto:** um erro em registro de view não aparece nem se desfaz por API, web ou MCP. Excluir uma view apaga todos
  os registros dela sem volta pelo histórico; resta `backup restore --zone`. A auditoria guarda `view.create` e
  `view.delete`, sem os valores.
- **Sugestão:** definir na 009 e na 017 como o histórico mostra e restaura views. É contrato público: depende do
  usuário. Até lá, documentar o limite.

### 02-03 — MCP não enxerga nem altera views, e não avisa

- **Severidade:** média · **Categoria:** recurso ausente
- **Confiança:** provado por execução
- **Onde:** `internal/mcp/catalog.go` (`list_records`, `apply_changes`, `get_zone`, `get_history`, `restore`)
- **Spec/decisão:** 012, "cada ferramenta corresponde a rotas de 009, com os mesmos campos"; a 009 aceita `?view=` em
  registros e lotes
- **Situação:** novo. `docs/mcp.md` não cita o limite
- **Problema:** nenhuma ferramenta tem o campo `view`, e nenhuma resposta diz que a zona tem views.
- **Evidência:** com `app A` igual a 192.0.2.1 na padrão e 10.0.0.1 na view, `list_records` devolve só 192.0.2.1;
  com `view`, responde `invalid_request`. `apply_changes` excluiu o `app A` padrão com sucesso, e o `dig` da rede da
  view seguiu recebendo 10.0.0.1.
- **Impacto:** o agente conclui que alterou ou removeu um registro que parte dos clientes continua recebendo.
- **Sugestão:** acrescentar `view` às ferramentas de registros, ou ao menos informar em `get_zone` que há views.
  Contrato público: depende do usuário.

### 02-04 — Reinício descarta o envio pendente ao S3 e o aviso de falha

- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/backup/scheduler.go` (`pending`, `localStat` e `s3Stat` só em memória; `Run`; `Status`)
- **Spec/decisão:** 015, "falha no envio é repetida até o próximo backup e sinalizada"; 014, "último backup com
  sucesso, por destino"
- **Situação:** novo
- **Problema:** o envio pendente e o resultado do último backup não são gravados nem reconstruídos na partida.
- **Evidência:** S3 inacessível e `backup create`: `status` mostra `backup_failed`. Após reiniciar, `status` diz
  `enabled (local + s3...)` sem aviso, e em mais de 60 s o log não tem tentativa de envio. Em outro servidor, só com
  backup local, `udns_backup_last_success_timestamp_seconds` some após o reinício, com o arquivo ainda na pasta, e
  `status --json` informa `last_success: 0001-01-01T00:00:00Z`.
- **Impacto:** a cópia externa daquele dia não sobe e ninguém é avisado. Um alerta pela idade do último backup perde
  a série a cada reinício.
- **Sugestão:** na partida, reconstruir o estado local pelos arquivos de `backups/` e comparar o mais novo com a lista
  do S3 para retomar o envio.

### 02-05 — Backup do dia é pulado se o servidor não está ativo na hora

- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/backup/scheduler.go:511` (`nextScheduledSlot`)
- **Spec/decisão:** 015, "diário, às 03:00 UTC, com atraso aleatório de até 30 minutos"
- **Situação:** novo
- **Problema:** a partida calcula o próximo horário a partir do horário nominal. Se 03:00 já passou, vai para amanhã,
  mesmo que o backup de hoje, atrasado pelo sorteio, ainda não tenha rodado.
- **Evidência:** teste com atraso fixo de 20 min: partida às 02:59 agenda 03:20 do mesmo dia; partida às 03:05 agenda
  03:20 do dia seguinte.
- **Impacto:** reinício dentro da janela, ou parada às 03:00, deixa um dia sem backup, sem aviso.
- **Sugestão:** na partida, rodar o backup se o arquivo local mais novo for anterior ao último horário nominal.

### 02-06 — Restauração interrompida deixa pasta com chave mestra e banco

- **Severidade:** baixa · **Categoria:** disco
- **Confiança:** provado por execução
- **Onde:** `internal/backup/restore.go:110` (`.udns-restore-*`, removida só por `defer`);
  `internal/store/retention.go:808` (`purgeFiles` ignora diretórios)
- **Spec/decisão:** 004, "arquivos temporários (... e raiz de `data_dir`): 24 h"
- **Situação:** novo
- **Problema:** `backup restore --new-group` não trata sinais. Interrompido, deixa a pasta de preparo, e a limpeza
  diária só remove arquivos comuns.
- **Evidência:** SIGINT durante a restauração deixou `.udns-restore-3413235943/` com `master.key` e `udns.db`. Em um
  teste com datas de 400 dias atrás, `Purge` removeu `a.tmp` e manteve a pasta e a chave dentro dela.
- **Impacto:** cópia permanente de segredos (pasta 0700, arquivos 0600) e, em grupo grande, espaço em disco perdido.
- **Sugestão:** remover pastas `.udns-restore-*` vencidas na limpeza e tratar sinais no comando.

### 02-07 — `apply_changes` e `restore` excluem dados sem marca nem confirmação

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por execução
- **Onde:** `internal/mcp/catalog.go:126` e `:200` (`DestructiveHint: false`)
- **Spec/decisão:** 012, "ferramentas que excluem dados são marcadas como destrutivas e exigem o nome da zona em um
  campo de confirmação"; D-0053 (linha 433) só cita `delete_zone`
- **Situação:** novo
- **Problema:** as duas ferramentas excluem conjuntos, mas se declaram não destrutivas.
- **Evidência:** `tools/list` só marca `delete_zone`. `apply_changes` com `op: delete` excluiu `app A` sem campo de
  confirmação; a versão lida foi exigida.
- **Impacto:** clientes que pedem aprovação com base nessa marca podem excluir registros sem perguntar.
- **Sugestão:** o usuário define se a regra vale para exclusão de registros. Marcar como destrutiva não muda os campos.

### 02-08 — Modo debug não registra as requisições MCP

- **Severidade:** baixa · **Categoria:** recurso ausente
- **Confiança:** provado por execução
- **Onde:** `internal/api/router.go:214` é o único ponto que chama `recordDebug`; `internal/mcp` não tem equivalente
- **Spec/decisão:** 014, RF-04 ("todas as requisições e respostas") e "Modo debug" ("DNS... e as da API")
- **Situação:** novo. `docs/logs.md` fala só em DNS e API HTTP
- **Evidência:** com debug ligado, uma chamada MCP e uma `GET /zones`: o `debug.log` ganhou só as da API.
- **Impacto:** não há como depurar um agente pelo recurso feito para isso. O erro de 02-01 seria um caso.
- **Sugestão:** registrar método, ferramenta e resposta com a mesma limpeza de segredos, ou declarar o limite na 014.

### 02-09 — `backup list` esconde as cópias locais quando o S3 falha

- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `cmd/udns-server/cli_f4.go`, `runBackupList` (retorno no erro de `s3c.ListBackups`)
- **Spec/decisão:** 015, RF-04
- **Situação:** novo
- **Evidência:** com uma cópia local e o S3 inacessível, a saída é só o erro de `ListObjectsV2`, código 1. Pelo código,
  `--json` devolve as cópias locais junto do erro; a saída em texto, não.
- **Impacto:** em um incidente, o operador pode concluir que não há backup.
- **Sugestão:** imprimir as cópias locais e depois o erro, mantendo o código 1.

### 02-10 — Backup no S3 só é restaurável com ferramenta externa, e isso não é dito

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `cmd/udns-server/cli_f4.go` (`backup verify` e `restore` recebem arquivo local); `docs/backup.md`
- **Spec/decisão:** 015, RF-04 e "todos os servidores perdidos"
- **Situação:** novo
- **Problema:** `backup list` mostra o que há no S3, mas nenhum comando baixa o arquivo. `docs/backup.md` não diz que é
  preciso baixá-lo por fora.
- **Impacto:** atrito no pior momento, a perda de todos os servidores.
- **Sugestão:** documentar o passo. Um comando para baixar é mudança da CLI: depende do usuário.

### 02-11 — Duas operações administrativas fora da auditoria

- **Severidade:** baixa · **Categoria:** recurso ausente
- **Confiança:** primeiro administrador provado por execução; `--new-group` provado por leitura
- **Onde:** `cmd/udns-server/api.go:54` (só log de segurança); `runBackupRestore` com `--new-group`
- **Spec/decisão:** 004, "auditoria de operações administrativas (contas, ... backups)"
- **Situação:** novo
- **Evidência:** em banco novo, a linha mais antiga de `audit_log` é `password.change`; não há `user.create` do
  primeiro administrador. As demais ações vistas no teste (conta, permissão, token, zona, view, debug, backup) constam.
- **Impacto:** a origem da primeira conta e a de um grupo restaurado não ficam na auditoria consultável.
- **Sugestão:** gravar os dois eventos com origem local.

### 02-12 — `udns_conflicts_total` não conta conflitos da sincronização

- **Severidade:** baixa · **Categoria:** recurso ausente
- **Confiança:** provado por leitura
- **Onde:** `cmd/udns-server/f4.go:74` e `:88`, únicas chamadas de `IncConflict`; `docs/metrics.md:123`
- **Spec/decisão:** 014, métrica de "conflitos"
- **Situação:** novo
- **Problema:** o contador sobe só quando uma gravação local é recusada por versão. A documentação diz "while saving or
  reconciling", mas a conciliação entre servidores não o incrementa.
- **Impacto:** edições simultâneas em servidores diferentes, o conflito mais relevante no grupo, não aparecem no
  contador. `udns_inactive_rrsets` mostra parte delas.
- **Sugestão:** contar também as alterações vencidas na conciliação, ou corrigir a documentação.

### 02-13 — Exemplos de instalação não mostram DoT

- **Severidade:** baixa · **Categoria:** recurso ausente
- **Confiança:** provado por leitura
- **Onde:** `deploy/examples/{direct,host-network,traefik}/`: nenhuma menção a 853 nem às variáveis de DoT e DoH;
  só `deploy/examples/config.yaml` tem a seção `dot`
- **Spec/decisão:** 003, "em produção, o host publica 53, 80, 443 e 853"
- **Situação:** novo
- **Impacto:** quem segue os exemplos precisa descobrir sozinho porta, chave e redirecionamento.
- **Sugestão:** incluir a porta e a variável, comentadas, nos três exemplos.

### 02-14 — Limpeza diária recomeça o sorteio a cada partida

- **Severidade:** informativa · **Categoria:** robustez
- **Confiança:** provado por leitura
- **Onde:** `internal/store/retention.go:945` (atraso de 0 a 24 h, sem guardar a última execução)
- **Spec/decisão:** 004, "limpeza diária" · **Situação:** novo
- **Problema:** um servidor que reinicia várias vezes ao dia pode adiar o expurgo repetidamente.
- **Impacto:** dados pessoais e histórico podem passar do prazo nesse caso.
- **Sugestão:** guardar a hora da última limpeza.

### 02-15 — Prazo de perfis de diagnóstico sem o recurso

- **Severidade:** informativa · **Categoria:** recurso ausente
- **Confiança:** provado por leitura
- **Onde:** `retention.profiles` em `internal/config/schema.go` e expurgo em `internal/store/retention.go:809`; nenhum
  uso de pprof no código
- **Spec/decisão:** 004, "perfis de diagnóstico (pprof): 7 dias" · **Situação:** novo
- **Problema:** a chave, o expurgo e a documentação existem, mas nada grava em `profiles/`.
- **Impacto:** uma chave pública sem efeito prático.
- **Sugestão:** depende do usuário: especificar a geração de perfis ou retirar a chave.

### 02-16 — Textos que divergem do comportamento

- **Severidade:** informativa · **Categoria:** spec obscura
- **Confiança:** provado por leitura · **Situação:** novo
- **Onde e problema:**
  - `docs/metrics.md`, linhas 10 a 14: diz que `metrics.listen` vazio desliga o `healthcheck`; ele consulta antes o
    `udns.sock` (`cmd/udns-server/healthcheck.go:78`), como `docs/cli.md` descreve;
  - 015: exclui do backup "sessões e registros de acesso"; o código e `docs/backup.md` excluem também a auditoria e
    os interruptores locais. Em uma recuperação total, 1 ano de auditoria se perde sem a spec dizer;
  - 016: SIGHUP relê certificados, nível de log e proxies; o código relê também GeoIP e segredos do grupo.
- **Impacto:** leitura errada pelo operador; o caso da auditoria merece decisão explícita.
- **Sugestão:** alinhar os textos. A retenção da auditoria depende do usuário.

### 02-17 — Limite de 20 requisições por segundo vale em dobro

- **Severidade:** informativa · **Categoria:** spec obscura
- **Confiança:** provado por execução
- **Onde:** limitadores separados em `internal/api` e `internal/mcp`
- **Spec/decisão:** 012, "mesmos limites da API" · **Situação:** novo
- **Evidência:** 60 requisições em 0,04 s com um token, metade em cada caminho: 20 aceitas em cada, 40 no total.
- **Impacto:** pequeno. **Sugestão:** compartilhar o limitador ou dizer que o limite é por interface.

### 02-18 — Métricas por zona sem chave de ativação

- **Severidade:** informativa · **Categoria:** recurso ausente
- **Confiança:** provado por leitura
- **Spec/decisão:** 014, "nomes de zona só entram em métricas se o operador ativar"
- **Situação:** já conhecido: D-0053, linha 443, adia até pedido do usuário

## Comparações mecânicas

| Comparação | Resultado |
|---|---|
| Rotas em `routes.go` x `openapi.yaml` | 48 e 48, iguais |
| Rotas x `docs/api.md` | 5 caminhos (contas, permissões, token, restauração) não citados por extenso |
| Chaves de configuração x variáveis x `docs/configuration.md` | todas presentes |
| Chaves x spec 016 | todas presentes; as de F6 e F7 citadas em texto, fora da tabela |
| Comandos da CLI x spec 016 x `docs/cli.md` | iguais |
| Ferramentas MCP x spec 012 x `docs/mcp.md` | 10, iguais; faltam campos de view (02-03) |
| Métricas `udns_*` no código x `docs/metrics.md` | 64 e 64, iguais |
| `deploy/examples/config.yaml` em `config check` | válido, com 2 avisos esperados (segredos ausentes) |

## Rastreabilidade

"Leitura" e "execução" dizem como o item foi conferido nesta análise.

| Spec | Requisito | Onde | Situação |
|---|---|---|---|
| 003 | Unidade systemd: usuário, capacidade, disco restrito, reinício | `deploy/systemd/` | completo (leitura) |
| 003 | Contêiner: limites, raiz somente leitura, usuário 10001, IPC, logs | `deploy/examples/` | completo (leitura) |
| 003 | Host publica 853 | `deploy/examples/` | parcial (02-13) |
| 003 | IP do cliente e recusa em HTTP aberto | `internal/api/client.go` | completo (leitura) |
| 003 | Recarga do certificado sem reinício | `internal/cert/cert.go`, `Watch` | completo (leitura) |
| 004 | Histórico, ACME, auditoria, acesso, lotes e exclusões | `internal/store/retention.go` | completo (leitura) |
| 004 | Limpeza diária | `RetentionScheduler` | completo; ver 02-14 |
| 004 | Logs por idade e tamanho | `internal/log/file.go` | completo (leitura) |
| 004 | Consultas e debug por até 72 h, inclusive após reinício | `local_switch` | completo (leitura) |
| 004 | Backups locais e no S3 | `internal/backup` | completo (leitura) |
| 004 | Chave DNSSEC de reserva, 30 dias | `internal/server/waits.go:38` | completo (leitura) |
| 004 | Temporários, 24 h | `purgeFiles` | parcial (02-06) |
| 004 | Perfis, 7 dias | `purgeFiles` | parcial (02-15) |
| 004 | Auditoria de operações administrativas | `RecordAudit` | parcial (02-11) |
| 009 | Todas as rotas da tabela | `internal/api/routes.go` | completo (comparação) |
| 009 | Edição com versão, 412 e 428 | `internal/api` | completo (leitura) |
| 009, 007 | Histórico e restauração | `internal/api/history.go` | parcial (02-02) |
| 010 | Senhas: tamanho e lista de comuns | `internal/auth/password.go` | completo (execução) |
| 010 | Troca obrigatória no primeiro acesso | `internal/auth` | completo (execução) |
| 010 | Último administrador protegido | `internal/auth/accounts.go` | completo (execução, exclusão) |
| 010 | 5 falhas em 15 min | `internal/auth/limiter.go` | completo (execução) |
| 010 | 50 falhas em 1 h por IP | `internal/auth/limiter.go` | completo (leitura) |
| 010 | Papel de leitor por zona | `internal/auth/access.go` | completo (execução) |
| 012 | Ferramentas por HTTP | `internal/mcp` | parcial (02-01) |
| 012 | Permissão do token; sem sessão web | `internal/mcp` | completo (execução, sessão recusada) |
| 012 | Origem MCP no histórico | `internal/mcp` | completo (execução) |
| 012 | Mesmos campos da 009 | `internal/mcp/catalog.go` | parcial (02-03) |
| 012 | Destrutivas com confirmação | `internal/mcp/catalog.go` | parcial (02-07) |
| 014 | Filas, destinos e descarte | `internal/log` | completo (leitura) |
| 014 | Modo debug | `internal/api/logs.go`, `internal/log/debug.go` | parcial (02-08) |
| 014 | Métricas mínimas | `internal/metrics` | parcial (02-04, 02-12) |
| 014 | `/healthz` e `/readyz` | `internal/metrics` | completo (leitura; `healthcheck` executado) |
| 015 | Cópia cifrada, local e S3 | `internal/backup` | completo (local por execução; S3 por leitura) |
| 015 | Agenda diária | `scheduler.go` | parcial (02-05) |
| 015 | Falha repetida e sinalizada | `scheduler.go` | parcial (02-04) |
| 015 | `restore --new-group` | `restore.go` | completo (execução: 6 zonas, 43.211 conjuntos) |
| 015 | `restore --zone` | `restore.go` | completo (leitura) |
| 015 | Listar pela CLI | `cli_f4.go` | parcial (02-09) |
| 016 | Precedência, validação e `config check` | `internal/config` | completo (leitura; exemplo executado) |
| 016 | Comandos da CLI | `cmd/udns-server` | completo (comparação) |

## Paridade entre API, web, CLI e MCP

| Operação | API | Web | CLI | MCP | A spec diz? |
|---|---|---|---|---|---|
| Zonas e registros | sim | sim | não | sim | sim: a CLI é para operação local |
| Views | sim | sim | não | não | não, para o MCP (02-03) |
| Histórico e restauração de views | não | não | não | não | não (02-02) |
| Contas, tokens, TSIG e troca de chave DNSSEC | sim | sim | só senha | não | sim (012) |
| Consultas e debug: ligar e desligar | sim | sim | sim | não | sim (014) |
| Remover servidor | sim | sim | sim | não | sim |
| Backup: criar, listar, conferir, restaurar | não | não | sim | não | sim (015) |

A coluna da web vem de `docs/web-interface.md`; as telas não foram testadas aqui.

## Verificado sem problemas

- Retenção, backup, GeoIP, certificado, DoT, DoH, MCP e soquete local são de fato iniciados pelo processo (leitura).
- Interrupção de `--new-group` não deixa banco pela metade no destino: só a pasta de preparo (execução).
- `GET /mcp` responde 405, e o cliente do SDK v0.8.0 conecta, lista e chama ferramentas sem `_meta` (execução).
- `initialize` com versão mais nova do padrão negocia 2025-03-26 (execução).
- Token inválido e MCP sem token recebem 401; MCP com sessão web recebe 403 (execução).
- Encerramento sem carga em menos de 1 s (execução).

## Não verificado

- Cliente MCP real de mercado, como o Claude Code; SDK Go v1.8.0 (dependência ausente no cache local).
- Envio, rotação e listagem em um S3 real; só a falha de conexão foi provada.
- Emissão e renovação ACME, syslog, systemd e contêineres: só leitura, por regra desta análise.
- Expurgo de cada prazo com relógio simulado: só o de temporários foi executado.
- Encerramento de sessões após redefinição de senha pelo administrador: a tentativa usou rota errada e não vale.
- Encerramento em 10 s sob carga, `make check` e suíte completa: não executados.
- `cmd/udns-server/{sync,geoip,configcheck,memory,group,signals}.go` não foram lidos inteiros.

## Fora do escopo

- `deploy/examples/traefik/docker-compose.yml:120`: métricas sem autenticação em `:2055`, acessíveis aos contêineres da
  rede `proxy` (segurança).
