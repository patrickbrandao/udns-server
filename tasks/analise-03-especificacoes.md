# Análise 03 — Qualidade das especificações

Data: 2026-12-22 · Commit: 489635d · Escopo: specs 000 a 018, PLAN, INDEX e decisões, comparados com o código,
`openapi.yaml`, configuração, CLI, formatos em disco, protocolo de sincronização e `docs/`.

## Resumo

As specs cobrem bem o caminho normal. As lacunas mais perigosas estão no que acontece fora dele: voltar de versão,
restaurar ou copiar um grupo com muito histórico, retirar um servidor e editar views em servidores separados.
Dois casos perdem dados ou impedem a recuperação sem que o servidor avise de forma clara; ambos foram reproduzidos.
Há também limites que só existem no código, e a revisão da D-0053 não tem registro de ter sido feita.
Nenhuma decisão aceita é contestada aqui. Onde um fato atinge uma delas, o achado traz o fato e o impacto.

| Severidade | Quantidade |
|---|---|
| crítica | 0 |
| alta | 2 |
| média | 8 |
| baixa | 10 |
| informativa | 1 |

As provas ficam fora do repositório, em `/private/tmp/claude-501/s/625431017069/scratchpad/03/src`, uma cópia do commit
com os arquivos `poc03*_test.go` em `internal/sync`, `internal/backup` e `internal/store`.

## Achados

### 03-01 — Voltar de versão como documentado perde edições do servidor

- **Severidade:** alta · **Categoria:** spec ausente
- **Confiança:** provado por execução (a migração foi simulada; ver Evidência)
- **Onde:** `docs/storage.md:382-388`, `internal/sync/engine.go:1442-1522`, `internal/store/apply.go:206`
- **Spec/decisão:** D-0043 ("Voltar de versão é restaurar essa cópia"), specs/007:126, specs/008 "Troca de dados"
- **Situação:** novo
- **Problema:** a cópia `udns.db.schema-<n>` tem a identidade do servidor e uma sequência de lotes antiga. Depois de
  restaurada, o servidor reutiliza números de sequência que os outros já receberam. Os outros tratam esses lotes como já
  recebidos. A specs/008 descreve o sintoma (cópia antiga restaurada "gera erro próprio"), mas nenhuma spec diz como
  voltar de versão em um grupo.
- **Evidência:** basta atualizar o software para existir um lote novo, porque o servidor regrava o próprio registro
  quando a versão muda. `TestPoc03Rollback`: dois servidores, n1 passa de 0.1.0 a 0.2.0 sem edição do usuário e tem o
  banco anterior restaurado. A primeira edição aceita por n1 depois disso nunca chegou a n2. As quatro seguintes
  chegaram, e os dois lados terminaram em "synchronized", com zero lotes pendentes. Resta só o aviso
  `duplicate_identity`. A migração foi simulada pela cópia do arquivo e pela troca do texto da versão.
- **Impacto:** perde-se, sem erro para quem editou, uma edição por lote que o servidor tinha criado depois da cópia
  (inferência a partir de um lote, uma edição). Os servidores passam a responder diferente. O caso está latente: a
  última migração é a 0006, da 0.0.5, e o procedimento só será usado na próxima.
- **Sugestão:** D-0043 é aceita; este é o fato, a decisão e o impacto. Depende do usuário.
- **Pergunta / quem responde:** como um servidor de um grupo volta de versão sem reutilizar a própria identidade?
  Usuário (altera o procedimento de D-0043).

### 03-02 — Limite de 128 MiB fora das specs: backup que não restaura e servidor novo que não entra

- **Severidade:** alta · **Categoria:** spec ausente
- **Confiança:** provado por execução
- **Onde:** `internal/backup/format.go:44-45` e `495-536`, `internal/backup/format.go:387` e `424`,
  `internal/sync/types.go:133-134`, `internal/sync/peer.go:409`
- **Spec/decisão:** specs/015 (restauração completa), specs/008 (cópia completa), specs/000 RNF-05
- **Situação:** o limite é conhecido (tarefa 246, v0.3.8); a consequência é nova
- **Problema:** o leitor do backup recusa mais de 128 MiB descompactados, mas o criador não confere isso. A cópia
  completa da sincronização tem o mesmo teto. Nenhuma spec cita o limite, e ele não aparece em `docs/backup.md` nem em
  `docs/sync.md`.
- **Evidência:** 150 lotes de cerca de 1 MB sobre 15 conjuntos TXT. `TestPoc03BigBackup`: a criação terminou sem erro
  (2.973.413 bytes) e a leitura falhou com `decompressed backup exceeds 134217728 bytes`. `TestPoc03BigHistory`: com
  17 conjuntos vigentes, o servidor novo ficou "em espera" por 60 s, enquanto o outro enviou 149 cópias em sequência.
- **Impacto:** o operador vê backups com sucesso e só descobre na restauração que nenhum serve. Um grupo nesse estado
  também não aceita servidor novo. O histórico (90 dias) conta no volume, então apagar registros não resolve. Um
  servidor morto que continua na lista impede a limpeza dos lotes (specs/004) e agrava. Os lotes foram gravados direto
  no banco; que um editor chegue lá pela API, com 20 requisições/s de até 1 MB, é inferência.
- **Sugestão:** definir na spec o volume máximo suportado e o que ocorre ao se aproximar dele; no mínimo, a criação do
  backup deveria falhar ou avisar quando o resultado não puder ser lido.
- **Pergunta / quem responde:** qual volume de dados com histórico o produto garante restaurar e copiar? Usuário (meta).
  Conferir o limite na criação: agente `dados`.

### 03-03 — Servidor removido segue respondendo dados antigos e aceitando edições, sem aviso

- **Severidade:** média · **Categoria:** spec ausente
- **Confiança:** provado por execução
- **Onde:** `internal/sync/engine.go:2206-2209`, `internal/sync/peer.go:1294-1302`
- **Spec/decisão:** specs/008 "Retirada de um servidor" (linhas 115-119), D-0010
- **Situação:** novo
- **Problema:** a spec diz só que os demais deixam de aceitá-lo. Não diz o que o removido faz, nem como ele volta.
- **Evidência:** `TestPoc03Removed`: após a remoção, o servidor ficou "isolated", com lista de avisos vazia. Um registro
  novo do grupo não chegou a ele, e uma edição que ele aceitou não chegou ao grupo. O motivo só aparece no log.
- **Impacto:** se o NS ainda apontar para ele, clientes recebem respostas velhas por tempo indefinido. O estado é igual
  ao de uma queda de rede, na qual D-0010 manda seguir ativo e as edições são entregues depois; aqui não são.
- **Sugestão:** definir estado e aviso próprios para o removido e o caminho de volta.
- **Pergunta / quem responde:** o removido deve seguir respondendo e aceitando edições? Usuário. Texto do aviso: agente.

### 03-04 — Regra de CNAME não cobre views: edições separadas deixam CNAME e A no mesmo nome

- **Severidade:** média · **Categoria:** spec obscura
- **Confiança:** provado por execução (estado da zona em memória; a resposta DNS não foi testada)
- **Onde:** `internal/store/zones.go:214-261`, `internal/dns/zonecheck.go:45`
- **Spec/decisão:** specs/017 "Comportamento", specs/008 "Quem vence" (linhas 62-67), D-0017
- **Situação:** novo
- **Problema:** a specs/008 desempata CNAME e outros tipos "no mesmo nome"; a specs/017 diz que a view traz só o que
  muda e "o resto vem da padrão". Leitura 1: a regra vale dentro de cada view. Leitura 2: vale para a zona já combinada.
  O código usa a leitura 2 ao validar uma edição local e a leitura 1 ao receber lotes. A D-0053 (linha 437) diz que a
  view é "mesclada sobre a view padrão", mas não trata do conflito.
- **Evidência:** em um servidor, CNAME na view sobre A da padrão é recusado, e o inverso também
  (`TestPoc03ViewCNAME`). Com CNAME na padrão em um servidor e A na view em outro, feitos durante uma separação, os dois
  convergem para uma view com `app.a.example.` A e CNAME ativos (`TestPoc03ViewConflictSync`).
- **Impacto:** a view fica com uma zona que a própria validação recusa, com os dois conjuntos ativos, enquanto D-0017
  pede que um vença, com aviso. A spec também não diz se uma view pode esconder um conjunto da padrão;
  `docs/views.md:20-21` só permite substituir.
- **Sugestão:** escrever a regra de D-0017 para a zona combinada.
- **Pergunta / quem responde:** a exclusividade do CNAME vale por view ou na zona combinada, e quem perde? Usuário (é
  regra de conflito). Esconder conjuntos: usuário (escopo).

### 03-05 — Sem limite por zona, conta ou grupo, nem teto para o registro de acessos

- **Severidade:** média · **Categoria:** spec ausente
- **Confiança:** provado por leitura; tamanho por linha medido
- **Onde:** `internal/api/router.go:211-214`, `internal/api/logs.go:612-634`, `docs/api.md` (seção "Limits")
- **Spec/decisão:** specs/000 RNF-01, specs/004:73-74, specs/010
- **Situação:** novo
- **Problema:** existem limites por requisição e alguns por objeto (100 tokens por conta, 100 chaves TSIG e 32 views por
  zona). Busquei nas specs, no banco, na API e no controle de acesso e não achei teto de zonas, de registros por zona,
  de contas ou de volume de histórico. A specs/000 dá a escala testada, não o comportamento além dela. A specs/004 só
  diz que o tamanho dos arquivos evita encher o disco; o registro de acessos fica no banco, com prazo de 365 dias e sem
  teto.
- **Evidência:** a API grava uma linha também para requisições recusadas por falta de credencial. Medi 87 bytes por
  linha (`TestPoc03AccessLogSize`, 200 mil linhas). A 20 requisições/s, um endereço geraria cerca de 150 MB por dia
  (cálculo).
- **Impacto:** um editor pode aumentar memória e histórico até o caso do 03-02. Um cliente sem credencial pode ocupar
  disco pelo registro de acessos, que não entra no backup nem na sincronização.
- **Sugestão:** definir tetos, ou declarar que não há e qual sinal o operador acompanha.
- **Pergunta / quem responde:** quais tetos por zona, conta e registro de acessos? Usuário (escopo e retenção).

### 03-06 — Convivência com a versão anterior não é testada com um binário anterior

- **Severidade:** média · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `test/sync/scenarios.go:1022-1056`, `internal/sync/types.go:16-20`, `scripts/check-mvp.sh`,
  `test/views/upgrade.go`
- **Spec/decisão:** D-0034, specs/003:120, specs/008 "Compatibilidade"
- **Situação:** novo
- **Problema:** a spec promete falar "a atual e a da minor anterior", mas não liga versão do software a versão do
  protocolo. Também não diz como introduzir um tipo de item novo: pela specs/008, tipo desconhecido recusa o lote, e o
  código então para de aplicar tudo o que vem depois daquela origem (`internal/sync/peer.go:780-795`).
- **Evidência:** o teste usa o motor atual limitado ao protocolo 1, com o texto `0.0.3-compat`. O teste de reinício
  gradual usa a mesma imagem, e o banco "v0.1.0" é criado com o código atual. O único registro com binários publicados é
  a troca manual 0.3.11 para 0.3.12 (`tasks/ESTADO.md:16`).
- **Impacto:** uma quebra entre versões vizinhas só apareceria no servidor do operador.
- **Sugestão:** tabela versão do software/versão do protocolo na specs/008 e teste com o binário da versão anterior.
- **Pergunta / quem responde:** como um tipo de item novo entra sem parar servidores da minor anterior? Usuário
  (protocolo é contrato público). Teste com binário publicado: `revisor`.

### 03-07 — Revisão da D-0053 sem registro, e sessão autônoma sem fim definido

- **Severidade:** média · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md:3`, `tasks/PENDENCIAS.md`,
  `tasks/ESTADO.md:5-8`
- **Spec/decisão:** D-0047, D-0053, specs/002 "Escalonamento"
- **Situação:** novo
- **Problema:** a D-0053 deve ser revista "quando o usuário ler a lista, ao fim da sessão autônoma". O ESTADO declara o
  projeto concluído, mas nada diz que a sessão acabou, e a pendência não está em `PENDENCIAS.md`, que só traz P-02.
  A diferença importa: na sessão, o agente decide e segue; fora dela, para e pergunta.
- **Evidência:** a D-0053 contém contratos públicos (rotas de views, comportamento de DoT e DoH; linhas 438-441) e itens
  com gatilho já passado: linha 224 (análise de segurança da F3), 228 e 263 (testes da F3) e 240 (F2). Não achei no
  arquivo o resultado dessas revisões.
- **Impacto:** a D-0053 diz que cada item vale como contrato até ser revisto, então contratos públicos seguem valendo
  sem a aprovação que a specs/002 pede. Um agente novo não sabe qual regra de escalonamento seguir.
- **Sugestão:** depende do usuário.
- **Pergunta / quem responde:** a sessão autônoma terminou? Cada item da D-0053 está aceito? Usuário.

### 03-08 — O contrato do protocolo de sincronização só está completo no código

- **Severidade:** média · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `internal/sync/protocol.go:16-107`, `internal/sync/tls.go`, `internal/sync/types.go:116-136`
- **Spec/decisão:** specs/008 "Interfaces e contratos", specs/001, D-0012
- **Situação:** novo
- **Problema:** a specs/002 trata o protocolo como contrato público, e a specs/008 dá uma linha por mensagem.
- **Evidência:** busquei em `specs/` e `docs/` e não achei `instance_id`, `mac_prev`, o campo `served` nem o rótulo do
  exportador TLS. Também faltam os códigos de erro, o limite de 4096 bytes da autenticação, a composição do HMAC e o
  formato do lote e da cópia completa.
- **Impacto:** dois implementadores não conversariam entre si, e uma mudança incompatível passa sem ser percebida como
  mudança de contrato. A prova do segredo não pode ser analisada só pela spec.
- **Sugestão:** descrever campos, códigos e cálculo do HMAC na specs/008, a partir do que o código faz.
- **Pergunta / quem responde:** o que existe hoje é o contrato? Usuário aprova; o agente `dados` redige.

### 03-09 — DNS UPDATE aceito por DoT e DoH, fora do que a spec diz

- **Severidade:** média · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `docs/dns.md:343`, `docs/dot-doh.md:82`, `internal/server/tcp.go:237-265`
- **Spec/decisão:** specs/013:61 ("na mesma porta do DNS, por UDP e TCP"), specs/018
- **Situação:** o comportamento é conhecido (tarefas da auditoria tratam seus limites); a divergência com a spec é nova
- **Problema:** a escrita por DNS UPDATE também funciona na porta 853 e em `/dns-query`. Nenhuma das duas specs
  autoriza.
- **Impacto:** quem filtra a porta 53 para bloquear UPDATE continua com escrita aberta pelo HTTPS. A assinatura TSIG
  continua exigida, então não é acesso sem credencial.
- **Sugestão:** depende do usuário: registrar os quatro transportes na specs/013 ou restringir.
- **Pergunta / quem responde:** UPDATE deve ser aceito por DoT e DoH? Usuário (contrato público e segurança).

### 03-10 — Critérios de aceite sem marca, sem mapa de testes e alguns não verificáveis

- **Severidade:** média · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `specs/000-visao-geral.md:76`, `specs/005-protocolo-dns.md:129`, `specs/007-armazenamento.md:18`,
  `docs/performance.md`
- **Spec/decisão:** specs/002 "Definition of Done", D-0027, D-0032
- **Situação:** novo
- **Problema:** os 65 critérios das 19 specs estão `[ ]`. O ESTADO afirma "65/65" cobertos, mas não achei a relação
  entre critério e teste.
- **Evidência:** a "máquina de referência" (specs/005 e 007) não é definida em spec nenhuma. A specs/000 pede resultado
  registrado a cada versão, e `docs/performance.md` não tem seção para 0.3.11 nem 0.3.12. As medições registradas são
  arm64, embora o produto seja entregue também para amd64. Para a 0.3.12, o ESTADO cita só `make check`, e não
  `make check-full`, que a specs/002 pede antes de cada versão.
- **Impacto:** ninguém consegue conferir se um critério passou, nem perceber quando deixa de passar.
- **Sugestão:** mapa critério/teste em `docs/development.md` e definição da máquina de referência.
- **Pergunta / quem responde:** qual é a máquina de referência, e amd64 precisa ser medido? Usuário (meta). Mapa:
  `revisor`.

### 03-11 — MCP não conhece views, e a spec não diz se deveria

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por leitura (busca por "view" em `internal/mcp`, `docs/mcp.md` e specs/012)
- **Onde:** `internal/mcp/`, `docs/mcp.md:34-42`
- **Spec/decisão:** D-0018 ("Mudanças na API precisam ser refletidas no MCP"), specs/012, specs/017
- **Situação:** novo
- **Problema:** a API ganhou rotas e parâmetro de view na F6; o MCP não.
- **Impacto:** um agente de IA altera a view padrão sem saber que parte dos clientes recebe outra resposta.
- **Sugestão:** cumprir D-0018 ou registrar a exceção na specs/012.
- **Pergunta / quem responde:** views entram no MCP? Usuário (contrato público).

### 03-12 — Limites que só existem no código ou em `docs/`

- **Severidade:** baixa · **Categoria:** spec ausente
- **Confiança:** provado por leitura
- **Onde:** `internal/server/tcp.go:355-383` e `475-520`, `internal/server/listen.go:84-166`,
  `internal/sync/types.go:122-135`, `docs/dot-doh.md:32` e `82`
- **Spec/decisão:** specs/005, 008, 013 e 018:22
- **Situação:** parte conhecida como entrega de auditoria; ausência nas specs, nova
- **Problema:** as specs não trazem: 8 negociações TLS por origem e 64 no total (DoT e sincronização), fila de UPDATE
  com 4 executores e 64 posições, 256 lotes adiados e 5 s de escrita em DoH. A specs/018:22 diz que "o limite por origem
  vale para os dois": pode ser o de conexões ou o de respostas. O código limita respostas em DoT, mas não em TCP comum.
- **Impacto:** o operador vê recusas que a spec não explica, e um agente pode mudar o valor sem saber que é regra.
- **Sugestão:** uma tabela de limites por spec.
- **Pergunta / quem responde:** qual limite por origem vale em DoT e DoH? Usuário (segurança). Tabela: agente `dns`.

### 03-13 — Retenção de perfis pprof que o produto não cria

- **Severidade:** baixa · **Categoria:** recurso ausente
- **Confiança:** provado por leitura (busca por `runtime/pprof` e `net/http/pprof` em `cmd` e `internal`)
- **Onde:** `internal/store/retention.go:809`, `specs/004-dados-e-retencao.md:70`,
  `specs/016-configuracao-e-cli.md:68`
- **Spec/decisão:** specs/004, 016
- **Situação:** novo
- **Problema:** há chave de configuração, prazo e limpeza para arquivos que nada gera.
- **Impacto:** o operador procura um recurso que não existe.
- **Sugestão:** especificar como se gera um perfil ou retirar a chave.
- **Pergunta / quem responde:** o recurso é desejado? Usuário (chave de configuração é contrato público).

### 03-14 — Auditoria fora do backup, sem que a spec do backup diga

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `docs/storage.md:400`, `docs/logs.md` ("Audit and Access Logs")
- **Spec/decisão:** specs/015:22 ("sem sessões nem registros de acesso"), D-0039
- **Situação:** novo
- **Problema:** pela spec, a auditoria deveria estar na cópia, porque só sessões e acessos são excluídos. O produto
  também exclui a auditoria. A D-0053 (linha 434) lista o conteúdo da cópia sem ela, mas não diz que foi excluída.
- **Impacto:** depois de restaurar, perde-se um ano de registro de quem mudou contas e permissões.
- **Sugestão:** depende do usuário.
- **Pergunta / quem responde:** a auditoria deve ir para o backup? Usuário (retenção).

### 03-15 — Disco cheio: a spec pede sinal e não diz onde

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `specs/001-arquitetura.md:54`, `internal/api/problem.go:213`, `internal/store/txn.go:187-205`
- **Spec/decisão:** specs/001, 014
- **Situação:** o tratamento da recusa é conhecido (tarefa 102); a falta de sinal é nova
- **Problema:** com o disco cheio, a edição é recusada com `storage_full`, sem parar as gravações. A métrica
  `udns_database_writes_stopped` cobre outro caso, o de resultado incerto. Não achei métrica nem aviso de tela para
  disco cheio, e nenhuma spec dá o espaço necessário por zona, histórico, cópias e backups.
- **Impacto:** o operador só descobre quando alguém tenta editar.
- **Sugestão:** definir o sinal e uma estimativa de espaço.
- **Pergunta / quem responde:** qual sinal? Agente `api`, se for só métrica nova documentada; na dúvida, usuário.

### 03-16 — Gatilhos das demais decisões provisórias sem conclusão escrita

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** linha 3 de `specs/decisions/0005`, `0012`, `0015`, `0045` e `0046`
- **Situação:** novo
- **Problema:** D-0005: o teste mediu p99 de 154 a 155 ms, então o gatilho (1 s inviável) foi avaliado e não ocorreu.
  D-0012: há testes do canal na F3 (`tasks/ESTADO.md:165`), mas não localizei a análise de segurança que é o gatilho.
  D-0015: um DS com algoritmo 13 foi publicado para um domínio real (`ESTADO:16`), sem recusa. D-0045: não achei
  avaliação escrita. D-0046: não ocorreu.
- **Impacto:** decisões já confirmadas pela prática continuam como provisórias, e a de segurança segue sem análise.
- **Sugestão:** levar as cinco ao usuário junto com o 03-07.
- **Pergunta / quem responde:** D-0005 e D-0015 passam a aceitas? Onde está a análise da D-0012? Usuário.

### 03-17 — Tabela de ameaças sem editor mal-intencionado nem servidor do grupo comprometido

- **Severidade:** baixa · **Categoria:** spec ausente
- **Confiança:** provado por leitura
- **Onde:** `specs/003-infraestrutura-e-operacao.md:135-145`
- **Spec/decisão:** specs/003, D-0011, D-0021
- **Situação:** novo
- **Problema:** a tabela trata de atacante externo e de segredo vazado. Não trata de uma conta de editor hostil nem de
  um servidor do grupo invadido, que recebe chaves DNSSEC e TSIG decifradas pelo canal.
- **Impacto:** não há base para decidir os tetos do 03-05 nem o que trocar depois de uma invasão. A specs/008 orienta
  trocar só o segredo do grupo, e as chaves já copiadas continuariam válidas.
- **Sugestão:** acrescentar as duas linhas, com a resposta de cada uma.
- **Pergunta / quem responde:** o que o produto promete nesses dois casos? Usuário (segurança).

### 03-18 — Repositório público sem canal para falhas nem política de suporte

- **Severidade:** baixa · **Categoria:** spec ausente
- **Confiança:** provado por leitura (não há `SECURITY.md`, `CONTRIBUTING` nem `.github`)
- **Spec/decisão:** D-0034, D-0049
- **Situação:** novo
- **Problema:** nada diz como relatar uma falha em particular, nem quais versões recebem correção e por quanto tempo.
- **Impacto:** uma falha pode ser relatada em público antes da correção.
- **Sugestão:** depende do usuário.
- **Pergunta / quem responde:** qual canal e quais versões têm suporte? Usuário.

### 03-19 — Nada definido depois da F7

- **Severidade:** baixa · **Categoria:** spec ausente
- **Confiança:** provado por leitura
- **Onde:** `specs/PLAN.md` (termina na F7), `specs/000-visao-geral.md`
- **Situação:** novo
- **Problema:** a importação de zonas foi excluída só do MVP, e a exportação não aparece em `openapi.yaml`,
  `docs/api.md`, `docs/cli.md` nem `docs/web-interface.md`. Não há critério para a 1.0.0, embora P-02 esteja adiado para
  antes dela.
- **Impacto:** quem migra de outro servidor digita ou programa a carga pela API, e não tem saída em arquivo de zona.
- **Sugestão:** depende do usuário.
- **Pergunta / quem responde:** importação e exportação entram? O que define a 1.0.0? Usuário (escopo).

### 03-20 — Textos desatualizados e referências trocadas

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Situação:** novo
- **Problema e evidência:**
  - `specs/002-organizacao-do-trabalho.md:57` e `specs/decisions/HISTORY.md:61` dizem que o repositório é privado; ele é
    público desde 2026-12-22 (`tasks/ESTADO.md:19`).
  - `specs/003-infraestrutura-e-operacao.md:168` e `specs/PLAN.md:88` citam o gatilho de D-0033, já confirmada em
    definitivo. `specs/003:84-86` ainda descreve o Compose da F2 e da F3 como transição.
  - `specs/016-configuracao-e-cli.md:47` diz "emissor público definido na F4". A linha 29 lista o que `SIGHUP` relê sem
    `geoip.file` nem os segredos de sincronização, que `docs/configuration.md` e `docs/sync.md` dizem ser relidos.
  - A specs/017 diz que o contrato "será definido no início da F6"; a F6 já foi entregue. A specs/018 tem frase igual.
  - `docs/performance.md:10-13` troca os números: vazão é RNF-02 da specs/000, 5 ms é RNF-03, e os tempos da API são da
    specs/009.
  - A specs/005 não tem regra geral para zona pai e filha hospedadas juntas; só trata o registro DS.
- **Impacto:** um agente que siga o texto toma o estado antigo como atual.
- **Pergunta / quem responde:** correções de texto: agente da área. HISTORY e `specs/decisions/`: usuário.

### 03-21 — Teste com domínio real só registrado para as duas últimas versões

- **Severidade:** informativa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `tasks/ESTADO.md:16`, `25` e `127`
- **Spec/decisão:** D-0051, D-0052
- **Situação:** já conhecido (P-09, encerrado em `tasks/ESTADO.md:14`)
- **Problema:** D-0051 pede o teste a cada versão desde a 0.1.0; achei registro só para 0.3.11 e 0.3.12. A 0.3.12 saiu
  depois das duas auditorias limpas, que foram sobre a 0.3.11.
- **Pergunta / quem responde:** uma versão posterior reabre o ciclo de D-0052? Usuário.

## Verificado sem problemas

- INDEX lista as 19 specs, e HISTORY lista D-0000 a D-0053, como os arquivos. Os links entre specs existem.
- Assuntos que conferi e estão definidos: transferência para servidores de terceiros (fora de escopo, D-0003), perda da
  chave mestra (specs/007), relógio errado (specs/007 e D-0053) e perda do grupo inteiro (specs/015, salvo o 03-02).
- A migração publicada `0001_server.sql` foi editada depois (f332502), mas só em um comentário.

## Não verificado

- Não li por inteiro `openapi.yaml`, `CHANGELOG.md`, `tasks/ESTADO.md`, `docs/development.md`, `docs/acme.md`,
  `docs/metrics.md`, `docs/logging.md`, `docs/web-interface.md` nem o código de `web/`. Uma regra que só exista ali
  pode ter escapado; "não achei" vale para as buscas citadas.
- 03-01 com uma migração real, pois não há migração pendente.
- 03-04: qual resposta DNS e qual prova DNSSEC saem de um nome com A e CNAME ativos.
- Se restaurar o histórico da zona padrão trata as edições das views.
- `make check`, `make check-full` e contêineres não foram executados, por regra desta sessão.

## Fora do escopo

- 03-02 e 03-05 também interessam às análises de disco, memória e segurança.
