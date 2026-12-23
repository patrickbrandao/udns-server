# Análise 09 — Interface web

Data: 2026-12-22 · Commit: 489635d · Escopo: `web/` inteiro, contra as specs 011, 006, 008, 010, 013, 014, 015 e 017,
`openapi.yaml` e `docs/web-interface.md`.

## Resumo

Todas as telas da spec 011 existem e funcionam. Não encontrei XSS, segredo guardado no navegador, violação da CSP nem
controle oferecido a papel que não pode usá-lo. Os problemas reais estão em quatro pontos: alterações feitas em views
nomeadas não têm histórico nem restauração; a tela não percebe um servidor que aceita a conexão e não responde; o
formulário de TXT junta strings separadas; e o formulário de view pode desfazer, sem aviso novo, a alteração de outra
pessoa. Em zonas grandes, a lista de registros não é virtualizada e volta ao início a cada gravação.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 0 |
| Média | 5 |
| Baixa | 5 |
| Informativa | 2 |

As provas rodaram em cópia do commit, com o binário em 127.0.0.1 e o Google Chrome sem janela. A máquina era dividida
com outros agentes: os tempos têm ruído; contagens, nós e memória, não.

## Achados

### 09-01 — Alterações em views nomeadas não aparecem no histórico nem podem ser restauradas

- **Severidade:** média · **Categoria:** recurso ausente, spec ausente
- **Confiança:** provado por execução
- **Onde:** `web/src/pages/zone/HistoryPage.tsx:32`, `web/src/api/client.ts` (`history`, `planRestore`, `restore`),
  `openapi.yaml:1180` (sem parâmetro `view`), `internal/api/history.go`; o banco já tem o suporte em
  `internal/store/restore.go:253`
- **Spec/decisão:** 011 (tela Histórico: "linha do tempo, comparação e restauração"), 007 RF-04, D-0019. A 017 e o
  contrato da F6 em D-0053 não dizem nada sobre histórico de views.
- **Situação:** novo (sem menção em `ESTADO.md` nem `CHANGELOG.md`)
- **Problema:** criar, mudar ou excluir um registro em uma view não gera nada visível no histórico. Filtrado pelo nome,
  a tela afirma o contrário do que ocorreu: "No change to this name is kept."
- **Evidência:** pela tela, gravei `secret-app A 10.0.0.9` na view `internal`. Resultado:
  ```
  history mentions the view change: false
  filtered: No change to this name is kept.
  GET /zones/example.net/history?view=internal -> 400 malformed_request (unknown parameter)
  ```
  A auditoria também não registra alterações de registros (`a.audit` só cobre `view.create`, `view.update` e
  `view.delete`).
- **Impacto:** não há como saber pela interface ou pela API quem mudou uma resposta de view, nem desfazer. Excluir uma
  view apaga todas as sobreposições; o diálogo diz que elas somem, mas não que não há volta. "Compare with now" fala em
  "the whole zone", mas só trata a view padrão.
- **Sugestão:** depende do usuário, por tocar o contrato: expor `view` no histórico e na restauração. Até lá, a tela
  deve dizer que o histórico só cobre a view padrão, e o diálogo de exclusão, que não há volta.

### 09-02 — Servidor que aceita a conexão e não responde nunca é avisado

- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `web/src/api/client.ts` (`call`, sem limite de tempo), `web/src/layout/StatusProvider.tsx:26-47`
- **Spec/decisão:** 011 ("um aviso fixo indica quando o servidor está isolado ou atrasado");
  `docs/web-interface.md` ("it does not answer")
- **Situação:** novo
- **Problema:** nenhuma requisição tem limite de tempo. O aviso "The server is not answering" só aparece quando a
  requisição falha. A leitura de `/status` também não confere se a anterior terminou: a cada 15 s começa outra.
- **Evidência:** com o processo do servidor suspenso (SIGSTOP) e a tela aberta:
  ```
  17s   open 1   banner: "Automatic backups are not enabled."
  65s   open 5   banner: igual     main: "Loading the zone…"
  125s  open 9   banner: igual     main: "Loading the zone…"
  ```
  Em 125 s, nenhum aviso, nenhum erro e nenhum botão para tentar de novo.
- **Impacto:** ocorre com máquina congelada, VPN caída ou firewall que descarta pacotes. O usuário vê dados velhos como
  atuais. Uma gravação fica em "Saving…" sem prazo. Em HTTP/1.1, o navegador abre só 6 conexões por origem: depois de
  cerca de 90 s, as leituras de estado ocupam todas, e as ações novas esperam na fila.
- **Sugestão:** limite de tempo por requisição, um pouco acima do limite do servidor (50 s), e um menor para `/status`;
  não iniciar uma leitura de estado com outra em andamento. Uma gravação que estoura o limite já tem tratamento pronto
  ("may have been done").

### 09-03 — O formulário de TXT junta strings separadas e troca bytes que não são UTF-8

- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `web/src/dns/records.ts` (`unquote`, `quote`, `parseRecord`, `formatRecord`)
- **Spec/decisão:** 005 ("o formato de texto dos registros segue a RFC 1035 [...] é o mesmo usado na API e na
  interface"). A própria tela diz "In the form of a zone file".
- **Situação:** novo
- **Problema:** o registro é lido para um texto único e reescrito em pedaços de 255 bytes. As divisões originais somem.
  Isso ocorre ao editar um registro existente e também ao digitar um novo em "Edit as text". Bytes fora de UTF-8 viram
  U+FFFD. O registro em que ninguém mexe é preservado.
- **Evidência:** pela tela, com gravação e leitura pela API:
  ```
  digitado em "Edit as text":  "txtvers=1" "path=/other"
  gravado:                     "txtvers=1path=/other"

  antes "txtvers=1" "path=/status"   depois de acrescentar "2":  "txtvers=1path=/status2"
  antes "\200\201abc"                depois de acrescentar "d":  "\239\191\189\239\191\189abcd"
  ```
  A API, com o mesmo texto, guarda as strings separadas.
- **Impacto:** quebra registros em que cada string tem sentido próprio, como os de DNS-SD (RFC 6763). Pela interface, é
  impossível criar um deles. SPF, DKIM e DMARC não são afetados, porque quem lê junta as strings. A revisão mostra a
  diferença, mas sem alertar.
- **Sugestão:** manter as strings do modo texto como foram escritas; no modo de campos, avisar ou oferecer uma entrada
  por string quando o registro tiver mais de uma; recusar a edição por campo de bytes que não são texto.

### 09-04 — Salvar uma view depois de um conflito desfaz a alteração da outra pessoa

- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `web/src/pages/zone/ViewsPage.tsx` (`ViewDialog`: `setBase(conflict)` e `save.settle()` em `onRead`)
- **Spec/decisão:** 011 ("mostra o valor atual ao lado do digitado, sem perder o texto"); 009, edição concorrente
- **Situação:** novo
- **Problema:** com o 412, a tela mostra os valores atuais e o botão "Read what is there now". O botão troca a versão
  de base, apaga da tela os valores atuais e não atualiza os campos em que a pessoa não mexeu. O próximo "Save view"
  envia os valores antigos desses campos com a versão nova, e o servidor aceita.
- **Evidência:** uma pessoa acrescenta a rede `172.16.0.0/12`; a outra, com o formulário já aberto, muda só a
  prioridade:
  ```
  while refused:  Current networks | 10.0.0.0/8, 172.16.0.0/12
  after Read:     valores atuais na tela: 0 | campo Networks: "10.0.0.0/8"
  on the server:  "priority":20,"networks":["10.0.0.0/8"]
  ```
- **Impacto:** a rede acrescentada some, e os clientes dela passam a receber a resposta de outra view. Como views não
  têm histórico (09-01), não há como recuperar o valor pela tela.
- **Sugestão:** usar `useEdits`, como a tela de conta já faz: campo não tocado segue o servidor, e campo disputado
  mostra o valor atual ao lado.

### 09-05 — Lista de registros sem virtualização, em páginas fixas de 100, que volta ao início a cada gravação

- **Severidade:** média · **Categoria:** RAM, CPU
- **Confiança:** provado por execução
- **Onde:** `web/src/pages/zone/RecordsPage.tsx` (`Table` com todas as linhas), `web/src/hooks/usePages.ts`,
  `web/src/api/client.ts` (`rrsets` não envia `limit`)
- **Spec/decisão:** 011 (tela Zona); 000 e D-0007 (50 mil registros). Nenhuma spec diz quantos registros a tela suporta.
- **Situação:** novo
- **Problema:** são três efeitos juntos. A tela nunca envia `limit`: usa o padrão de 100, embora a API aceite 1000.
  Todas as linhas carregadas ficam na página. Cada gravação relê só a primeira página e descarta as outras.
- **Evidência:** zona com 10 mil conjuntos:

  | Linhas carregadas | Nós na página | Memória JavaScript |
  |---|---|---|
  | 100 | 2.471 | 7,6 MB |
  | 1.000 | 22.278 | 41,3 MB |
  | 5.000 | 110.278 | 186,1 MB |
  | 10.000 | 220.278 | 367,2 MB |

  Foram 99 cliques em "Load more" para chegar ao fim. Marcar uma linha para exclusão levou 227 ms com 10 mil linhas.
  Depois de gravar uma alteração na linha 9.000: `rows 100`, `First 100 shown.`, e a rolagem foi de 474.648 para
  4.959 px.
- **Impacto:** com mais de 100 conjuntos, quem edita uma linha adiante perde o lugar a cada gravação. Percorrer uma zona
  grande custa centenas de MB no navegador. O filtro por nome contorna o caso de quem sabe o que procura.
- **Sugestão:** depois de gravar, reler o mesmo número de itens ou só aplicar o resultado, que já vem na resposta; pedir
  páginas maiores; virtualizar as linhas.

### 09-06 — Filtro de zona do registro de consultas dispara uma varredura completa a cada pausa na digitação

- **Severidade:** baixa · **Categoria:** CPU, disco
- **Confiança:** provado por execução
- **Onde:** `web/src/pages/QueriesPage.tsx`, `web/src/ui/SearchField.tsx:12` (pausa de 250 ms),
  `internal/log/query.go` (`ReadQueryLogContext`)
- **Spec/decisão:** 014; 003 (contêiner com 1 CPU)
- **Situação:** novo
- **Problema:** o campo pede o nome inteiro da zona, mas envia o que já foi digitado. Um nome parcial não casa com nada,
  então o servidor lê e interpreta todos os arquivos, até 1 GB por padrão.
- **Evidência:** arquivo de 346 MB. `zone=example.net`: 3 ms. `zone=exampl`: 2.458 ms, com 2,6 s de CPU. Digitar
  `example.net` com 400 ms entre teclas fez 11 requisições e gastou 4,4 s de CPU do servidor em 6 s.
- **Impacto:** quase um núcleo ocupado enquanto se digita, em um servidor que também responde DNS. Só administradores
  chegam à tela, e só pesa com o registro de consultas em uso.
- **Sugestão:** nos filtros de nome inteiro, enviar só com Enter ou ao sair do campo. O mesmo vale para "Account" e
  para o nome no histórico, em que o custo é menor.

### 09-07 — Edição em bloco sem "selecionar todos"

- **Severidade:** baixa · **Categoria:** recurso ausente
- **Confiança:** provado por execução (nenhuma caixa no cabeçalho da tabela)
- **Onde:** `web/src/pages/zone/RecordsPage.tsx` (coluna `Select`)
- **Spec/decisão:** 011 ("edição de várias linhas em um lote")
- **Situação:** novo
- **Problema:** há "Change TTL" e "Delete" para as linhas marcadas, mas cada linha precisa ser marcada à mão. Também não
  há seleção de intervalo com Shift.
- **Impacto:** mudar o TTL de 100 registros antes de uma migração exige 100 cliques.
- **Sugestão:** caixa no cabeçalho que marque as linhas carregadas, dizendo quantas são.

### 09-08 — Telas de estado não se atualizam sozinhas

- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por leitura
- **Onde:** `web/src/pages/zone/DnssecPage.tsx`, `web/src/pages/ServersPage.tsx`, `web/src/pages/LoggingPage.tsx`
- **Spec/decisão:** 011 (Servidores: "estado de cada um, atraso, conexões"), 006 (esperas)
- **Situação:** novo
- **Problema:** as três leem uma vez. Só o aviso do topo é relido, a cada 15 s. Em DNSSEC, "Nothing to do until 10:00"
  continua na tela às 10:05, e o DS novo não aparece. Em Servidores, os cartões podem dizer "Synchronized" com o aviso
  do topo dizendo "isolated". Em Logs, "On until" continua depois do prazo. Nenhuma diz a hora da leitura.
- **Impacto:** informação velha apresentada como atual, justo durante uma troca de chave ou uma falha.
- **Sugestão:** reler quando o prazo mostrado vence e quando o estado de `/status` muda, ou mostrar a hora da leitura.

### 09-09 — O formulário recusa valores que o servidor aceita

- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `web/src/dns/records.ts` (`checkValues`), `web/src/dns/names.ts:9` (`labelPattern`)
- **Spec/decisão:** 005; 011
- **Situação:** novo
- **Problema:** validação própria, mais estreita que a do servidor.
- **Evidência:** a API respondeu 200 a todos; a tela recusou todos:

  | Tipo | Valor | Mensagem da tela |
  |---|---|---|
  | CAA | `0 issue ""` | "Value is required." |
  | TXT | `""` | "Text is required." |
  | CNAME | `a+b.example.org.` | "is not a valid name" |
  | CNAME | `my\.host.example.org.` | "is not a valid name" |

  Um nome com hífen no início, como `-bad.example.org.`, também é aceito pela API e recusado por `checkValues`.
- **Impacto:** pequeno. O registro criado por outro meio aparece e pode ser excluído, e o campo não tocado é preservado.
  Mas não dá para criá-lo pela tela.
- **Sugestão:** aceitar os dois valores vazios. Nos nomes, avisar em vez de recusar, ou deixar a decisão para a
  simulação do lote, que já existe.

### 09-10 — A spec 011 não cobre a tela de views nem define limites da interface

- **Severidade:** baixa · **Categoria:** spec ausente
- **Confiança:** provado por leitura
- **Onde:** `specs/011-interface-web.md` (tabela de telas), `specs/017-views-e-geoip.md`
- **Situação:** novo
- **Problema:** a tabela para na F4: a tela Views, entregue na F6, não está nela, e a 017 só diz que "a tela avisa" sem
  a base GeoIP. Faltam também regras para: histórico de views (09-01), servidor que não responde (09-02), idade dos
  dados na tela (09-08) e tamanho de zona suportado pela lista (09-05).
- **Impacto:** as lacunas dos achados acima passaram pelas revisões porque não havia critério escrito.
- **Sugestão:** depende do usuário: requisito novo precisa de aprovação.

### 09-11 — Sair em uma aba não avisa as outras

- **Severidade:** informativa · **Categoria:** segurança
- **Confiança:** provado por execução
- **Onde:** `web/src/session/SessionProvider.tsx` (`setAccount` só avisa o canal quando há conta nova)
- **Situação:** novo
- **Problema:** depois de "Sign out" em uma aba, a outra continuou mostrando a zona por 15,3 s, até a leitura seguinte
  de `/status`. Aba oculta não lê o estado: só percebe depois de voltar a ser vista. Mesmo com o diálogo de sessão
  encerrada, os 100 registros seguem na página, atrás dele. Isso é deliberado, para não perder o que foi digitado.
- **Impacto:** exposição curta em máquina compartilhada. Nenhuma ação é aceita: o servidor já encerrou a sessão.
- **Sugestão:** avisar a saída pelo mesmo canal que já avisa a entrada.

### 09-12 — Leitor não compara o histórico com o estado atual, e a revisão prevista não ocorreu

- **Severidade:** informativa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `web/src/pages/zone/HistoryPage.tsx` (`canEdit` em "Compare with now");
  `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md`, "Interface ligada à API"
- **Situação:** já conhecido (D-0053, com nota "Revisar na F3, com a tela de histórico")
- **Problema:** a 010 dá ao leitor "ver registros e histórico", e a 011 põe a comparação na tela de histórico. A
  comparação usa a simulação da restauração, que a API recusa ao leitor. Não encontrei registro da revisão prevista.
- **Sugestão:** depende do usuário: confirmar a restrição.

## Telas, ações e regras exigidas

| Item | Origem | Situação |
|---|---|---|
| Login, troca de senha obrigatória no primeiro acesso | 011, 010 | completo |
| Zonas: busca, estado do DNSSEC, criar | 011 | completo |
| Excluir zona digitando o nome | 011 | completo |
| Zona: filtro por nome, tipo e inativos; formulário por tipo; lote | 011 | parcial (09-03, 09-05, 09-07, 09-09) |
| Zona reversa a partir de um bloco, com RFC 2317 | 011 | completo |
| DNSSEC: estado, DS para copiar, troca, cancelamento, desativação, chave perdida | 011, 006 | parcial (09-08) |
| Histórico: linha do tempo, comparação, restauração | 011 | parcial: só a view padrão (09-01) |
| Contas, papéis por zona, redefinir senha, desativar, excluir | 011, 010 | completo |
| Tokens próprios e chaves TSIG, com restrição ACME | 011, 013 | completo |
| Servidores: estado, atraso, conexões, avisos, retirada com orientação sobre o segredo | 011, 008 | parcial (09-08) |
| Registro de consultas por servidor e por zona, debug, auditoria, acessos | 011, 014 | completo (custo em 09-06) |
| Views: criar, editar, excluir, seletor nos registros, aviso sem GeoIP | 017 | parcial (09-01, 09-04) |
| Conflito em registros mostra o valor atual ao lado do digitado | 011 | completo |
| Conflito em views | 011 | parcial (09-04) |
| Inativo marcado com o motivo; aviso antes de excluir o vencedor | 011, 008 | completo |
| Aviso fixo de isolado ou atrasado | 011 | completo; servidor travado não é avisado (09-02) |
| Aviso de TXT ACME com mais de 24 h | 013 | completo |
| Aviso enquanto houver registro de consultas ligado | 014 | completo |
| Avisos de backup sem chave ou com falha, e de certificado não renovado | 015, 003 | completo |
| Itens que esperam a parte sigilosa | 008 | completo na contagem; a API não diz quais são |
| Hora local com UTC ao lado; tema claro e escuro | 011 | completo |

**Capacidades da API sem tela:** `type` no filtro do histórico, `limit` nas listas e `geoip.updated_at`. As rotas de um
único conjunto (`/rrsets/{name}/{type}`) são cobertas pelo lote. Nenhuma delas é exigida pela 011.

## Verificado sem problemas

- **Tipos, lint e dependências:** `tsc` e `eslint --max-warnings=0` sem erro; `npm audit` com 0 vulnerabilidades.
- **Teste em navegador do projeto:** `node scripts/browser-test.mjs` inteiro na cópia: 493 linhas `ok`, "No problems
  found", saída 0. Cobre axe-core, foco, teclado, temas, 360 e 1280 px, servidor real e matriz de papéis.
- **XSS:** TXT com `<img onerror>` e `<script>` aparece como texto e não executa. Não há `innerHTML`,
  `dangerouslySetInnerHTML`, `window.open` nem `target="_blank"` em `web/src/`.
- **CSP:** nenhuma violação no fluxo de login, edição, revisão e gravação com o servidor real.
- **Redirecionamento depois do login:** `destination.ts` só aceita caminho interno; recusa `//`, `\` e controles.
- **Armazenamento:** `localStorage` e `sessionStorage` vazios depois do uso; o cookie não é lido por script.
- **CSRF no cliente:** toda requisição que não é GET leva `X-UDNS-Request`; as com sessão levam `X-UDNS-Account`.
- **Segredo único:** token e chave TSIG aparecem em um diálogo que só fecha pelo botão; não vão para o endereço.
- **Build:** sem source maps e sem dados simulados em `dist/`.
- **Primeiro acesso:** 187 KB transferidos, incluindo a API, contra o limite de 500 KB. Um só pacote JavaScript, de
  575 KB (176 KB em gzip). Dividir por rota traria ganho pequeno.
- **Cache e compressão:** `/assets/` com gzip e um ano; `index.html` com `no-store` e nonce novo.
- **Polling:** 0 leituras em 33 s com a aba oculta. `/status` não renova a sessão nem entra no registro de acessos.
- **Filtro de registros:** 3 teclas seguidas geram 1 requisição.
- **Lote grande no histórico:** abrir 1.000 alterações levou 174 ms.
- **Timers e listeners:** os de `StatusProvider`, `NotifyProvider`, `SearchField`, `SessionProvider` e `Dialog` são
  desfeitos ao sair.
- **Sessão expirada:** o diálogo volta à mesma tela, sem perder o que foi digitado.

## Não verificado

- Leitor de tela real, Firefox e Safari: só o Chrome foi usado.
- Tempo de carga em 10 Mbit/s: medi os bytes, não simulei a rede.
- O esgotamento das conexões de 09-02 em HTTP/2: o teste foi em HTTP/1.1.
- Grupo com vários servidores reais: os estados "isolated", "delayed" e "partial" foram vistos só no teste do projeto,
  com dados simulados.
- `make check` e a suíte inteira de testes de unidade, por regra da sessão.

## Fora do escopo

- As respostas JSON da API não usam gzip (`Content-Encoding` ausente em `/zones` e `/status`).
- `ReadQueryLogContext` não limita quanto lê por requisição, além dos 50 s do pedido (relacionado a 09-06).
