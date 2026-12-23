# Análise 05 — Segurança da gestão por HTTP (API, MCP, auth, cert, CLI)

Data: 2026-12-23 · Commit: 489635d · Escopo: `internal/api`, `internal/auth`, `internal/mcp`, `internal/cert`,
ligações em `cmd/udns-server`. Specs 003, 009, 010, 012, 013, 016.

## Resumo

Montei a matriz real papel x rota e papel x ferramenta executando um servidor local em 127.0.0.1 (portas altas), com
contas de todos os papéis, tokens (admin global, admin de uma zona, editor, leitor e ACME-only) e duas zonas. A
autorização está correta e consistente: cada rota e cada ferramenta recusam o que devem, zona alheia some em 404, token
ACME fica no alcance certo, escrita de contas/permissões/tokens só por sessão, e as decisões de D-0053 (MCP não aceita
cookie, `delete_zone` exige admin global) conferem. Os problemas estão na robustez contra abuso, não na permissão.

Os achados sérios são de negação de serviço com baixa ou nenhuma credencial: o MCP `apply_changes` expande a lista de
mudanças na memória **antes** de conferir permissão e **antes** do portão de concorrência (ao contrário da API, que
segura o portão primeiro), o que leva um token de leitor ou ACME a picos de ~780 MB de RSS e a OOM no contêiner de
256 MB; o orçamento anônimo de corpos (4 MiB) é esgotado por envios lentos de login e trava todo o acesso sem
credencial; o orçamento autenticado (16 MiB) é único e compartilhado, de modo que um leitor trava as gravações de todos.
Também confirmei por execução o crescimento sem teto de `access_log` (já relatado por 03-05) e a ausência de marca
destrutiva/confirmação em `apply_changes` e `restore` (já relatado por 02-07).

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 2 |
| Média | 3 |
| Baixa | 3 |
| Informativa | 0 |

## Achados

### 05-01 — MCP `apply_changes` expande a lista de mudanças antes da permissão e do portão de concorrência

- **Severidade:** alta · **Categoria:** RAM
- **Confiança:** provado por execução (pico de RSS); OOM no contêiner de 256 MB é inferência do limite de specs/007
- **Onde:** `internal/mcp/tools_records.go:410-429` (`readForm` → `f.objects("changes")` em :417 → `findZone` em :423 →
  `hold` em :429); `internal/mcp/form.go:176-191`. Compare com a API em `internal/api/rrsets.go:533` (`hold` **antes** de
  `f.objects`).
- **Spec/decisão:** specs/007 RNF-01 (cabe nos 256 MB do contêiner); specs/012 (matriz de papéis por ferramenta)
- **Situação:** novo
- **Problema:** em `toolApplyChanges`, a ordem é `f.objects("changes", maxBatch)` e **depois** `findZone` (permissão) e
  `s.hold` (portão `maxLarge = 4`). `form.objects` faz `json.Unmarshal` da lista inteira em `[]map[string]jsontext.Value`
  e só então checa `len > 1000`. Um corpo de 1 MB com ~130 mil objetos minúsculos é totalmente expandido (≈50 MiB)
  antes de qualquer recusa. Na API o mesmo `objects` roda depois de `a.hold(r)`, então no máximo 4 corpos são expandidos
  ao mesmo tempo; no MCP, não há esse teto antes da expansão, e a permissão nem foi conferida.
- **Evidência:** 15 requisições concorrentes de 1 MB (objetos `{"a":1}`) ao `/mcp`:
  - token ACME-only (`bomb.py one 15x1`): RSS máximo **734 MB** e **782 MB** (duas execuções); linha-base 27 MB.
  - token de **leitor** (`bombvi.py one 15x1`): RSS máximo **782 MB**, embora `apply_changes` termine em `forbidden` —
    a expansão acontece antes do `findZone`.
  - a mesma carga pela API com leitor (`POST /batches`): RSS **29 MB** (a rota exige editor e recusa antes de ler o
    corpo); com editor na API: **269 MB** (portão `maxLarge` segura em 4). PoC isolado: `form.objects` aloca 45–63 MiB
    por corpo de 1 MB antes de reprovar por exceder 1000 itens.
- **Impacto:** o limitador permite 20 requisições simultâneas por token; 20 × ~50 MiB ≈ 1 GB transitório. No contêiner
  de 256 MB (specs/007) o OOM mata o processo inteiro, inclusive o serviço DNS. Basta um token de **leitor** ou
  **ACME-only** vazado (os de menor confiança, o ACME existe para automação de certificado) para derrubar o servidor.
- **Sugestão:** no `toolApplyChanges`, adquirir `s.hold` antes de `f.objects` (como a API já faz) e/ou contar os itens
  da lista antes de materializá-los, recusando acima de `maxBatch` sem expandir tudo. Correção de código: tarefa para o
  papel `api`.

### 05-02 — Envios de login lentos esgotam o orçamento anônimo e travam todo o acesso, sem credencial

- **Severidade:** alta · **Categoria:** segurança (negação de serviço)
- **Confiança:** provado por execução
- **Onde:** `internal/api/api.go:172` (`anonymous: budget{limit: 4 << 20}`); `internal/api/router.go:538-563`
  (`readBody` → `bodies.take(length)`, reserva o `Content-Length` declarado); `internal/api/router.go:36`
  (`maxSignIn = 32 << 10`); `readTime = 30s` em `internal/api/listen.go:25`
- **Spec/decisão:** specs/010 (login); specs/009 (limites); specs/003
- **Situação:** novo
- **Problema:** o orçamento de corpos sem credencial é 4 MiB para o servidor todo. `readBody` reserva o `Content-Length`
  declarado (até 32 KB no `/session`) durante toda a leitura, que pode durar `readTime` (30 s) se o cliente enviar
  devagar. ~128 conexões lentas (4 MiB ÷ 32 KB) esgotam o orçamento; a próxima tentativa de login recebe `503
  overloaded`. Como só `POST /session` (e `DELETE /session`) têm corpo e dispensam credencial, o efeito é travar o login.
- **Evidência:** abrindo 20 conexões lentas por origem com `Content-Length: 32768` e corpo parado:
  - 6 origens (120 conexões): login legítimo responde `200`.
  - 7 origens (140 conexões): login legítimo recebe `503 overloaded` por 30 s, voltando a `200` quando o `readTime`
    libera as reservas. Renovável indefinidamente.
- **Impacto:** lockout do plano de gestão (web, API, MCP dependem de login) a partir de 7 endereços de origem, sem
  nenhuma credencial. O serviço DNS em :53 segue respondendo; a administração, não.
- **Sugestão:** não reservar o `Content-Length` declarado antes de ler, mas o que já foi recebido; ou dar ao login um
  orçamento/limite de concorrência próprio, separado do orçamento geral anônimo; ou cortar o corpo lento mais cedo.
  Correção de código: tarefa para o papel `api`.

### 05-03 — Conexões de leitura lenta ocupam as 256 vagas da escuta HTTP e derrubam a gestão, sem credencial

- **Severidade:** média (alta se DoH estiver em uso) · **Categoria:** segurança (negação de serviço)
- **Confiança:** provado por execução (teste em processo)
- **Onde:** `internal/api/listen.go:18-34` (limites 256/64, `writeTime = 60s`); `internal/api/listen.go:181-212`
  (`add`, só expulsa conexões `quiet`); `internal/api/listen.go:~216` (`quiet` = sem requisição em curso)
- **Spec/decisão:** nota de carga da task 092 (ESTADO.md:252,504); specs/003
- **Situação:** novo para a escuta de gestão (04-01 cobre DoT/DoH; a task 092 discutiu o despejo de clientes lentos na
  escuta DNS). A mesma estrutura `connections` serve web, `/api/v1`, `/mcp` e `/dns-query` na mesma porta.
- **Problema:** a escuta aceita 256 conexões, 64 por prefixo (/32 ou /56). Ao chegar à 256ª, só uma conexão **ociosa**
  (`busy == 0`) é expulsa. Uma conexão com requisição em curso que lê a resposta devagar fica `busy > 0` e nunca é
  expulsa; o único backstop é `writeTime = 60s`. Quatro origens × 64 = 256 vagas ocupadas por leitores lentos bloqueiam
  qualquer conexão nova por até 60 s, de forma renovável.
- **Evidência:** teste em processo com `Serve` e `web.Handler` servindo o maior asset (`index-*.js`, 575 KB): 256
  conexões HTTP/2 com `SETTINGS INITIAL_WINDOW_SIZE = 0` (janela zero, cliente não aceita bytes), 64 de cada uma de 4
  origens forjadas. Resultado: `ocupadas=256`, `abertas=256 recusadas=0`, e a vítima de outra origem recebe "conexão
  fechada sem resposta" de t=0 a t=59,1 s, voltando a `200 OK` quando o `writeTime` fecha os lentos.
- **Impacto:** indisponibilidade de web, API e MCP (e do DoH, quando ligado — um transporte DNS) a partir de 4 endereços
  de origem, sem credencial. Self-heal a cada 60 s, mas o atacante reabre. Não afeta o DNS em :53/:853.
- **Sugestão:** limitar o tempo total de escrita por cliente de forma mais agressiva, contar leitores lentos como
  despejáveis sob pressão, ou reservar vagas por confiança da origem. Correção de código: tarefa para o papel `api`.

### 05-04 — Orçamento autenticado é único e compartilhado: um leitor trava as gravações de todos

- **Severidade:** média · **Categoria:** segurança (negação de serviço)
- **Confiança:** provado por execução
- **Onde:** `internal/api/api.go:172` (`bodies: budget{limit: 16 << 20}`, único para todos os autenticados);
  `internal/api/router.go:538-563` (`readBody` reserva o `Content-Length`)
- **Spec/decisão:** specs/009 (limites); specs/010
- **Situação:** novo
- **Problema:** há um só orçamento de 16 MiB para todos os corpos autenticados do servidor. Um corpo lento mantém a
  reserva por até `readTime`. Dezesseis corpos de 1 MB esgotam o orçamento, e todas as outras requisições autenticadas
  com corpo recebem `503 overloaded`. Qualquer conta serve, inclusive um **leitor** (o leitor pode `POST /tokens` para
  criar token só-leitura, então o corpo é lido e conta no orçamento).
- **Evidência:** 16 conexões lentas de `POST /tokens` com `Content-Length: 1048576`, a partir da conta leitora `vilma`;
  em seguida o administrador `root` tenta gravar um RRset: recebe `503 overloaded` por 30 s, voltando a `200` quando as
  reservas expiram.
- **Impacto:** um único usuário de baixo privilégio nega as gravações de todos os demais (inclusive administradores) por
  30 s renováveis, de um só endereço. Degradação cruzada entre contas.
- **Sugestão:** orçamento por credencial, ou não reservar o `Content-Length` declarado antes de recebê-lo. Correção de
  código: tarefa para o papel `api`.

### 05-05 — `access_log` cresce sem teto com requisições sem credencial (confirma 03-05)

- **Severidade:** média · **Categoria:** disco
- **Confiança:** provado por execução
- **Onde:** `internal/api/router.go` (ServeHTTP registra todo acesso, inclusive 401/404) → `internal/store/ops.go:226`
  (`insertAccessSQL`); migração `0006:18-29` (`access_log`, 2 índices); `internal/store/retention.go:157` (expurgo por
  tempo, 365 dias, sem teto de tamanho)
- **Spec/decisão:** specs/004:42 (1 ano); specs/000 RNF-01
- **Situação:** novo; também em outro relatório desta análise (03-05 "sem teto para o registro de acessos"; 04-02 trata do log de serviço)
- **Problema:** cada requisição à API e ao MCP vira uma linha em `access_log`, mesmo as `401` sem credencial. As
  requisições barradas por limite de taxa (`429`) **não** são registradas (bom), mas requisições distribuídas que
  chegam a `401` são. O banco não tem teto de tamanho; a retenção é só por idade (365 dias); `access_log` não entra no
  backup nem na sincronização.
- **Evidência:** enxurrada de 20 s de `GET /api/v1/me` sem credencial (795.701 respostas 401) fez `udns.db` passar de
  1,8 MB para 57 MB; `access_log` ganhou ~796 mil linhas (54 MB em `dbstat`). Teste de `429`: ~783 mil respostas 429
  acrescentaram só ~285 linhas, confirmando que requisições limitadas não são gravadas.
- **Impacto:** a 20 req/s por origem, cada endereço gera ~150 MB/dia de banco que não é expurgado por tamanho. Ataque
  distribuído enche o disco. Já coberto por 03-05; incluo a prova de execução.
- **Sugestão:** depende do usuário (teto ou sinal operacional é escopo/retenção, specs/004).

### 05-06 — MCP `apply_changes` e `restore` excluem dados sem marca destrutiva nem confirmação (confirma 02-07)

- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por execução
- **Onde:** `internal/mcp/catalog.go:58,83,114,158,188,220,304,329` (`DestructiveHint: false`; só `delete_zone` em :277
  é `true`); specs/012:23
- **Spec/decisão:** specs/012:23 "Ferramentas que excluem dados são marcadas como destrutivas e exigem o nome da zona em
  um campo de confirmação"
- **Situação:** novo; também em outro relatório desta análise (02-07, lá classificado baixa/spec obscura)
- **Problema:** `apply_changes` aceita `op: delete` e `restore` pode apagar conjuntos; ambos têm
  `destructiveHint: false` e nenhum campo de confirmação. A spec 012:23 é explícita quanto a ferramentas que excluem
  dados. D-0053 e `docs/mcp.md` só tratam `delete_zone`.
- **Evidência:** `apply_changes` com `{op:"delete", name:"www", type:"A"}` por token de editor apagou o conjunto e
  devolveu `applied: true`, sem confirmação. A ferramenta é anunciada com `destructiveHint: false`.
- **Impacto:** um agente de IA conclui que a chamada não é destrutiva e apaga registros sem a barreira que a spec pede.
- **Sugestão:** depende do usuário — marcar e exigir confirmação toca o contrato público do MCP (specs/012).

### 05-07 — Campo `method` do MCP é registrado em log com até 64 KB por linha

- **Severidade:** baixa · **Categoria:** disco
- **Confiança:** provado por execução
- **Onde:** `internal/mcp/mcp.go:429` (`ulog.String("mcp_method", r.method)`); corte em `MaxRecordSize` (64 KB)
- **Spec/decisão:** specs/014 (log de serviço, rotação em 1 GB)
- **Situação:** novo (relacionado a 04-02)
- **Problema:** o `method` JSON-RPC enviado pelo cliente é copiado para o log de serviço sem limite próprio, até os
  64 KB do registro. Um token de qualquer papel, a 20 req/s, escreve ~1,3 MB/s de log.
- **Evidência:** 20 requisições com `method` de 900 KB fizeram o log de serviço crescer 1.310.740 bytes, ou exatamente
  65.537 bytes por linha.
- **Impacto:** acelera a rotação do log de 1 GB (~13 min a 20 req/s), expulsando antes os registros de serviço e de
  segurança. Menor que 04-02 porque exige token válido.
- **Sugestão:** cortar o `method` registrado a um tamanho pequeno. Correção de código: tarefa para o papel `api`.

### 05-08 — Token sobrevive à troca/redefinição de senha, e o administrador não revoga token alheio individualmente

- **Severidade:** baixa · **Categoria:** segurança
- **Confiança:** provado por execução
- **Onde:** `internal/auth` (época da conta encerra sessões, não tokens); `internal/api/users.go` (conta exposta sem a
  lista de tokens); `GET /tokens` só por sessão e só do próprio dono; `docs/accounts.md:59`
- **Spec/decisão:** specs/010:62 (token não altera acesso); D-0053 (token vazado não sobrevive à exclusão)
- **Situação:** já conhecido em parte (documentado em `docs/accounts.md:59`); a spec 010 não trata da revogação
- **Problema:** trocar a própria senha encerra as outras sessões (confirmado: a segunda sessão caiu para 401), e a
  redefinição por administrador também, mas os tokens continuam válidos nos dois casos. O administrador não vê nem
  revoga um token específico de outra conta: `GET /users/{u}` não traz tokens e `GET/DELETE /tokens` é só da própria
  sessão. Para conter um token vazado de terceiro, resta desativar a conta inteira (o que reativa junto ao religar).
- **Evidência:** após `root` resetar a senha de `edna`, a sessão de `edna` caiu (401) mas o token dela seguiu gravando
  (`PUT rrset` → 200). Desativar a conta derrubou o token (401); reativar devolveu (200). `GET /users/edna` lista só
  `active, administrator, created_at, email, last_sign_in_at, must_change_password, username, version`.
- **Impacto:** resposta a incidente limitada: suspeitando de vazamento de um token de outra conta, o administrador só
  tem a opção grossa de desativar a conta. É comportamento documentado, mas assimétrico com a revogação de sessões.
- **Sugestão:** depende do usuário — permitir ao administrador listar/revogar tokens alheios tocaria o contrato
  (specs/010, specs/009).

## Verificado sem problemas

- Matriz papel x rota (46 rotas × 9 credenciais, nas duas zonas): leitor, editor, admin de zona e admin de servidor
  recusam o que devem; zona alheia responde 404 e some das listas; escrita de contas/permissões/tokens/senha/TSIG só por
  sessão (token admin global recebe 403 nessas); `POST /zones` e rotas de servidor exigem admin global.
- Token ACME-only: aceito só onde D-0053 prevê (`/zones`, `/rrsets`, `/batches`, `apply_changes`) e no alcance de TXT
  `_acme-challenge`; recusado em `/me`, `/status`, views, histórico, DNSSEC, TSIG, com `403 credential_not_accepted`.
- Matriz papel x ferramenta MCP: leitor/editor/admin global conferem; `delete_zone`, `create_zone` e `get_servers`
  exigem admin global; cookie de sessão recusado no `/mcp` (D-0053); `tools/list` filtra por papel.
- Sessão: cookie `__Host-udns-session`, HttpOnly, Secure, SameSite=Strict; login novo encerra a sessão anterior; troca
  de senha encerra as demais sessões; desativar a conta encerra sessão e token na hora.
- CSRF por `X-UDNS-Request: web` (sem o cabeçalho, `403 forged_request`); sem CORS (nenhum `Access-Control-Allow-*`
  mesmo com `Origin` de outra origem); MCP ignora `Origin`/`Host` forjados porque exige o Bearer.
- Login: mensagem e tempo iguais para conta existente e inexistente (~35–39 ms nos dois); limite após 5 falhas
  (`too_many_attempts`); `X-Forwarded-For` lido da direita e só de proxy confiável (um XFF forjado à esquerda não
  escapa do bloqueio por IP real).
- HTTP sem TLS fora do loopback/proxy confiável recusado (`403 insecure_connection`), inclusive com
  `X-Forwarded-Proto` misto.
- Tokens: `udns_<16hex>_<64hex>` (256 bits), só o resumo guardado, listagem não devolve o segredo; campo desconhecido
  no token recusa o uso.
- Corpo acima do limite recusado (`400`/`413`); JSON inválido ou muito aninhado recusado em ~0 ms sem estouro de pilha;
  campo acima do limite de caracteres recusado (`422`); paginação teto 1000.
- Cabeçalhos: CSP restritiva com nonce na interface e `default-src 'none'` na API, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-*`, `Cache-Control: no-store`.
- `/metrics` e `/readyz` em 127.0.0.1:porta separada não expõem nomes de zona nem de conta; não há `/debug/pprof` na
  escuta pública; travessia `/../` e `//` não alcançam rotas protegidas.
- Nenhum segredo (senhas, valores de token) apareceu nos logs do servidor de teste após as provas.
- ACME: diretório/arquivos sob `<data_dir>/acme` com 0700/0600, escrita atômica, recusa de symlink, leitura com
  `O_NOFOLLOW` e teto de tamanho; TLS mínimo 1.2 no servidor e no cliente ACME.
- Memória do processo limitada a 5/8 do contêiner via `GOMEMLIMIT` automático (`cmd/udns-server/memory.go`).

## Não verificado

- OOM real em contêiner Linux de 256 MB (05-01): a prova foi em macOS, onde `GOMEMLIMIT` é mole e o processo
  sobreviveu a 782 MB de RSS; o kill por cgroup é inferência. Não rodei contêiner (vedado pelas regras).
- `make check`/`check-full`, comparação com outros servidores, fuzzing longo e carga de 5 servidores: fora do permitido
  nesta sessão de investigação.
- `cmd/udns-server/cli_f4.go` (comandos `backup`/`server remove`) lido só por grep de permissões e segredos em
  argumento; não executei os subcomandos.
- Fluxo ACME completo contra um emissor de teste e o desafio HTTP-01: não exercitado (sem alvo externo).

## Fora do escopo

- Histórico e restauração não alcançam views nomeadas (confirmei por execução: o lote da view não aparece em
  `GET /history`, o filtro por nome volta vazio e `?view=` é recusado com 400). É área de `dados`/`web` e já está
  relatado por 02-02 e 09-01.
