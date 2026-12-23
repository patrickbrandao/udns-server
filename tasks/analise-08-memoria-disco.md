# Análise 08 — Memória, disco e robustez

Data: 2026-12-22 · Commit: 489635d · Escopo: uso de RAM e disco, vazamentos e comportamento sob falta de recursos.
Specs 001, 003, 004, 007, 008, 014 e 015; `internal/store`, `sync`, `log`, `backup`, `server`, `metrics`, `api`, `cmd/`.

## Resumo

Na escala-alvo (500 zonas, 50 mil conjuntos, DNSSEC), as zonas ocupam cerca de 25 MiB de heap, e não achei vazamento
de goroutines nem de memória. Os problemas estão no que cresce com o histórico. Com cerca de 240 mil alterações em
90 dias, o backup é gravado com sucesso, mas não pode ser lido, e um servidor novo não entra no grupo. Com metade
disso, o processo que gera o backup já passou de 256 MB nas medições em macOS. Uma falta de espaço passageira em um
servidor o deixa divergente até a próxima reconexão. O registro de acessos cresce sem teto com requisições sem
credencial.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 2 |
| Média | 4 |
| Baixa | 4 |
| Informativa | 1 |

**Como medi:** cópia do commit em macOS arm64, com a máquina dividida com outros agentes. Os tempos têm ruído;
tamanhos, contagens e heap são estáveis. "RSS" é o `maximum resident set size` do `/usr/bin/time -l`, com
`GOMEMLIMIT` de 160 MiB, `GOGC=200` e `GOMAXPROCS=3`, para imitar o contêiner. Não é o `memory.peak` do cgroup:
serve de indicação, e o número final precisa ser medido em Linux. Os achados 08-01, 08-03, 08-04 e 08-05 também
aparecem, por outros caminhos, em relatórios desta mesma sessão; a referência está em cada um.

## Achados

### 08-01 — Backup acima de 128 MiB é gravado com sucesso e não pode ser restaurado

- **Severidade:** alta · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/backup/format.go:387` (`CreateBytes`), `:424` (`sealBackup`), `:174` (leitura),
  `internal/backup/scheduler.go:205-240`
- **Spec/decisão:** 015 (restauração), D-0037
- **Situação:** o teto é conhecido (`CHANGELOG.md:155`); o efeito é novo. Igual a 06-01 e 03-02 desta sessão.
- **Problema:** a leitura recusa mais de 128 MiB descomprimidos. Quem cria só confere o tamanho do arquivo cifrado, que
  é cerca de 15 vezes menor. O backup é gravado, contado como sucesso e enviado ao S3.
- **Evidência:** 500 zonas × 100 conjuntos, mais 250 mil edições em 82 dias:
  `backup create: 9.3 MB` sem erro; em seguida
  `backup verify: err=backup: payload exceeds maximum allowed size: decompressed backup exceeds 134217728 bytes`.
- **Impacto:** a falha só aparece na hora do desastre. A base ocupa 22,4 MB de JSON e cada alteração, cerca de 465
  bytes. O teto chega com cerca de 240 mil alterações na janela de 90 dias (2,7 mil por dia). Mudar o TTL de todos os
  50 mil registros cinco vezes também chega lá.
- **Sugestão:** conferir na criação o mesmo limite da leitura e falhar com aviso. Depois, ler em fluxo, para que o
  limite não dependa da RAM. Verificar cada cópia logo após gravá-la.

### 08-02 — Backup diário passa da memória do contêiner conforme o histórico cresce

- **Severidade:** alta · **Categoria:** RAM
- **Confiança:** provado por execução o crescimento; suspeita a morte do processo (não rodei em contêiner)
- **Onde:** `internal/backup/format.go:387-500`; `internal/store/snapshot.go:471`
- **Spec/decisão:** 003 (256 MB, sem swap), 007 RNF-01, 015
- **Situação:** o pico perto do limite é conhecido (`docs/performance.md` e `tasks/ESTADO.md:58`: 256,0 e depois 235,7
  MiB). É novo que ele cresce com o histórico: o teste de referência tem poucos lotes.
- **Problema:** a cópia inteira fica em memória, em partes decodificadas, comprimida e cifrada. `GOMEMLIMIT` não evita
  o estouro, porque são dados vivos.
- **Evidência:**

| Alterações no histórico | JSON | Pico de heap na criação | RSS do processo (criar e verificar) |
|---|---|---|---|
| 60 mil, sem DNSSEC | 50 MB | 138 MiB | 184 MiB |
| 60 mil, com DNSSEC | 51 MB | 160 MiB | 214 MiB |
| 120 mil, sem DNSSEC | 78 MB | 212 MiB | 273 MiB |
| 250 mil, sem DNSSEC | 139 MB | 364 MiB | 446 MiB |

- **Impacto:** entre 60 e 120 mil alterações em 90 dias, a criação sozinha chega a mais de 200 MiB de heap, sem contar o
  servidor DNS sob carga. Sem swap, o esperado é o núcleo matar o processo, e o DNS cair com ele, todo dia no
  horário do backup.
- **Sugestão:** gerar o backup em fluxo: exportar, comprimir e cifrar por blocos, direto no arquivo temporário. O
  formato atual usa um único bloco AES-GCM, então isso pede uma versão nova do formato (depende do usuário).
  Acrescentar ao `make mvp` um caso com 90 dias de histórico.

### 08-03 — Servidor novo não entra em grupo com cópia completa acima de 128 MiB, e estoura a memória antes disso

- **Severidade:** média · **Categoria:** robustez, RAM
- **Confiança:** provado por execução
- **Onde:** `internal/sync/types.go:133-134`; `internal/sync/peer.go:397`, `:410`, `:1005`;
  `internal/store/snapshot.go:1105`
- **Spec/decisão:** 008 (cópia completa), 000 RNF-05, 015 ("um servidor perdido: instalar de novo e entrar no grupo")
- **Situação:** o teto foi aceito como informativo (`tasks/ESTADO.md:72`); o efeito é novo. Igual a 01-02 e 06-02.
- **Problema:** quem envia não confere o tamanho. Quem recebe fecha a conexão ao passar do teto e tenta de novo, sem
  fim. Não há aviso no estado, e o motivo só aparece no log do servidor que envia.
- **Evidência:** com o banco de 250 mil edições, em 60 s: `first copy done=false; snapshots sent=0 received=0` e 32
  registros `snapshot stream exceeds maximum size` (o teste reconecta em até 200 ms; o produto, em até 30 s). Abaixo do
  teto, a importação sozinha em um processo mediu:

| Alterações no histórico | Pico de heap | RSS |
|---|---|---|
| nenhuma | 133 MiB | 180 MiB |
| 60 mil | 175 MiB | 232 MiB |
| 120 mil | 262 MiB | 310 MiB |

- **Impacto:** o grupo não pode crescer nem repor um servidor perdido. Cada tentativa exporta tudo de novo no servidor
  de origem. Com 120 mil alterações, o servidor novo já passa de 256 MB.
- **Sugestão:** importar por partes, em tabelas provisórias, em vez de juntar tudo em memória. Mostrar o motivo no
  estado. O teto faz parte do protocolo de sincronização: mudá-lo depende do usuário.

### 08-04 — Falta de espaço passageira deixa o servidor divergente até reconectar

- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/sync/peer.go:761-805` (`handleApplyError`, caso final), `:883-888` e `:948` (`sentSeq`)
- **Spec/decisão:** 008 (cada lado envia os lotes que faltam ao outro), D-0010
- **Situação:** novo. `CHANGELOG.md:108` corrigiu o mesmo erro só para lotes adiados por relógio. Igual a 01-01 desta
  sessão.
- **Problema:** se a gravação de um lote recebido falha por causa local (`ErrFull`, `ErrIO`), o servidor só registra o
  erro. Quem enviou já avançou `sentSeq` e não reenvia nessa conexão, mesmo recebendo resumos que mostram a falta.
- **Evidência:** dois servidores, banco de `ns2` limitado por `max_page_count` (o SQLite devolve `SQLITE_FULL`, sem
  encher o disco), 200 edições em `ns1`, e depois o limite retirado:

```text
full: ns2 has 21 of 200; writes stopped: <nil>; states delayed delayed
20s more with space again: ns2 has 21 of 200; states delayed delayed
a new edit arrived: true; ns2 has 21 of 200; states delayed delayed; pending 180
after a restart of ns2: 200 of 200; states synchronized synchronized
```

- **Impacto:** `ns2` responde dados antigos por tempo indefinido, embora aceite as edições seguintes. O resumo da
  origem fica parado, o que também segura, por leitura do código, as esperas do DNSSEC e o expurgo de lotes nos
  outros. O estado `delayed` aparece, mas sem a causa.
- **Sugestão:** depois de uma falha local, pedir de novo os lotes, ou fechar a conexão com espera crescente, para que a
  troca de resumos recomece.

### 08-05 — Registro de acessos cresce sem teto com requisições sem credencial

- **Severidade:** média · **Categoria:** disco
- **Confiança:** provado por execução o registro e o tamanho; a projeção é cálculo
- **Onde:** `internal/api/logs.go:614` (`recordAccess`), `internal/mcp/access_log.go`,
  `internal/store/retention.go:157`
- **Spec/decisão:** 004 (acesso por 1 ano), D-0039
- **Situação:** novo. Igual a 03-05 e 05-05 desta sessão.
- **Problema:** respostas 401, 404 e parte das 429 viram linha no banco. Só há expurgo por idade, sem limite de linhas
  nem de bytes.
- **Evidência:** servidor real em 127.0.0.1, um cliente sem credencial por 30 s: 600 linhas com status 401 e 438 com
  429, ou 35 linhas/s. Em outra medição, 500 mil linhas ocuparam 34,9 MB (70 bytes cada, com os dois índices).
- **Impacto:** cerca de 210 MB por dia por rede de origem (IPv4 ou /56 IPv6), guardados por 1 ano. Uma /48 IPv6 tem 256
  dessas redes. Com o disco cheio, as edições param em todo o servidor, e 08-06 impede devolver o espaço.
- **Sugestão:** limitar o total de linhas ou de bytes, e agrupar as recusas sem conta. O prazo e o que se registra são
  retenção: depende do usuário.

### 08-06 — O arquivo do banco nunca diminui

- **Severidade:** média · **Categoria:** disco
- **Confiança:** provado por execução
- **Onde:** `internal/store/store.go` (`openPool`, sem `auto_vacuum`); `internal/store/retention.go:141`
- **Spec/decisão:** 004 (expurgo), 007; nenhuma spec diz o que acontece com o espaço liberado
- **Situação:** novo (sem menção em `ESTADO.md` e `CHANGELOG.md`)
- **Problema:** o expurgo apaga linhas, e as páginas ficam livres dentro do arquivo. Não há `auto_vacuum`,
  `incremental_vacuum` nem `VACUUM`; o único uso é o `VACUUM INTO` da cópia antes de migração.
- **Evidência:** 500 mil acessos vencidos: arquivo com 35,5 MB antes do expurgo e 35,9 MB depois, com 500.032 linhas
  apagadas. 40 mil lotes de histórico: 38,4 MB antes e depois.
- **Impacto:** o espaço é reaproveitado, então o uso normal não cresce por isso. Depois de um pico (08-05, importação
  grande), só uma ação manual devolve o espaço, e nenhum comando nem documento a oferece.
- **Sugestão:** adotar compactação incremental no expurgo, ou um comando de manutenção (contrato da CLI: depende do
  usuário). Escrever o comportamento na spec 007.

### 08-07 — Cada view custa uma zona inteira em memória

- **Severidade:** baixa · **Categoria:** RAM
- **Confiança:** provado por execução
- **Onde:** `internal/store/zones.go:216` (`loadViewZone`), `:357` (`renew`)
- **Spec/decisão:** 017 RNF-01 (metas com 5 views por zona), 003, 007 RNF-01
- **Situação:** novo na escala-alvo. O `make views` usa só 40 zonas (`docs/performance.md:27`).
- **Problema:** a view guarda a zona mesclada e as assinaturas próprias, mesmo quando troca um só registro.
- **Evidência:** 500 zonas × 100 conjuntos assinadas: 25 MiB de heap. Cada view com um registro trocado por zona soma
  21 MiB: 131 MiB com 5 views. No backup, sem histórico, o pico foi de 210 MiB de heap e 262 MiB de RSS.
- **Impacto:** a escala-alvo com 5 views em todas as zonas não cabe com folga em 256 MB. O limite do produto é de 32
  views por zona (`internal/store/views.go:22`).
- **Sugestão:** medir `make views` com 500 zonas e documentar a memória por view. Partilhar entre views os conjuntos e
  as assinaturas iguais.

### 08-08 — Falha no expurgo do banco impede a limpeza de arquivos por mais um dia

- **Severidade:** baixa · **Categoria:** disco, robustez
- **Confiança:** provado por execução
- **Onde:** `internal/store/retention.go:116-137` (`Purge`), `:1000-1030` (`loop`)
- **Spec/decisão:** 004 (perfis por 7 dias, temporários por 24 h)
- **Situação:** novo
- **Problema:** `Purge` retorna no primeiro erro do banco, antes de `purgeFiles`, e o agendador só tenta de novo após 24
  horas.
- **Evidência:** com as escritas paradas:
  `purge err=the database accepts no writes until the server restarts ... orphan still there=true`.
- **Impacto:** perfis e temporários vencidos ficam no disco justamente quando ele pode estar cheio.
- **Sugestão:** limpar os arquivos mesmo quando o banco falha, juntar os erros e tentar de novo em prazo menor.

### 08-09 — O expurgo segura todas as escritas em uma só transação

- **Severidade:** baixa · **Categoria:** robustez, disco
- **Confiança:** provado por execução
- **Onde:** `internal/store/retention.go:141-` (`purgeDatabase`)
- **Spec/decisão:** 004, 007; 008 RNF-01 (alterações visíveis em até 1 s)
- **Situação:** novo
- **Problema:** todas as remoções vão em uma transação, que também lê os dados de cada lote guardado.
- **Evidência:** 40 mil lotes removidos em 739 ms, e uma escrita simultânea esperou 719 ms. Com 200 mil lotes e nenhum
  a remover, 1,06 s, com espera de 1,04 s. O WAL foi de 4,2 para 16,8 MB e parou no limite configurado.
- **Impacto:** pausa diária de cerca de 1 s nas edições nesta máquina, e maior em 1 vCPU. As consultas DNS não param.
- **Sugestão:** dividir o expurgo em transações pequenas.

### 08-10 — Backups manuais expulsam os diários, e as specs divergem

- **Severidade:** baixa · **Categoria:** spec obscura, disco
- **Confiança:** provado por leitura
- **Onde:** `internal/backup/local.go:275-307`; `internal/backup/scheduler.go:231`
- **Spec/decisão:** 004 linha 66 ("7 cópias diárias"); 015 ("as 7 últimas cópias")
- **Situação:** novo
- **Problema:** a rotação mantém os 7 arquivos mais novos, sem separar os do `backup create`. Isso atende a 015, não a
  004.
- **Impacto:** sete backups manuais em um dia apagam a semana de cópias locais. As cópias no S3 não são afetadas.
- **Sugestão:** escolher uma das redações; como é retenção, depende do usuário.

### 08-11 — Memória de referência diferente entre specs

- **Severidade:** informativa · **Categoria:** spec obscura
- **Confiança:** provado por leitura
- **Onde:** `specs/000-visao-geral.md:44` (1 GB de RAM); `specs/003-infraestrutura-e-operacao.md:64` e
  `specs/007-armazenamento.md:17` (256 MB)
- **Situação:** novo
- **Problema:** a meta de desempenho supõe 1 GB, e os exemplos de instalação impõem 256 MB. Nenhuma spec diz com quanto
  histórico os 256 MB precisam bastar.
- **Sugestão:** definir a memória por escala e por volume de histórico (depende do usuário).

## Verificado sem problemas

- Zonas em memória: 12 MiB de heap com 50 mil conjuntos sem DNSSEC, e 25 MiB com NSEC3.
- Banco: 21 MB na escala-alvo; cerca de 430 bytes por edição de um registro. 5 mil ciclos ACME (criar e apagar) somam
  5 MB.
- Heap estável de 50 a 200 mil edições (41 MiB, com DNSSEC): não há crescimento contínuo.
- WAL estável em 4,2 MB durante 250 mil edições.
- 300 quedas de conexão entre dois servidores: 34 goroutines antes e 33 depois; heap de 2,3 para 2,5 MiB.
- Servidor real sob 520 mil requisições recusadas em 30 s: 71 goroutines antes e depois.
- Servidor ocioso por 60 s, sem sincronização nem página aberta: nenhuma escrita no WAL. `SIGTERM` encerra com código 0.
- Banco sem espaço e depois com espaço: as escritas voltam sem reiniciar (`ErrFull` não para o banco).
- Por leitura: limite de respostas DNS, limites da API, do MCP e de login, controle de repetição do TSIG, conexões da
  API e métricas por tipo e código têm tamanho fixo ou teto com descarte.
- Por leitura: filas de log e rotação de arquivos têm teto; a escrita do backup local é atômica.
- Com `-race`, sem corrida: `internal/log`, `backup`, `metrics` e `geoip` inteiros, e testes escolhidos de `store`
  (expurgo, cópia, aplicação, disco cheio) e `sync` (cópia, par lento, separação). `internal/server` ficou de fora.

## Não verificado

- Disco cheio real (`ENOSPC`, inclusive no WAL), disco somente leitura e erro de E/S. A criação de um volume de teste
  com `hdiutil` foi negada pelo controle de permissões, e não a repeti. O caso de 08-04 usou o limite de páginas do
  SQLite, que não cobre WAL, logs e backups sem espaço.
- Memória no cgroup em Linux e a morte do processo por falta dela: os contêineres estavam vetados nesta sessão.
- Banco corrompido em uso, falta de descritores e queda no meio de uma escrita.
- WAL com leitor longo: a exportação mantém a leitura aberta enquanto espera um par lento. Não medi o efeito.
- Pânico em tarefas de sincronização, backup, expurgo e certificado: não têm `recover`, e um pânico derrubaria o DNS.
  Não achei caminho que o provoque.
- `internal/backup/s3.go`, `internal/cert`, `internal/log/syslog.go`, `internal/geoip/watcher.go` e parte de
  `internal/sync/engine.go` não foram lidos por inteiro.
