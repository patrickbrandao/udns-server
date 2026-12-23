# Análise 04 — Segurança da superfície DNS

Data: 2026-12-22 · Commit: 489635d · Escopo: leitura de mensagens, limite de respostas, UDP, TCP, DoT, DoH, DNSSEC sob
ataque, TSIG, DNS UPDATE, views e registros de log gerados por consultas (specs 005, 006, 013, 017 e 018).

## Resumo

A leitura de mensagens, as respostas e a verificação de TSIG resistiram a tudo o que foi tentado: nenhum panic, nenhum
consumo sem limite e nenhuma alteração fora do alcance de uma chave. O problema principal está nas vagas de DoT e DoH:
quem abre 64 conexões e não envia nada bloqueia cada um desses serviços para todos. Os achados médios são o log
de segurança, que um atacante sem credencial pode encher e ocultar, o custo de cada DNS UPDATE, proporcional à zona
inteira, e a chave restrita a ACME, que consegue tirar do ar nomes atendidos por curinga.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 1 |
| Média | 3 |
| Baixa | 3 |
| Informativa | 0 |

As provas estão em `/private/tmp/claude-501/s/625431017069/scratchpad/04/src`, nos arquivos
`internal/server/poc04*_test.go` e `internal/api/poc04_test.go`. Os tempos foram medidos em um Mac dividido com outros
agentes: valem como ordem de grandeza.

## Achados

### 04-01 — 64 conexões caladas bloqueiam o DoT, e 64 requisições incompletas bloqueiam o DoH

- **Severidade:** alta, só com DoT ou DoH ligado (os dois vêm desligados) · **Categoria:** segurança
- **Confiança:** provado por execução
- **Onde:** `internal/server/tcp.go:149`, `:190` e `:504`; `internal/server/listen.go:43`; `internal/api/doh.go:25`,
  `:117` e `:127`
- **Spec/decisão:** 018 (limites do TCP valem para DoT). As vagas de handshake e de DoH não estão em nenhuma spec, só em
  `docs/dot-doh.md`
- **Situação:** novo. As vagas foram criadas nas auditorias (ESTADO.md:52 e :70) para poupar CPU; o bloqueio não foi
  visto
- **Problema:** há 64 vagas globais e 8 por origem (IPv4 /32 ou IPv6 /56). A vaga é ocupada antes de o cliente enviar
  qualquer byte e fica presa por até 10 s. Com as 64 ocupadas, a conexão nova é recusada, em vez de tomar o lugar da
  mais antiga, como faz a tabela de conexões TCP. Bastam 8 endereços IPv4, ou um único /48 IPv6, que tem 256 redes /56.
  No DoH, a vaga é ocupada antes da leitura do corpo, e o limite de respostas só conta depois dela.
- **Evidência:**
  - `TestPocGateOneSlash48`: com 64 vagas tomadas por 8 redes /56 de `2001:db8:1::/48`, outro cliente é recusado.
  - `TestPocDoTStarved`: em 25 s, `ok=0 refused=247`; o atacante abriu 192 conexões TCP e enviou 0 bytes. Uma só máquina
    fez o papel das 8 origens: os limites por origem foram elevados no teste, e o global ficou em 64.
  - `TestPocDoHStarved`: uma leva de 64 POST sem corpo, de 8 redes /56 informadas por um proxy confiável, deu
    `503 Service Unavailable` a 98 requisições legítimas seguidas, durante 9,9 s.
- **Impacto:** cerca de 7 conexões por segundo mantêm o DoT ou o DoH fora do ar para clientes novos. Conexões DoT já
  estabelecidas, UDP e TCP comum não são afetados.
- **Sugestão:** com as vagas cheias, encerrar o handshake ou a leitura mais antiga em vez de recusar o novo; dar prazo
  bem menor até o primeiro byte; no DoH, ocupar a vaga só depois de ler o corpo; agrupar IPv6 também por rede maior.
  Registrar esses limites na spec 018 depende do usuário.

### 04-02 — Sem credencial, um atacante apaga o log de segurança e esconde falhas reais

- **Severidade:** média · **Categoria:** segurança, disco
- **Confiança:** provado por execução (volume e ocultação); o tempo até apagar os arquivos é cálculo
- **Onde:** `internal/server/respond.go:42`, `:738` e `:766`; `internal/log/file.go:335`
- **Spec/decisão:** 014, critério "durante uma enxurrada de consultas, nenhum registro de segurança é perdido"
- **Situação:** novo. O limite de 16 registros por segundo é conhecido (ESTADO.md:79, CHANGELOG.md:212); os efeitos, não
- **Problema:** falhas de TSIG e UPDATE sem TSIG geram até 16 registros por segundo cada uma, para o servidor todo.
  1. O atacante escolhe os nomes da chave e da zona. Cada byte não imprimível vira 4 caracteres no log, e a linha passa
     de 2 KB. O endereço de origem pode ser forjado.
  2. O limite é único para todas as origens. A enxurrada consome as vagas, e a falha de uma chave real não é registrada.
     Nada conta o que ficou de fora, ao contrário dos outros registros limitados, que têm `not_logged`.
- **Evidência:**
  - `TestPocLogVolume`: 4182 kB de log em 60 s de relógio simulado, ou 6,2 GB por dia. Só 32 mensagens por segundo são
    aproveitadas, de no máximo 597 bytes: menos de 20 KB/s de ataque bastam.
  - `TestPocSecurityLogBlind`: em 3 s, 112 linhas do atacante, 0 da chave legítima e 0 campos de contagem.
- **Impacto:** com o log de serviço em arquivo, o limite de 1 GB é atingido em cerca de 4 horas, e os registros antigos
  de serviço e segurança são apagados, em vez de durarem 7 dias. Nos exemplos em Docker (3 arquivos de 10 MB), bastam
  minutos, sem contar a compressão. A auditoria e os acessos gravados no banco não são afetados.
- **Sugestão:** limitar também por rede de origem, cortar os nomes não autenticados no log e registrar quantos ficaram
  de fora.

### 04-03 — Cada DNS UPDATE lê a zona inteira do banco, mesmo sem alterar nada

- **Severidade:** média · **Categoria:** RAM, CPU
- **Confiança:** provado por execução
- **Onde:** `internal/server/update.go:242`, `:291`, `:337` e `:452`
- **Spec/decisão:** 013; metas de 000 (50 mil registros)
- **Situação:** novo
- **Problema:** `loadSnapshot` carrega todos os conjuntos da zona e copia os dados de cada registro, embora a mensagem
  toque em um ou dois nomes. Com pré-requisitos, a leitura se repete dentro da vez de gravar, com as outras gravações
  esperando. Além disso, cada "apagar tudo do nome" percorre a zona inteira, sem observar o prazo de 5 s. Uma chave
  restrita a ACME, a credencial mais fraca do sistema, basta para o primeiro caso.
- **Evidência:** `TestPocUpdateCost`, com UPDATE vazio de 123 bytes assinado por chave `acme_only`:

  | Conjuntos na zona | Tempo por UPDATE | Memória alocada por UPDATE |
  |---|---|---|
  | 10 | 0,16 ms | 0,2 MB |
  | 1.000 | 1,3 ms | 2,2 MB |
  | 10.000 | 14,7 ms | 23,9 MB |
  | 50.000 | 81 ms | 122,9 MB |

  `TestPocUpdatePeak`, com 4 UPDATE simultâneos e 50 mil conjuntos: a memória em uso foi de 15 MB para 288 MB. Com
  `GOMEMLIMIT=160MiB`, o valor usado em contêiner de 256 MB, chegou a 199 MB, acima do limite.
  `TestPocUpdateDeleteAll`: uma mensagem de 35 KB com 2.000 exclusões levou 731 ms, com chave de editor sem restrição.
- **Impacto:** uma chave ACME vazada ocupa os 4 processadores de UPDATE e pressiona a memória do processo que responde
  às consultas. O encerramento por falta de memória não foi reproduzido, mas a margem é pequena. Mesmo sem ataque, cada
  renovação de certificado paga esse custo. O DoH tem outras 4 vagas próprias, que se somam a estas.
- **Sugestão:** ler só os nomes citados na mensagem, usar a zona que já está em memória para os pré-requisitos e
  verificar o prazo dentro do laço.

### 04-04 — Chave restrita a ACME tira do ar nomes atendidos por curinga

- **Severidade:** média · **Categoria:** segurança, spec obscura
- **Confiança:** provado por execução
- **Onde:** `internal/auth/access.go:67` (`hasRecords`); efeito em `internal/dns/zone.go` (`find`)
- **Spec/decisão:** 013, critério "uma chave restrita não altera nenhum outro nome ou tipo"; 005 (RFC 4592)
- **Situação:** novo; não aparece em `docs/acme.md`
- **Problema:** ao gravar `_acme-challenge.shop.zona`, o nome `shop.zona` passa a existir, mesmo sem registros. Pela RFC
  4592, o curinga `*.zona` deixa de cobri-lo. O servidor segue a RFC; o que falta é a restrição ou o aviso.
- **Evidência:** `TestPocACMEWildcard`, em zona com `* A 192.0.2.80` e chave `acme_only`:
  antes, `shop.wild. A 192.0.2.80`; depois do UPDATE aceito, resposta sem dados, só com o SOA.
- **Impacto:** quem tem a chave derruba qualquer nome que dependa do curinga. O uso normal também causa isso: pedir
  certificado para um nome coberto por curinga o deixa sem endereço durante a validação, e os resolvedores guardam a
  resposta negativa. Vale também para o token restrito da API, que usa a mesma regra. `acme_name` reduz o alcance.
- **Sugestão:** depende do usuário: recusar, avisar ou só documentar. Como mínimo, explicar em `docs/acme.md` e na 013.

### 04-05 — DNS UPDATE por UDP acima do limite é descartado sem `TC`

- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/server/listen.go:620`
- **Spec/decisão:** 005: acima do limite, "metade é descartada e metade volta com `TC`"
- **Situação:** a pré-checagem é conhecida (CHANGELOG.md:76); a diferença em relação à spec é nova
- **Problema:** a pré-checagem de UPDATE trata os dois resultados do limite como descarte.
- **Evidência:** `TestPocUDPUpdateSilent`, com o limite da rede esgotado e 40 mensagens de cada tipo: QUERY teve 29
  respostas com `TC`; UPDATE ficou sem resposta em 39.
- **Impacto:** com 200 pacotes forjados por segundo em nome da rede de um cliente ACME, os UPDATE dele por UDP somem, e
  ele não recebe o sinal para tentar por TCP.
- **Sugestão:** responder com `TC`, sem assinatura, na metade prevista pela spec.

### 04-06 — Mensagem assinada é aceita de novo após reinício ou em outro servidor

- **Severidade:** baixa · **Categoria:** segurança
- **Confiança:** provado por execução
- **Onde:** `internal/server/update.go:622`; `docs/dns.md:325`
- **Spec/decisão:** 013, critério "mensagens repetidas [...] são recusadas"
- **Situação:** entre servidores, já documentado em `docs/dns.md`; após reinício com relógio adiantado, novo
- **Problema:** o servidor compara a hora escrita pelo cliente com a da própria partida. Se o relógio do cliente está
  adiantado, a mensagem anterior ao reinício parece posterior. A documentação diz que toda mensagem assinada antes da
  partida é recusada, o que não vale nesse caso. Entre servidores do grupo, a memória de repetição é local.
- **Evidência:** `TestPocReplayRestart`, com cliente 120 s adiantado: `first: NOERROR, repeated: NOTAUTH, after a
  restart 60 s later: NOERROR, in another server: NOERROR`.
- **Impacto:** quem captura o tráfego pode repetir um UPDATE por até 300 s e desfazer uma alteração recente. Não
  consegue criar conteúdo novo.
- **Sugestão:** após a partida, exigir hora maior que a partida mais a tolerância já usada pelo cliente, ou guardar o
  último instante aceito. A repetição entre servidores precisa constar na spec 013, o que depende do usuário.

### 04-07 — Escolha da view percorre todas as redes a cada consulta

- **Severidade:** baixa · **Categoria:** CPU
- **Confiança:** provado por execução
- **Onde:** `internal/store/views.go:191`; `internal/server/respond.go` (`respond`)
- **Spec/decisão:** 017, RNF-01 (metas mantidas com 5 views)
- **Situação:** novo
- **Problema:** a busca é linear, com até 32 views de 1.000 redes. A origem que não está em nenhuma view paga o maior
  custo.
- **Evidência:** `BenchmarkPocViews`: 5 views com 100 redes, 1,3 µs; 5 com 1.000, 12,6 µs; 32 com 1.000, 83 µs.
- **Impacto:** no extremo permitido, 10 mil consultas por segundo gastam cerca de 0,8 de um núcleo só na escolha da
  view. Em configurações comuns, o efeito é desprezível.
- **Sugestão:** compilar as redes de cada zona em uma árvore de prefixos ao publicar as views.

## Verificado sem problemas

Por execução, com fuzz de 25 s por alvo e 3 processos, sem nenhuma falha:

- `FuzzRespond`, `FuzzSignedAnswers`, `FuzzDatagram`, `FuzzMessage`, `FuzzParseUpdate`, `FuzzTSIG`, `FuzzReadName` e
  `FuzzParseMMDB`.
- Custo de leitura: a pior mensagem testada, de 65 KB com 5.400 ponteiros para um nome de 126 partes, levou 121 µs.
  Cadeias de ponteiros foram recusadas em 2 µs.
- 8 mil UPDATE assinados com nomes, tipos, classes e dados aleatórios: nenhum panic. A chave `acme_only` e a chave de
  outra zona não alteraram `www` nem o NS da raiz. A maioria parou em FORMERR; só 10 foram aplicados.

Por leitura do código:

- Compressão: ponteiros só para trás, no máximo 127 saltos, e trabalho limitado por byte. As contagens do cabeçalho não
  geram alocação.
- Consultas com `QR` ligado são descartadas; mensagem UDP acima de 1232 bytes recebe só o cabeçalho.
- Limite de respostas: tabela de tamanho fixo, semente aleatória, IPv6 por /56. Nomes aleatórios, curingas e delegações
  contam como uma resposta só. Resposta cortada não é maior que a consulta.
- ANY devolve um único conjunto. AXFR, IXFR e NOTIFY seguem a spec.
- TCP: 50 conexões por origem e 1.000 no total, com saída da mais antiga; 10 s por mensagem inteira; 16 pendentes; 8 MB
  de buffers, tirados de quem mais usa. A conexão lenta não impede as outras.
- DNSSEC: nenhuma assinatura é feita na consulta. Um nome inexistente custa poucos resumos SHA-1 e buscas binárias, e
  não há cache de respostas a esgotar.
- TSIG: comparação em tempo constante; mesmo trabalho com chave inexistente; corte de no mínimo metade; MAC verificado
  antes da hora; repetição verificada antes de ler os registros. A busca da chave não acessa o banco.
- UPDATE: SOA e NS da raiz protegidos; tipos de DNSSEC recusados; nomes comparados sem diferença de maiúsculas;
  permissão e chave conferidas de novo na gravação. Os pré-requisitos também respeitam a restrição ACME.
- Views: a consulta usa uma única cópia de zonas e views; cada view tem a própria cadeia de negação; o CNAME é seguido
  dentro da mesma view. Client Subnet é ignorado, como manda a spec.
- DoH: o endereço informado por proxy só vale se o par for confiável, lido da direita para a esquerda.
- Panic em uma consulta é contido em duas camadas e responde SERVFAIL. Nomes vão para o log com escape.
- GeoIP: arquivo lido para a memória, com limites de tamanho, profundidade e passos.
- DNS Cookies não existem no servidor, por decisão de escopo da spec 005.

## Não verificado

- Binário completo e rede real: as provas usaram os componentes do servidor em testes, só em 127.0.0.1.
- Comportamento específico do Linux (opções de soquete, esgotamento de descritores): a máquina é macOS.
- Encerramento por falta de memória em contêiner de 256 MB no achado 04-03.
- Custo de CPU de handshakes TLS completos em sequência. Há limite de simultâneos, mas não de quantidade por segundo.
- Fuzz longo e carga: as sessões foram curtas, para dividir a máquina com os outros agentes.
- Ataques de HTTP/2 à parte compartilhada com a API, que tem outro agente.
