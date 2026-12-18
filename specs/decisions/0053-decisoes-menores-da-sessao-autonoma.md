# D-0053 — Decisões menores da sessão autônoma

Status: provisória (revisar quando o usuário ler a lista, ao fim da sessão autônoma)
Data: 2026-12-11

## Contexto

D-0047 manda registrar como provisória toda escolha feita sem o usuário diante de lacuna em spec ou de contrato
público. Muitas são pequenas demais para um arquivo próprio.

## Decisão

Valem em conjunto, cada uma com a data e a tarefa em que surgiu:

- **Saída de `version` (2026-12-11, tarefa 001):** specs/016 pedia "versão, commit e plataforma". A saída ganhou
  também a data do commit e a versão do Go. Em JSON, os campos são `version`, `commit`, `date`, `go` e `platform`.
- **Arquivos comuns só de acréscimo (2026-12-11):** `CHANGELOG.md` e o índice `docs/README.md` recebem uma linha por
  entrega. Tarefas paralelas podem acrescentar a própria linha; um conflito no rebase é resolvido mantendo as duas.
- **Interface na raiz (2026-12-11, tarefa 006):** a interface web é servida em `/`, e a API fica sob `/api`. Um
  caminho inexistente sob `/api` responde 404 em vez de devolver a página.
- **Tema da interface (2026-12-11, tarefa 006):** o tema claro ou escuro segue a preferência do sistema, sem botão de
  troca. Nenhum dado é guardado no navegador para isso.
- **Bibliotecas da interface (2026-12-11, tarefa 006):** componentes com `react-aria-components`, rotas com
  `react-router`, build com Vite, testes com Vitest. Node.js na LTS atual (26).
- **Validação da configuração (2026-12-11, tarefa 003):** specs/016 define as chaves; as regras de validação que ela
  não detalha estão em `docs/configuration.md`. As de maior efeito:
  - leitor de YAML `go.yaml.in/yaml/v4`, incluído nas dependências permitidas (D-0024 previa um leitor de YAML);
  - variável `UDNS_*` desconhecida é recusada, como a chave desconhecida no arquivo;
  - um segredo definido de duas formas é erro dentro da mesma origem; entre origens, a variável vence o arquivo;
  - `sync.advertise` e `sync.peers` são listas de `host:porta`;
  - ACME sem `accept_terms`, ou sem porta HTTPS, é erro, e não ACME desligado em silêncio;
  - `sync.group_secret` tem no mínimo 32 caracteres; `admin.password`, de 12 a 128;
  - os padrões da imagem Docker vêm de um arquivo marcador que só a imagem traz, e não de variáveis `ENV`, que passariam
    por cima do arquivo de configuração. Corrigido em 2026-12-13: antes, o perfil era escolhido na compilação, o que
    dava à imagem outro binário e contrariava D-0027.
- **Ajustes da validação (2026-12-11, revisão da tarefa 003):** uma variável de ambiente vazia conta como não
  definida, como já valia para a forma `_FILE`, exceto nas chaves de escuta, em que o valor vazio desliga o serviço,
  como manda specs/016. Chave pontilhada no nível de topo do YAML (`dns.listen: ...`) é
  recusada como desconhecida: specs/016 só define a forma aninhada. Arquivo de segredo legível pelo grupo também gera
  aviso, porque specs/003 fixa a permissão 0600.
- **Verificação de vulnerabilidades (2026-12-11, revisão da tarefa 002):** no `make check`, o govulncheck falha quando
  o código alcança o símbolo vulnerável. No `make check-full`, falha também quando um pacote importado tem
  vulnerabilidade conhecida. O `npm audit` falha em qualquer severidade.
- **Lint em testes (2026-12-11, revisão da tarefa 002):** as regras de gosec sobre permissão e caminho de arquivo
  (G301, G302, G304, G306) ficam desligadas em arquivos `_test.go`. Nenhuma outra regra é desligada por pacote: uma
  exceção é um `//nolint` na linha, com o motivo.
- **Logs (2026-12-11, tarefa 004 e revisão):** specs/014 não detalhava estes pontos:
  - registros de segurança seguem os destinos de `log.service`, no arquivo `service.log`, com `"type":"security"`; com
    `log.service` vazio, vão para a saída padrão, e nunca são desligados em silêncio;
  - `log.level` filtra só o tipo serviço;
  - `log.file.max_size` e `log.file.max_age` valem para todos os arquivos de log juntos; ao passar do limite, os
    rotacionados de consulta e de debug são apagados antes dos de serviço e segurança;
  - arquivos de log com permissão 0600 e pasta 0750, porque guardam endereços IP;
  - syslog local no formato da RFC 3164; syslog remoto na RFC 5424, com contagem de octetos (RFC 6587) em TCP e TLS,
    TLS 1.2 no mínimo e certificado verificado pelas raízes do sistema;
  - um registro maior que o limite do destino é truncado, com marca, e não descartado.
- **Alcance do teste de dependências (2026-12-11, tarefa 012):** para que as regras de specs/001 e de D-0024 não
  sejam contornadas, o módulo não usa `replace`, `vendor/`, `go.work`, módulos aninhados, a diretiva `tool`,
  `//go:linkname`, cgo nem arquivos de assembly ou objetos prontos. Biblioteca externa é autorizada pelo caminho exato
  do módulo.
- **URLs da configuração (2026-12-11, revisão da tarefa 011):** `backup.s3.endpoint` e `https.acme.directory` não
  aceitam usuário, senha, query nem fragmento. Uma mensagem de erro sobre URL mostra no máximo o esquema e o host, e
  uma mensagem de erro de sintaxe YAML nunca repete texto do arquivo.
- **Escutas desligadas (2026-12-11, revisão da tarefa 013):** é erro de configuração desligar ao mesmo tempo as
  escutas de DNS, HTTP, HTTPS e sincronização. Desligar só a de DNS, ou a de sincronização havendo `sync.peers`,
  gera aviso.
- **CLI inicial (2026-12-11, tarefa 005):** os detalhes estão em `docs/cli.md` e `docs/metrics.md`. O que vale como
  contrato:
  - códigos de saída: 0 em sucesso (inclusive configuração válida com avisos e encerramento por sinal), 1 em falha,
    2 em uso incorreto;
  - opções: `--config` em `serve`, `config check` e `healthcheck`; `--json` em `config check`, `group secret`,
    `healthcheck` e `version`; `--timeout` em `healthcheck`, com padrão de 3 s;
  - `group secret` imprime 64 dígitos hexadecimais;
  - `healthcheck` consulta `/readyz` na porta de métricas, enquanto não existir o soquete local de specs/016; com
    `metrics.listen` vazio, falha;
  - o perfil da imagem é reconhecido na execução, pelo arquivo marcador;
  - as métricas são escritas no formato de texto do Prometheus sem biblioteca externa, com nomes iniciados por
    `udns_`;
  - `SIGHUP` relê a configuração, aplica o que specs/016 permite e avisa quais chaves alteradas exigem reinício.
- **Mensagens da configuração sem valores (2026-12-12, revisão da tarefa 016):** uma mensagem de erro ou de aviso da
  configuração nunca repete um valor lido do arquivo ou de variável de ambiente, de nenhuma chave, nem o nome de uma
  chave desconhecida do arquivo. Ela cita a chave conhecida, a origem (linha e coluna, ou a variável) e o motivo.
  Motivo: com erro de estrutura no arquivo, um segredo pode cair em qualquer valor ou nome de chave. Substitui, no
  item das URLs, o trecho "mostra no máximo o esquema e o host". Nomes de variáveis de ambiente continuam aparecendo.
- **Saídas do processo (2026-12-12, revisão da tarefa 005):**
  - o servidor ignora SIGPIPE: um leitor de log que sai conta como falha do destino e não derruba o servidor;
  - nenhuma escrita na saída de erro pode atrasar o encerramento além do prazo;
  - um destino de log em arquivo que não pode ser aberto na partida impede o início, com código 1; destino de rede
    fora do ar não impede.
- **Limites de memória dos logs (2026-12-12, tarefa 015):** um registro de log tem no máximo 64 KiB e é cortado com a
  marca `"truncated":true`. Cada fila tem, além da capacidade em registros de specs/014, um teto de memória; o que não
  cabe é descartado e contado. O teto da fila geral é de 64 MiB, para que os 65536 registros de specs/014 caibam com
  registros de até 1 KiB; o da fila de segurança é de 4 MiB. Em syslog por UDP a mensagem tem no máximo 2048 bytes.
  Nomes de campo que indicam segredo são redigidos; chave repetida ou reservada é renomeada.
- **Variáveis do Compose (2026-12-12, revisão da tarefa 007):** o prefixo `UDNS_` fica só para o que o binário lê.
  Variável do `.env` que só o Compose usa (imagem, limites, portas do grupo de desenvolvimento) tem o prefixo `DEV_`.
- **Arquivos de log sob pressão (2026-12-12, revisão da tarefa 015):** registros de consulta e de debug nunca causam
  a exclusão de arquivo de serviço ou de segurança; sem espaço, são descartados e contados. O prazo de specs/004 vale
  também quando a rotação falha: o arquivo ativo vencido é truncado. Cada teto de memória de fila comporta a
  capacidade em registros da própria fila com registros de até 1 KiB. Um registro tem no máximo 64 campos.
- **Valores de várias linhas (2026-12-12, revisão da tarefa 021):** no arquivo de configuração, um valor escalar que
  ocupa mais de uma linha é recusado, em qualquer chave. O valor de uma chave não secreta não pode conter caractere de
  controle. O nome de uma variável `UDNS_*` desconhecida só é mostrado quando tem apenas letras maiúsculas, dígitos e
  `_`. Caractere de controle inclui C0, DEL, C1, U+2028, U+2029, as marcas de direção do texto, a tabulação e UTF-8
  inválido; os segredos ficam fora dessa regra. Todo bloco `|` ou `>` é recusado, e um arquivo em UTF-16 ou UTF-32 também. Um
  caminho de arquivo de configuração com caractere de controle é recusado, sem ser mostrado. O valor começa na mesma
  linha da chave, e o item de uma sequência na mesma linha do `-`. Motivo: uma aspa não fechada engolia a linha da
  senha e a configuração continuava válida.
- **Arquivos de log e links simbólicos (2026-12-12, revisão da tarefa 020):** um arquivo de log nunca é um link
  simbólico: o servidor abre os arquivos de log sem seguir links, e um link no lugar de um arquivo de log impede a
  partida. A pasta de logs pode ser um link, por escolha do operador. Motivo: o link era seguido para fora de
  `data_dir` e, depois de rotacionado, escapava do tamanho máximo e do prazo de retenção.
- **Tetos de memória por registro típico (2026-12-12, revisão da tarefa 024):** os tetos das filas de log ficam em
  64 MiB e 4 MiB na entrada e, por destino, 8 MiB e 4 MiB, com 116 MiB no pior caso. A memória cobrada por registro é
  a que ele de fato retém, maior que a linha escrita. Cada teto comporta a capacidade da fila com o registro típico:
  linha de até 450 bytes e até 10 campos; com registros maiores a memória enche antes da contagem, e o excesso é
  descartado e contado. Substitui "registros de até 1 KiB" nos itens "Limites de memória dos logs" e "Arquivos de log
  sob pressão". Motivo: comportar linhas de 1 KiB levaria o pior caso a cerca de 196 MiB, perto do limite de 256 MB
  do contêiner.
- **IPC no contêiner (2026-12-12, revisões das tarefas 007 e 026):** o contêiner não usa comunicação entre
  processos do sistema: sem `/dev/shm` (`ipc: none`), sem filas de mensagens POSIX (`msgqueue: 0` e `/dev/mqueue`
  somente leitura) e sem IPC System V (os `sysctls` `kernel.shm*`, `kernel.msg*` e `kernel.sem` em zero). Motivo:
  specs/003 só permite escrita em `/data/`, `/run` e `/tmp`, e esses caminhos escapavam da regra.
- **Marca de ordem de byte (2026-12-12, revisão da tarefa 030):** o arquivo de configuração pode começar com uma
  única marca de ordem de byte UTF-8, que é descartada. Qualquer outro U+FEFF impede o carregamento. Motivo: com a
  marca repetida, a biblioteca YAML descarta o primeiro caractere de cada linha, e um comentário vira configuração.
- **Caracteres invisíveis nos valores (2026-12-12, tarefa 034):** além dos caracteres de controle, um valor não
  secreto da configuração não pode conter caracteres invisíveis de formato: U+FEFF, U+200B a U+200D, U+2060, U+00AD
  e U+180E, venham do arquivo, de um escape ou de uma variável de ambiente. Motivo: o `config check` mostraria um
  valor diferente do que o operador lê.
- **Arquivos de log com mais de um nome (2026-12-12, revisão da tarefa 028):** um arquivo de log que é hard link
  não é barrado. Motivo: criar o link exige poder escrever no alvo (`protected_hardlinks` no Linux), de modo que não
  há ganho de privilégio, e ferramentas de cópia por hard link deixariam o servidor sem partir.
- **Registro típico (2026-12-12, revisão da tarefa 033):** o registro típico do item "Tetos de memória por registro
  típico" é o de uma consulta ou de um login com os campos de specs/014 e nome consultado de até 100 caracteres
  (linha de cerca de 410 bytes). Cada teto comporta a capacidade inteira da fila com ele. Substitui "linha de até
  450 bytes e até 10 campos". Motivo: com esses dois números, o pior arranjo de campos custa 1.122 bytes na entrada
  e não cabe na capacidade inteira (59.811 de 65.536); os tetos não mudam.
- **Textos dos registros de log (2026-12-12, revisão da tarefa 033):** o registro de log não retém memória de quem
  chama. O texto da mensagem e dos valores é copiado na entrada para memória do próprio registro, cobrada pelo que
  o alocador entrega. Motivo: um valor que é pedaço de um bloco maior (um pacote, por exemplo) segura o bloco
  inteiro com cobrança mínima — medido: 268 MiB de heap com 24.576 bytes cobrados —, e os tetos de memória
  deixariam de valer com o registro de consultas ligado.
- **Pontos de código ignoráveis nos valores (2026-12-12, revisão da tarefa 035):** a lista do item "Caracteres
  invisíveis nos valores" passa a ser a propriedade `Default_Ignorable_Code_Point` do Unicode (formato, seletores de
  variação e demais ignoráveis por padrão). Vale para todo valor não secreto, para o caminho da configuração e para
  o caminho de um arquivo de segredo. Ficam de fora marcas combinantes, homógrafos e U+2800. Consequência aceita: um
  caminho com ZWJ, ZWNJ ou U+00AD é recusado. Motivo: a lista fixa de sete caracteres deixava passar outros
  igualmente invisíveis.
- **Falha da partida com encerramento pedido (2026-12-12, revisão da tarefa 035):** um pedido de encerramento
  durante a partida só resulta em código 0 quando a partida foi interrompida pelo pedido ou não falhou. Uma falha
  real da partida sai com código 1, com a mensagem na saída de erro e o registro nos logs, tenha o sinal chegado
  antes ou depois. Depois de capturar os sinais, todo comando sai em até 10 segundos do pedido, inclusive a ajuda, e
  um segundo sinal não muda o código de saída. Motivo: um orquestrador que encerra um serviço com a porta ocupada
  veria sucesso, e o erro não ficaria em lugar nenhum.
- **Limite de arquivos abertos no processo (2026-12-12, tarefa 039):** o contêiner aplica o limite de arquivos
  abertos de specs/003 (4096 e 8192). O runtime do Go eleva o limite flexível até o rígido ao iniciar, e o servidor
  trabalha com 8191 de 8192. A verificação exige o limite rígido exato e aceita, no flexível, 4096 ou o rígido menos
  um. Motivo: o valor flexível exato é impossível de observar num processo Go; o teto que protege a máquina é o
  rígido.
- **Conjunto de pontos de código recusados (2026-12-12, revisão da 043):** além da propriedade
  `Default_Ignorable_Code_Point` (4.174 pontos no Unicode 17.0.0), são recusados 32 pontos de formato invisíveis que
  a propriedade exclui: U+0600–0605, U+06DD, U+070F, U+0890, U+0891, U+08E2, U+FFF9–FFFB, U+110BD, U+110CD e
  U+13430–1343F. Consequência aceita: nome de usuário em árabe com sinal de número (U+0600) ou fim de aia (U+06DD)
  é recusado, com mensagem que aponta o caractere.
- **Limite da verificação local (2026-12-12, revisão da 046):** `make check` e o gancho `pre-push` protegem contra
  engano e contra o ambiente de quem roda: nenhuma variável (do shell, da linha de comando do make, de `MAKEFLAGS`,
  do Git) e nenhuma opção do make faz a verificação dizer que passou sem rodar as etapas sobre o conteúdo do commit.
  Ficam fora, por serem equivalentes a não rodar a verificação: `git push --no-verify` e `core.hooksPath`,
  `make -f` e um `GNUmakefile` não versionado, programa falso no `PATH`, arquivos de configuração em `HOME`
  (`~/.npmrc`, `~/.gitconfig`, `~/.docker`), e a alteração deliberada de arquivos não versionados que a
  verificação usa (`.githooks/pre-push` instalado, `.tools/`, `.cache/check-cache/` e o volume Docker de cache).
  O gancho usa os scripts do commit verificado, não os da árvore de trabalho. Também ficam fora (tarefa 052): `-v`, `--version` e `-h`, com que o make termina com
  código 0 sem ler o `Makefile` e sem a linha de sucesso, que o gancho exige; `git send-pack`, que
  não executa gancho (revisão da 060); pasta principal em um commit sem o gancho, ou com ele alterado, e cópia do
  repositório com `cp -R`, que usa o gancho do original (tarefa 067); e texto que `--eval` ou `MAKEFILES` imprimam
  antes da recusa. A documentação lista esses limites, e a integração contínua (D-0033, pendência do usuário) é o
  que os cobre.
- **Commit trocado durante o envio (2026-12-13, tarefa 067):** o gancho confere a origem do envio antes de cada
  `make check` e no fim, e barra se ela mudou, em qualquer tipo de remoto. Também barra etiqueta e branch quando o
  remoto não informa qual é o `main` dele. Motivo: por HTTP, o Git resolve `HEAD` de novo depois do gancho, e um
  commit não verificado chegou ao `main` assim. Sobra um instante entre o fim do gancho e o envio, que só o envio
  pelo hash elimina. Revisar se barrar atrapalhar o uso normal.
- **Arquivo Go que só outro sistema compila (2026-12-12, tarefa 065):** `make check` recusa, em qualquer máquina, um
  arquivo Go que nenhum alvo Linux compila, como `*_darwin.go`. Antes ele passava em macOS e reprovava em Linux,
  onde a verificação não terminava. Motivo: o produto roda só em Linux (D-0027), e o veredito não pode depender da
  máquina de quem desenvolve. Revisar se surgir código que só faça sentido em macOS.
- **Registro da releitura (2026-12-12, revisão da 051):** o registro `configuration reloaded` é sempre de nível
  `info`. Ele sai quando o nível anterior ou o novo o admite (escrito antes de o nível subir, ou depois de
  descer); com os dois acima de `info`, a releitura aplicada não deixa registro, e a confirmação é a ausência de
  `configuration not reloaded` (nível `error`). Motivo: `log.level` é o filtro do operador, e um evento normal
  não sai como `warn` nem `error` (no syslog remoto, severidade 3 ou 4), o que dispararia alertas a cada SIGHUP
  periódico.
- **Tempos da verificação de saúde da imagem (2026-12-12, tarefa 049):** o `HEALTHCHECK` da imagem usa intervalo de
  10 s, limite de 5 s por execução, período inicial de 10 s com intervalo de 1 s e 3 tentativas. O Compose de
  exemplo herda os valores da imagem. A verificação dos contêineres exige exatamente esses valores.
- **Limite da verificação do Dockerfile (2026-12-12, revisão da 049):** a verificação dos contêineres confere o
  `Dockerfile` inteiro por forma fixa: toda instrução nova, removida ou alterada reprova no `make check` até o
  texto esperado ser atualizado no mesmo commit, o que torna a mudança visível na revisão da entrega. Ela não
  tenta provar, para um `Dockerfile` arbitrário, que os testes rodaram: protege contra a neutralização acidental
  ou despercebida do estágio de testes, não contra quem altera o `Dockerfile` e o texto esperado juntos.
- **Banco e chave mestra (2026-12-13, tarefa 075):** diário WAL com `synchronous=FULL`; `master.key` com 64 dígitos
  hexadecimais; permissão aberta nos arquivos do banco e da chave é corrigida para 0600, com aviso, em vez de impedir
  o início; sistema de arquivos sem trava ou sem WAL é recusado. Consequência aceita: a chave mestra não pode vir de
  um segredo do Docker por link simbólico. Revisar se um operador precisar disso.
- **Mensagens DNS (2026-12-13, tarefa 070):** a RFC 9619 entra no núcleo de D-0004, e vale para toda operação. Bytes
  depois do último registro e nome com mais de 127 ponteiros de compressão são FORMERR; as RFCs não fixam isso, e o
  limite protege a CPU. A compressão só reaproveita nomes com as mesmas maiúsculas, para preservar as letras. Com EDNS
  de versão desconhecida, as opções não são lidas, para a resposta ser BADVERS.
- **Trabalho de leitura de uma mensagem (2026-12-13, tarefa 082):** a leitura tem limite de um passo por byte, e acima
  dele a resposta é FORMERR. As RFCs não fixam isso. Motivo: sem limite, uma mensagem de 64 KB custava cerca de 14 ms de
  CPU. Nenhuma das cerca de 1.100 mensagens reais de BIND, NSD, Knot e PowerDNS testadas passou dele. Rever se uma
  mensagem legítima for recusada.
- **Escuta DNS (2026-12-13, tarefa 074):** limites que a specs/005 não tinha: 8 MB de buffers para todas as conexões TCP, 16
  consultas pendentes por conexão, origem IPv6 por /56 e, no limite total, saída da conexão há mais tempo sem uso.
  Motivo: sem eles, mil conexões hostis gastariam memória sem limite. Rever no teste de carga da F5.
- **Teto de respostas por rede (2026-12-13, revisão da 074):** além do limite por resposta igual, 200 respostas UDP por segundo por
  rede de origem (`dns.rate_limit_network`), com metade em `TC`. Aplica o limite "por origem" de D-0043. Motivo: com 2 mil
  nomes conhecidos, o revisor mediu 341 Mbit/s contra uma só rede, com amplificação de 26 vezes. Rever se um resolvedor
  grande for limitado no teste com domínio real.
- **Reserva e segredo ausente (2026-12-13, tarefa 089):** o banco guarda em reserva a alteração perdedora que uma exclusão
  atrasada pode tornar vencedora; duas recriações simultâneas depois de uma exclusão não se juntam, vence a mais nova
  inteira. A reserva sai quando todos os servidores confirmam os lotes até o que a venceu, em no mínimo 7 dias
  (specs/004). Motivo: resultado igual em qualquer ordem de chegada, sem perder segredo nem guardá-lo sem prazo. Rever na análise de segurança da F3.
- **Pedido de segredo ausente (2026-12-13, revisão da 089):** o resumo conta todo lote gravado, e os lotes com parte
  sigilosa ausente vão em uma lista à parte da mensagem `have` (specs/008). Antes, o resumo parava no primeiro deles.
  Motivo: se o único servidor que tinha o segredo se perde, o resumo ficaria preso para sempre, com reenvio de todos os
  lotes seguintes a cada conexão, limpeza parada e estado nunca "Sincronizado". Rever nos testes da F3.
- **Exclusão mais nova que a recriação (2026-12-13, revisão da 089):** vale a maior versão, mesmo de quem não sabia da
  recriação (specs/007). Motivo: é a regra geral de D-0009, e o histórico permite restaurar. Rever se ocorrer na prática.
- **Conciliação (2026-12-13, revisão da 076):** três regras novas em specs/007. Versão mais de 24 horas à frente do relógio
  local espera, em vez de ser aceita. Item de zona ou conta leva a versão de criação do dono, para não valer na recriada.
  Lote repassado sem o segredo diz isso. Motivos: um servidor com defeito prenderia o grupo; um token antigo autenticaria
  como a conta nova; uma chave poderia sumir de todos os servidores. Rever com os testes de sincronização da F3.
- **Respostas (2026-12-13, tarefa 073):** no máximo 8 CNAME por resposta; `TC` sem registros, salvo a referência por
  TCP cujo glue não cabe (tarefa 088); RFC 9471 para o glue; alvo de CNAME em outra zona hospedada aqui não é seguido. As RFCs deixam cada ponto em aberto ou o permitem. Rever
  se a comparação com outros servidores mostrar cliente prejudicado.
- **Edição em zona já inconsistente (2026-12-13, tarefa 073):** uma edição é recusada só pelos problemas que ela introduz
  (specs/007). Motivo: edições simultâneas podem criar um problema, e a regra antiga travaria toda edição da zona,
  inclusive a renovação de certificado. Rever na F2, com a API.
- **TSIG (2026-12-13, tarefa 072):** a specs/013 lista só HMAC-SHA-256 e HMAC-SHA-512, e a RFC 8945 manda também ter
  HMAC-SHA-1, cujo uso ela mesma desaconselha. Vale a spec: HMAC-SHA-1 recebe BADKEY. O segredo tem ao menos o tamanho do
  hash, o que a RFC só recomenda. MAC truncado é aceito a partir da metade. Vale a menor tolerância entre a do cliente e
  300 s. A resposta distingue chave desconhecida de assinatura errada, como a RFC manda, e isso permite descobrir nomes
  de chave. Rever se um cliente ACME usado só tiver HMAC-SHA-1.
- **Item recebido que não valida (2026-12-13, revisão da 083):** um lote de outro servidor nunca é recusado por causa da
  validação dos registros; o item é guardado, repassado e fica inativo, com aviso (specs/008). Motivo: versões vizinhas
  convivem no grupo (D-0034), e recusar faria os servidores divergirem. Rever se o teste de sincronização da F3 mostrar
  problema.
- **Falha de disco na confirmação (2026-12-13, revisão da 075):** depois de um erro de E/S no commit, o banco recusa
  gravações até o processo reiniciar, e a resposta ao usuário diz que o resultado é desconhecido. Motivo: o SQLite pode
  reapresentar a transação depois de uma queda, e seguir gravando esconderia isso. As consultas continuam, porque a
  zona em memória é válida. Revisar se os operadores preferirem o encerramento do processo.
- **Texto dos registros (2026-12-13, tarefa 071):** nome sem ponto final é relativo à zona (RFC 1035), e a interface
  mostra o nome completo antes de gravar; ponto e vírgula e quebra de linha dentro de um valor são recusados, e não
  interpretados; TXT sem aspas vira uma string por palavra, e a interface avisa; CAA só aceita as flags 0 e 128; `ech`
  é aceito em SVCB e HTTPS (RFC 9848), por ser comum em zonas reais, e outros parâmetros fora da RFC 9460 só pelo número
  (`key7`); SVCB e HTTPS em modo alias com parâmetros são recusados; a RFC 6594 entra no núcleo por causa do SHA-256 de SSHFP. Registros de um conjunto ficam em ordem canônica.
  Revisar se uma zona real for recusada por isso.
- **Reserva com teto e exclusão que diz o que viu (2026-12-13, tarefa 097):** até 256 alterações em reserva por item, com
  aviso ao passar; a exclusão de zona leva no lote a versão mais nova que a origem conhecia (specs/007). Motivos: um
  servidor com defeito encheria o banco; e o histórico não mostrava o trabalho perdido para uma exclusão que não o
  conhecia. É um campo a mais no protocolo da F3, opcional. Rever nos testes da F3.
- **Conferência do banco por fora (2026-12-13, tarefa 080):** o programa de teste `test/crash` lê o banco com SQL, sem
  passar por `internal/store` (specs/001). Motivo: conferir o armazenamento só pelo próprio armazenamento esconderia um
  defeito dele, e `PRAGMA integrity_check` exige SQL. Nada do produto importa esse programa. Revisar se outro pacote
  pedir a mesma exceção.
- **Navegadores da interface (2026-12-13, tarefa 093):** Chrome e Edge 112, Firefox 116, Safari 17, ou mais novos, todos
  de 2023. Motivo: a detecção de caracteres invisíveis usa a flag `v` das expressões regulares. Revisar se alguém
  precisar de um navegador mais antigo.
- **Corpus de fuzzing do revisor (2026-12-13, revisão da 079):** o papel `revisor` pode acrescentar entradas em
  `internal/**/testdata/fuzz/`, mesmo em pasta de outro papel. Motivo: são dados de teste, e o Go exige esse lugar. O
  código do produto continua fora do alcance dele. Revisar se o corpus passar de alguns megabytes.

- **Contrato da API (2026-12-14, tarefa 119):** `openapi.yaml` e `docs/api.md` decidem o que a specs/009 não dizia. O que vale como contrato:
  - rotas novas: `GET /status`, leitura de um conjunto, `GET` e `PUT /query-log` e `GET /query-log/entries`;
  - `result_unknown` (500) é o único código que não significa "nada foi feito"; depois dele, as gravações são recusadas até o processo reiniciar. A API
    não responde 502 nem 504;
  - restaurar é um lote só, com o limite de 1000 itens e 1 MB da specs/007: uma zona maior que mudou inteira volta em partes;
  - a troca de chave e a desativação do DNSSEC podem ser canceladas até a confirmação de que o DS foi trocado ou retirado;
  - o histórico anterior à recriação de uma zona é só para administrador, porque as permissões da zona antiga não valem na nova;
  - tokens e a própria senha só se alteram por sessão; um token de administrador com lista de zonas não faz operações do servidor; com token e cookie
    juntos, vale o token;
  - 100 tokens por conta e 100 chaves TSIG por zona, com nome único.
- **Credencial em HTTP sem criptografia (2026-12-14, tarefa 119):** a regra do login em specs/003 vale também para sessão e token: toda requisição
  autenticada sem criptografia é recusada, com as mesmas exceções. Sem isso, um token passaria em texto claro sem ninguém notar.

- **Serviço DNS em `serve` (2026-12-14, tarefa 118):** com a escrita parada por erro de disco, `/readyz` continua 200 e diz o motivo, porque um
  orquestrador derrubaria um servidor que ainda responde DNS; o log e a métrica `udns_database_writes_stopped` dão o alarme. A queda da escuta de
  métricas não encerra o processo (specs/001, RF-02). Na parada, as escutas têm 2 s juntas e o banco, 1 s, antes dos logs.

- **Detalhes do DNSSEC (2026-12-14, tarefa 121):** o TTL de NSEC e NSEC3 é o menor entre o TTL do SOA e o `minimum` (RFC 9077), e o do NSEC3PARAM é 0.
  Dois nomes com o mesmo hash dividem um registro NSEC3, com os tipos dos dois: a RFC 5155 pede outro salt, e a specs/006 não usa salt. Zona com nome
  acima de 222 bytes não aceita NSEC3, e o erro indica NSEC.
- **NSEC em zona reversa IPv6 (2026-12-14, tarefa 121):** NSEC3 continua o padrão (D-0016). No pior caso medido, uma zona `ip6.arpa` de 50 mil registros ocupa
  111 MiB a mais com NSEC3, e o dobro durante uma edição, perto do limite de 256 MB. Ao ativar, a API e a interface avisam e sugerem NSEC, sem trocar sozinhas.

- **Contas, senhas e tokens (2026-12-14, tarefa 120):** detalhes em `docs/accounts.md`. O que vale como contrato:
  - Argon2id com 19 MiB, 2 passagens e 1 fio (opção da OWASP; os parâmetros da RFC 9106 não cabem em 256 MB), um cálculo por vez e fila de 32;
  - tentativas de login contadas por conta e rede, IPv6 por /56, em memória e por até 1 hora;
  - nome de conta em minúsculas, até 64 letras ou números de qualquer escrita, mais `. _ - @ +`; `admin.username` e a API seguem a mesma regra;
  - token não gerencia tokens nem senha; token de administrador só age no servidor inteiro se valer para todas as zonas;
  - token só de ACME lê e altera apenas TXT em `_acme-challenge`;
  - redefinir a senha não revoga tokens; desativar a conta os suspende; até 100 sessões por conta em cada servidor;
  - campo desconhecido em token ou permissão significa sem acesso.
- **Grupo sem administrador (2026-12-14, tarefa 120):** dois servidores isolados podem, cada um, retirar um administrador diferente, e o grupo fica sem nenhum ao
  se juntar. DNS, editores e leitores seguem. O servidor avisa no log e em `/status`; a saída é iniciar um servidor com `sync.new_group`, `admin.password` e um
  `admin.username` ainda não usado.

- **Contagem das respostas (2026-12-14, tarefa 112):** as métricas contam respostas entregues ao sistema, por transporte, tipo e código; as retidas pelo
  limite têm contador próprio. Só os tipos conhecidos têm contador, e os outros somam em `other`. O tempo não inclui a fila do sistema antes da
  leitura nem, em TCP, a escrita, que dependeria de um cliente lento.

- **Restauração e DNSSEC no banco (2026-12-14, tarefa 123):** detalhes em `docs/storage.md`.
  - restaurar traz só os conjuntos que estavam nas respostas, e restaurar sem mudar nada é recusado; a zona excluída é criada de novo antes;
  - uma edição espera a assinatura por até 10 segundos; sem ela, é recusada inteira. Lote de outro servidor, e edição de zona que já não assinava, são
    gravados com aviso, e a resposta segue com a última zona assinada;
  - até 10 chaves por zona;
  - se a parte privada se perdeu em todos os servidores, o administrador pode confirmar o DS de outra chave;
  - passos automáticos do DNSSEC aparecem no histórico com a origem `server` e sem conta.

- **Servidor HTTP (2026-12-14, tarefa 122):** detalhes em `docs/api.md` e `docs/cli.md`.
  - `admin reset-password` pede a troca ao processo em execução por um soquete Unix na pasta de dados, só do usuário do servidor; com ele parado, abre o banco;
  - limite de memória do Go em 5/8 do limite do contêiner ou da unidade systemd; `GOMEMLIMIT` prevalece;
  - 256 conexões por serviço e 64 por endereço, salvo proxy listado; 20 requisições simultâneas por cliente, de até 50 s; corpo do login de até 32 KB;
  - o login pela porta HTTP publicada pelo Docker é recusado, porque o cliente aparece com um endereço da rede do Docker: exige HTTPS ou proxy listado;
  - servidor com `sync.peers` e sem dados inicia, e a API responde `not_ready`;
  - `https.acme` só avisa e deixa o HTTPS desligado até a F4; ligar ou desligar HTTPS exige reinício;
  - o contrato ganhou o aviso `no_administrator` e a regra do nome de conta.

- **Respostas assinadas (2026-12-14, tarefa 125):** detalhes em `docs/dns.md`.
  - zona que pode ter DS publicado e não está assinada responde SERVFAIL, porque uma resposta sem assinatura seria tomada por forjada;
  - zona grande (mais de 5.000 assinaturas ou de 5 s) é assinada à parte, com metade de uma CPU: a edição é aceita e aparece nas respostas ao fim;
  - assinatura vencida continua sendo servida, com erro no log a cada hora e métrica;
  - sem a parte privada da chave que tem DS, a zona não é assinada só com outra chave, porque não validaria;
  - chave de reserva assina por 24 horas e depois só fica publicada;
  - o limite de respostas conta respostas, e não bytes; com DNSSEC, são até 200 de 1232 bytes por segundo e por rede.

- **Zonas, registros e histórico na API (2026-12-14, tarefa 124):** detalhes em `docs/api.md`. O que vale como contrato:
  - na simulação, erro do próprio pedido também é 422; só o que ficaria errado na zona vai em `problems`;
  - conjunto que não existe: `DELETE` responde 404, e `PUT` com `If-Match` responde 412 com `current: null`;
  - tipos só em maiúsculas, e nome com ponto final é recusado em conjuntos;
  - token só de ACME: conjunto fora do alcance responde 403 antes de dizer se existe, e um só deles recusa o lote inteiro;
  - o histórico não mostra TSIG nem permissões; o que é de antes da recriação da zona só aparece para administrador;
  - restaurar exige um lote visível no histórico de quem pede; senão, 404;
  - até 4 pedidos grandes ao mesmo tempo no servidor; quem esperou tem zona e papel conferidos de novo;
  - zona nova nasce com SOA `7200 3600 1209600 300` e TTL 3600, e a raiz é recusada;
  - zona que não pôde ser assinada a tempo responde 503 `overloaded`, e nada muda.

- **Esperas e renovação do DNSSEC (2026-12-14, tarefa 126):** detalhes em `docs/dnssec.md`.
  - desativar espera o TTL do DS somado ao do DNSKEY: só com o do DS, um resolvedor `unbound` real recusou a zona;
  - as esperas contam só o tempo ligado, gravado a cada minuto; o DS novo fica oculto até passar o maior TTL da zona;
  - renovação espalhada em 2 dias, e urgente com menos de 4 dias para o fim;
  - chave de reserva sai após 30 dias de tempo ligado; com DS confirmado, só pelo processo de retirada;
  - memória para assinar: 5/8 do contêiner, com 1/5 a mais para zona que já estava assinada. Trocar a chave do pior caso medido (`ip6.arpa` de 50 mil com
    NSEC3) não cabe em 384 MB e cabe em 640 MB;
  - relógio suspeito (salto de 1 minuto, 25 horas atrás do último lote ou 366 dias à frente) gera aviso ou erro no log, e o servidor segue assinando;
  - o contrato ganha o papel de chave `spare`, para a chave de reserva (tarefa 127).

- **Interface ligada à API (2026-12-14, tarefa 133):** detalhes em `docs/web-interface.md`.
  - a interface entregue não contém o simulador: misturar os dois mostraria zonas falsas a uma conta real. Tela cuja rota ainda não existe diz que não
    conseguiu carregar, e na F2 sai do menu (tarefa 128);
  - comparar o histórico com o estado atual só aparece para quem edita, porque usa a simulação da restauração. Revisar na F3, com a tela de histórico;
  - avisos do servidor e segredos que faltam só aparecem para administradores;
  - os testes em navegador com o servidor real rodam em `make check-full`.

- **DNSSEC na API (2026-12-14, tarefa 127):** detalhes em `docs/api.md` e `docs/dnssec.md`. O que vale como contrato:
  - falta de memória para assinar responde 409 `not_enough_memory` em conjuntos, lotes, restauração e ações de DNSSEC, e não 503, que manda tentar de novo;
  - o papel de chave `spare` e a lista `warnings`, que diz por que a zona não está assinada como deveria e avisa sobre NSEC3 em `ip6.arpa`;
  - `available_at` e `wait_until` nulos enquanto a zona é assinada e a espera não começou; os instantes são arredondados para cima, ao segundo;
  - as confirmações são passos próprios, `confirm-ds` e `confirm-ds-removed`, sem campo extra; ação que só depende do fim da espera responde `dnssec_waiting`;
  - ação desconhecida é 404, e campo que a ação não aceita é 422.

- **DS já mostrado e TTL alto (2026-12-14, revisão da 125 e da 126, tarefa 137):**
  - desde que o servidor mostra o DS, a zona conta como se ele estivesse publicado: sem assinatura, responde SERVFAIL, e desativar passa pela retirada do DS;
  - em zona com DNSSEC, TTL acima de 4 dias é servido como 4 dias, com aviso: a assinatura poderia vencer em cache, e um valor digitado por engano prenderia a
    desativação por anos. Rever se um domínio real precisar de mais.

- **Token não gerencia acesso (2026-12-14, revisão da 120):** um token de administrador podia redefinir a senha da conta, entrar com ela e sobreviver à própria
  exclusão. Token nenhum cria, altera ou exclui contas, permissões, tokens e chaves TSIG; a leitura continua. O MCP já excluía essas ações (specs/012), e nenhum comando
  da CLI depende delas. Rever se um operador precisar automatizar a criação de contas.

- **Acesso na vez de gravar e fila de login (2026-12-14, tarefa 136):** detalhes em `docs/accounts.md`.
  - toda gravação pedida por conta ou token é conferida de novo dentro da transação; as simulações também, porque mostram o conteúdo da zona;
  - uma restauração exige, na gravação, pelo menos o papel com que o pedido começou;
  - até 8 dos 32 lugares da fila de login por conta, mesmo com a senha certa; quatro contas juntas ainda a enchem;
  - nome de conta e senha em NFC, com a normalização escrita no projeto (Unicode 17), porque D-0024 não autoriza `golang.org/x/text`;
  - token em rota só de sessão responde 403 `credential_not_accepted`; a própria senha por `PATCH /users/{user}` é 422, e a CLI continua podendo redefini-la.

- **Pasta da geração de versões (2026-12-14, tarefa 116):** detalhes em `docs/development.md`.
  - a interface só é gerada em pasta em que nenhum outro usuário escreve, dela até a raiz; senão, o comando recusa e pede outro `TMPDIR`. Conferir antes e depois
    não bastaria, porque um programa plantado já teria rodado;
  - grupo com escrita só passa se for o grupo privado do usuário; o sticky bit de `/tmp` não basta;
  - processo do mesmo usuário fica fora do alcance.

- **Gravação na interface (2026-12-14, tarefa 140):** detalhes em `docs/web-interface.md`.
  - o formulário envia só o que a pessoa mudou; o resto acompanha o servidor, e gravar sem diferença não envia nada;
  - desfazer durante a gravação vira mudança pendente, e nunca é enviado sozinho;
  - com conflito em aberto, gravar abre a revisão; depois de um 403, a interface relê a própria conta; quem deixa de ser administrador vai para `/account`.

- **Avisos e recusas da API (2026-12-14, tarefa 135):**
  - sem administrador ativo, a partida avisa só disso, e não das chaves `admin.*` ainda configuradas, porque elas servem para recuperar o acesso;
  - um token só de ACME não recebe, em nenhum erro, o nome nem o tipo de conjunto que não vê; continua sabendo que o nome do próprio desafio é
    um CNAME, mesmo inativo, e quantos conjuntos a zona tem.

- **NS em curinga (2026-12-14, tarefa 130):** uma edição que cria ou muda NS em nome com curinga passa a ser recusada; antes, só havia aviso. A RFC 4592, seção 4.2, não
  define o resultado, e em zona assinada o `unbound` responde SERVFAIL, e BIND e Knot recusam a zona inteira. Conjunto já gravado ou vindo de outro servidor
  continua com aviso. Rever se um domínio real depender disso.
- **Validadores independentes (2026-12-14, tarefa 130):** `delv`, `unbound`, `dnssec-verify`, `kzonecheck` e `ldns-verify-zone` rodam em `make check-full`, na
  etapa `validate`, em contêiner sem rede. Os casos de memória levam mais de 10 minutos e ficam fora, no comando de `docs/development.md`.

- **Sessão vencida e papel perdido na interface (2026-12-14, tarefa 141):** detalhes em `docs/web-interface.md`.
  - uma janela por vez, com a de entrada na frente; a anterior volta com o que foi digitado;
  - mudanças pendentes nunca são enviadas em nome de outra conta: se outra entra em outra aba, a página pede de novo a senha da própria. As abas se avisam só do nome
    da conta, e nada fica guardado;
  - papel perdido na zona: as mudanças pendentes ficam só para leitura; senha redefinida por um administrador: perdem-se, e a página diz quais eram.

- **Interface no binário (2026-12-14, tarefa 129):** detalhes em `docs/web-interface.md` e `docs/api.md`.
  - sem HSTS: ele vale para o nome inteiro, em todas as portas, e trancaria quem volta a HTTP ou perde o certificado. Quem quiser o põe no proxy;
  - sem redirecionamento de HTTP para HTTPS, porque o servidor não conhece a porta externa; sem chave para desligar só a interface;
  - caminho que só vira `/api` depois de normalizado recebe 404 da API; os arquivos da interface ficam fora do log de acessos e das métricas de respostas.

- **Conta esperada na requisição (2026-12-14, revisão da 141, tarefa 144):** a interface diz, em um cabeçalho, de que conta é a página, e o servidor recusa a requisição se a
  sessão for de outra. Com duas abas, o aviso entre elas não basta para impedir que uma mudança seja gravada em nome da conta errada. O cabeçalho é opcional para
  outros clientes e não vale como credencial.

- **Avisos de licença de terceiros (2026-12-15, tarefa 132):** novo subcomando `udns-server licenses` (em `specs/016`), arquivo `/LICENSES` (`0444`, dono `0:0`) na
  imagem final e etapa `licenses` em `make check` (com `make licenses-write` para regenerar). Os avisos são gerados automaticamente a partir do que entra de fato no
  binário (`linux/amd64` e `linux/arm64`), incluindo pacotes Go, biblioteca padrão, pacotes da interface em `web/dist`, lista de senhas sob MIT e `nfc.LICENSE.txt`;
  dependência sem licença conhecida ou incompatível com Apache 2.0 reprova na verificação.
- **Padrões da F4 — ACME do servidor, MCP e Backup (2026-12-17, tarefas 173–176):**
  - Emissor público padrão para `https.acme.directory` quando omitido (`specs/016:47`): Let's Encrypt v2 produção (`https://acme-v02.api.letsencrypt.org/directory`). A conta e o certificado ACME ficam sob `<data_dir>/acme/` com permissão `0600` (`0700` na pasta).
  - Versão do protocolo MCP (`specs/012:20`): Streamable HTTP JSON-RPC 2.0 em `/mcp`, protocolo `2025-03-26` (aceitando negociação com `2024-11-05`). Requer `Authorization: Bearer <token>` sob as mesmas regras de transporte seguro da API (`specs/003`), recusando cookies de sessão web. `delete_zone` declara `destructiveHint: true` e exige `confirm_zone` igual ao nome da zona.
  - Formato do backup (`specs/015`): cabeçalho fixo com magic, versão de formato (1), versão de schema SQLite e nonce aleatório, seguido de payload gzip contendo snapshot consistente (zonas, registros, contas, permissões, tokens, DNSSEC com chave privada, TSIG, histórico, reservas, servidores — sem sessões nem registros de acesso) cifrado autenticado com AES-256-GCM usando `backup.key` (32 bytes) e o cabeçalho como AAD. Cliente S3 usa AWS Signature Version 4 implementado sobre `net/http` e `crypto/*` sem SDK externo (`D-0024`).
- **Contratos da F6 — Views e GeoIP (2026-12-17, `specs/017:32-33`, tarefas 198–203):**
  - **Configuração:** chave `geoip.file` (`UDNS_GEOIP_FILE`, padrão `""`) aponta para uma base MaxMind DB (`.mmdb`) fornecida pelo operador (`D-0044`), lida por decodificador MMDB v2 próprio em Go puro (`internal/geoip/`, sem dependência externa) com recarga automática quando o arquivo muda e via `SIGHUP`. Sem base válida carregada, condições por país não correspondem a ninguém, `GET /api/v1/status` reporta `geoip: {configured, loaded, updated_at}` e emite o aviso `geoip_unavailable` quando existir view com condição por país.
  - **Armazenamento:** sem migração de esquema (bancos `0.1.0` já possuem a coluna `view` e passam a usar views sem perda de dados). Cada view nomeada é um item `KindZone{Zone, View}` (`[a-z0-9][a-z0-9_-]{0,62}`, nunca `"default"` nem vazio; até 32 views por zona) com JSON `{priority, networks, countries}` (`priority` 1..10000, desempate por nome; ao menos uma rede CIDR ou país ISO 3166-1 alpha-2). Conjuntos sobrescritos vivem em `KindRRset{Zone, View, Name, Type}` (sem sobrescrever `SOA` nem tipos gerenciados pelo DNSSEC); cada view é mesclada sobre a view padrão e assinada com a mesma chave DNSSEC da zona padrão.
  - **API HTTP:** `GET/POST /api/v1/zones/{zone}/views` e `GET/PUT/DELETE /api/v1/zones/{zone}/views/{view}` (papéis `viewer`/`editor`/`administrator` como demais recursos da zona; `acme_only` recusado com `403`), além do parâmetro opcional `?view=<name>` em `GET /zones/{zone}/rrsets`, `GET/PUT/DELETE /zones/{zone}/rrsets/{name}/{type}` e `POST /zones/{zone}/batches` (omitido = view padrão, mantendo 100% compatibilidade com `0.1.0`). Revisar se o usuário preferir outra forma de contrato ao encerrar a sessão.
- **Contratos da F7 — DNS sobre TLS e sobre HTTPS (2026-12-17, `specs/018:26-27`, tarefas 199–204):**
  - **Configuração:** `dot.listen` (`UDNS_DOT_LISTEN`, endereço `host:porta`, padrão `""` — desligado por padrão; operador ativa com `:853` no host ou `:2853` no contêiner conforme `specs/003:29`; exige certificado TLS configurado por arquivo ou ACME) e `doh.enabled` (`UDNS_DOH_ENABLED`, booleano, padrão `false` — ativa `/dns-query` RFC 8484 com `GET` e `POST` no servidor HTTP/HTTPS existente; exige `http.listen` ou `https.listen` ativo).
  - **Comportamento:** DoT (RFC 7858) usa TLS 1.2+, ALPN `"dot"`, os mesmos limites de conexão/buffer do TCP e `GetCertificate` dinâmico (trocar o certificado não derruba conexões em andamento). DoH (RFC 8484) atende `GET /dns-query?dns=<base64url>` e `POST /dns-query` (`application/dns-message`), segue os modos HTTP de `specs/003` (recusando HTTP plano fora de loopback e proxy HTTPS confiável) e usa o IP real do cliente (via `http.trusted_proxies` quando atrás de proxy) para rate-limit e views. Logs de consulta e métricas reportam transporte `"dot"` e `"doh"`. Revisar se o usuário preferir outros nomes de chave ou padrões ao encerrar a sessão.
- **Justificativas e alinhamentos da Auditoria Pós-F7 (2026-12-18, D-0052):**
  - **Métricas por nome de zona (`specs/014:78`):** o padrão seguro (sem rótulo `zone` em `udns_dns_answers_total`/`udns_dns_answer_seconds`) é aplicado; a chave de configuração opcional de ativação fica adiada até pedido explícito do usuário porque a tabela de configuração (`specs/016:108`) é contrato público travado.
  - **`delete_zone` no MCP vs `DELETE /zones/{zone}` na API:** como camada extra de segurança para clientes de IA, a ferramenta MCP `delete_zone` exige token de administrador global (`AllZones: true`) além de `confirm_zone`, enquanto a API HTTP `DELETE /zones/{zone}` aceita administrador da zona conforme `openapi.yaml`. Documentado em `docs/mcp.md`.

## Motivo

Escolhas coerentes com as specs e decisões existentes, feitas para não interromper o trabalho (D-0047).

## Alternativas rejeitadas

Nenhuma alternativa foi avaliada com o usuário.

## Consequências

- A lista cresce durante a sessão. Uma escolha de maior peso ganha arquivo próprio.
- O usuário pode rever qualquer item; até lá, o item vale como contrato.
