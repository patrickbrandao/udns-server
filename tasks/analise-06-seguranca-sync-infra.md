# Análise 06 — Segurança da sincronização, dos segredos, dos backups, dos logs e do empacotamento
Data: 2026-12-22 · Commit: 489635d · Escopo: specs 003, 004, 007, 008, 014, 015 e 016; `internal/sync`,
`internal/store` (cifra, cópia completa, migrações), `internal/backup`, `internal/log`, `internal/config`,
`Dockerfile`, `deploy/`, `scripts/`, `.githooks/`, dependências e histórico do Git.

## Resumo
Nenhuma falha explorável sem credencial foi encontrada no canal de sincronização, na cifra dos segredos nem no
formato do backup. Os problemas graves são de capacidade: o teto de 128 MiB, criado como proteção, também vale para
dados legítimos. Acima dele, o servidor grava backups que ele mesmo não consegue restaurar e informa sucesso, e um
servidor novo nunca entra no grupo. Antes disso, o backup diário já ocupa memória próxima do limite de 256 MB do
contêiner. O repositório, agora público, traz nomes reais de servidores, o que D-0051 proíbe. Nenhum segredo foi
encontrado no histórico do Git.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 2 |
| Média | 2 |
| Baixa | 6 |
| Informativa | 2 |

As provas rodaram em macOS arm64, em cópia do commit, com a máquina dividida com outros agentes. Os números de memória
são do heap de Go, não de um contêiner.

## Achados

### 06-01 — Backup acima de 128 MiB descomprimidos é gravado com sucesso e não pode ser restaurado
- **Severidade:** alta · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/backup/format.go:45` (teto), `:387` e `:424` (criação sem teto),
  `internal/backup/scheduler.go:204` e `:237` (sucesso registrado sem conferência)
- **Spec/decisão:** specs/015 RF-03 e RF-04; D-0037; specs/000 RNF-01
- **Situação:** novo. O teto está no `CHANGELOG.md:155`, como proteção contra bomba de descompressão; o efeito sobre
  backups legítimos não aparece em `tasks/ESTADO.md`, nas specs nem em `docs/backup.md`
- **Problema:** `ReadBackup` recusa mais de 128 MiB descomprimidos. `CreateBytes` não verifica esse limite, e a agenda
  não confere o arquivo gerado. O backup inclui todo o histórico, de 90 dias por padrão, então o tamanho cresce com as
  edições, e não só com o número de registros.
- **Evidência:** teste com 500 zonas, 50 mil conjuntos e 411.600 alterações de registros A:
  ```
  changes=462100 db=151MiB payload=146.1MiB file=2.2MiB create_err=<nil>
  WriteLocal err=<nil>
  Verify          err=... decompressed backup exceeds 134217728 bytes
  RestoreNewGroup err=... decompressed backup exceeds 134217728 bytes
  RestoreZone     err=... decompressed backup exceeds 134217728 bytes
  ```
  Pela medição, cada alteração ocupa cerca de 317 bytes. Na escala de referência, o teto chega com cerca de 350 mil
  alterações em 90 dias, ou 3,9 mil por dia. Registros maiores chegam lá com menos.
- **Impacto:** o operador vê `last_success` e métricas normais, e só descobre a falha quando precisa restaurar. A
  rotação apaga as cópias antigas que ainda serviam (7 locais, 30 dias no S3). O arquivo tem só 2,2 MiB, o que não dá
  pista do problema.
- **Sugestão:** aplicar o mesmo limite na criação e na leitura, com falha visível; conferir o arquivo antes de registrar
  sucesso e de apagar os antigos; ler por partes, para o limite poder crescer. O valor do limite deve ir para a spec.

### 06-02 — Servidor novo não entra em um grupo cuja cópia completa passa de 128 MiB
- **Severidade:** alta · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/sync/types.go:134`, `internal/sync/peer.go:410`, `internal/sync/engine.go:2411`
- **Spec/decisão:** specs/008 RF-02 e "Formação do grupo"; specs/015 ("Um servidor perdido")
- **Situação:** novo
- **Problema:** quem recebe encerra a conexão quando a soma das partes passa de 128 MiB. Quem envia não conhece o limite
  e recomeça do zero a cada reconexão. A espera entre tentativas volta ao mínimo depois de cada conexão aceita.
- **Evidência:** dois servidores em 127.0.0.1, com os mesmos dados de 06-01. Instrumentação só na cópia:
  ```
  POC06 exceeds: chunks 251 bytes 134408077 max 134217728      (24 vezes em 30 s)
  a: sent=0 slowdrops=0 | b: state=waiting firstCopy=false received=0
  ```
  O teste usa espera de reconexão menor que a de produção (40 a 200 ms, contra 1 a 30 s). Controle com 99,5 mil
  alterações: entrou no grupo em segundos.
- **Impacto:** o servidor novo fica em espera e responde SERVFAIL sem prazo. O mesmo vale para recuperar um servidor
  perdido e, por leitura, para um servidor que ficou fora além da retenção dos lotes. Enquanto isso, o grupo gasta CPU,
  disco e rede reenviando até 128 MiB por tentativa. Quem recebe não registra o motivo no próprio log (`peer.go:410` só
  envia o erro ao outro lado).
- **Sugestão:** importar por partes, sem juntar a cópia inteira na memória, e registrar o motivo nos dois lados. O
  limite precisa constar de specs/008. Junto com 06-01, impede as duas formas de recuperar um servidor.

### 06-03 — Backup diário e cópia completa ficam inteiros na memória, perto do limite do contêiner
- **Severidade:** média · **Categoria:** RAM
- **Confiança:** medição provada por execução; encerramento por falta de memória é inferência
- **Onde:** `internal/backup/format.go:396` (criação) e `:361` (leitura); `internal/sync/types.go:121` (fila de 256
  mensagens de cerca de 1 MiB)
- **Spec/decisão:** specs/003 (256 MB, sem swap); specs/015, critério 3
- **Situação:** parcialmente conhecido. `CHANGELOG.md` e `docs/performance.md` tratam do pico de memória do backup; as
  medições de lá usam 500 zonas e 50 mil registros, e não achei nelas um cenário com histórico longo
- **Problema:** `CreateBytes` junta todas as partes, com o histórico, antes de comprimir. No envio da cópia completa, a
  fila aceita a cópia quase inteira quando o outro lado lê devagar.
- **Evidência:** aumento do heap durante `CreateBytes`, com `GOGC=5` para aproximar a memória de fato em uso:

  | Alterações guardadas | Conteúdo | Aumento do heap |
  |---|---|---|
  | 50.500 (sem edições depois da carga) | 21,5 MiB | 66 MiB |
  | 99.500 | 36,3 MiB | 108 MiB |
  | 148.500 | 51,2 MiB | 151 MiB |
  | 246.500 | 80,8 MiB | 242 MiB |

  `docs/performance.md:38` registra pico de 221,7 MiB, em 256 MB, no teste com backup sob carga. Cerca de 49 mil
  edições em 90 dias (540 por dia) somam mais 42 MiB, o que já passaria do limite. No envio, um par autenticado que
  parou de ler reteve 81 MiB no remetente, estáveis pelos 8 s observados.
- **Impacto:** o sistema pode encerrar o processo na hora do backup, todo dia, com queda do DNS daquele servidor e sem
  backup novo. O mesmo risco existe em quem envia e em quem recebe a cópia completa.
- **Sugestão:** gerar, comprimir e cifrar por partes; limitar a fila de envio em bytes, e não só em mensagens; incluir
  histórico de 90 dias no teste de escala.

### 06-04 — Nomes reais dos servidores de teste em repositório público
- **Severidade:** média · **Categoria:** segurança
- **Confiança:** provado por execução
- **Onde:** `tasks/ESTADO.md:16` e `tasks/ESTADO.md:25`; também em revisões antigas de `tasks/ESTADO.md` e
  `tasks/PENDENCIAS.md` (2 commits)
- **Spec/decisão:** D-0051 ("Hostnames, IPs e anotações dos servidores ficam em `tmp/teste-real/`, fora do Git")
- **Situação:** novo
- **Problema:** as linhas trazem o nome dos dois servidores, o domínio real, a versão instalada, a forma de instalação
  (systemd ou Docker atrás de proxy) e as portas em uso. O repositório ficou público em 2026-12-22 (D-0049).
- **Evidência:** `git grep` e `git log --all -G` pelos nomes. Os valores não são repetidos aqui.
- **Impacto:** facilita escolher alvos quando houver falha conhecida em uma versão. Não há credencial exposta.
- **Sugestão:** trocar os nomes por reservados, como `ns1.example.net`. O histórico continua com eles, pois D-0049
  proíbe reescrevê-lo; o que fazer com isso depende do usuário. Uma regra em `scripts/gitleaks.toml` evitaria repetição.

### 06-05 — Qualquer cliente obtém material para testar o segredo do grupo fora de linha
- **Severidade:** baixa · **Categoria:** segurança
- **Confiança:** provado por execução
- **Onde:** `internal/sync/peer.go:1111` (envio antes de verificar o outro lado), `internal/config/schema.go:278`
- **Spec/decisão:** D-0011, D-0012 ("pelo menos 32 bytes aleatórios"); specs/008 RF-04
- **Situação:** novo
- **Problema:** quem aceita a conexão envia o próprio HMAC logo após o TLS, sem esperar a prova do cliente. O cliente
  conhece o material da sessão e pode testar palpites sem novo contato. Durante a troca, sai também o HMAC do segredo
  anterior. A configuração confere só o tamanho de 32 caracteres, não a aleatoriedade.
- **Evidência:** cliente sem segredo, que não enviou nada:
  ```
  type=auth guess "correct horse battery staple 2026" matches=true; previous secret also exposed=true
  offline guesses per second, one core: 2863484; auth failures counted by server: 0
  ```
- **Impacto:** nenhum com o segredo gerado por `udns-server group secret` (32 bytes aleatórios). Com uma frase escolhida
  à mão, o segredo pode ser descoberto, e dá acesso a zonas, contas e chaves. A tentativa não aparece nos contadores.
- **Sugestão:** avisar ou recusar segredo que não tenha o formato gerado pela CLI. Mudar a ordem das provas altera o
  protocolo de sincronização: depende do usuário.

### 06-06 — Restauração interrompida deixa a pasta sem abrir e uma cópia da chave mestra para trás
- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** WAL antigo provado por execução, com o estado simulado; pasta abandonada provada por leitura
- **Onde:** `internal/backup/restore.go:149` e `:161` (ordem), `:110` (pasta temporária)
- **Spec/decisão:** specs/015; specs/004 ("Arquivos temporários", 24 h)
- **Situação:** novo
- **Problema:** com `--force`, o banco novo é posto no lugar antes de apagar o `udns.db-wal` antigo. Se o processo
  terminar entre os dois passos, o SQLite aplica o log antigo sobre o banco novo. Além disso, a limpeza diária não
  reconhece a pasta `.udns-restore-*`, que pode guardar a chave mestra anterior.
- **Evidência:** pasta de servidor encerrado sem fechar o banco (WAL de 276 KB), restaurada, com o WAL recolocado:
  `the master key is not the one of this database`. Sem o WAL, a mesma pasta abre.
- **Impacto:** janela muito curta e só com encerramento anterior irregular. A mensagem indica a chave errada, e não a
  causa. Repetir a restauração deve resolver, enquanto o arquivo de backup existir.
- **Sugestão:** tirar o WAL antigo do caminho antes da troca e limpar pastas de restauração abandonadas.

### 06-07 — Syslog remoto: sem aviso para envio em texto claro e sem CA própria
- **Severidade:** baixa · **Categoria:** spec ausente
- **Confiança:** provado por leitura
- **Onde:** `internal/log/logger.go:158`, `internal/log/syslog.go:324`, `internal/config/validate.go` (sem aviso)
- **Spec/decisão:** specs/014 "Destinos"; specs/004 "Dados pessoais"
- **Situação:** novo
- **Problema:** `udp://` e `tcp://` levam IPs, contas e nomes consultados sem cifra, e a configuração não avisa, embora
  avise em casos parecidos, como métricas expostas. Com `tls://`, só valem as CAs do sistema: a opção existe no pacote
  de log, mas nenhum código de `cmd/` a preenche e não há chave de configuração.
- **Impacto:** quem usa CA interna, sobretudo na imagem `scratch`, tende a escolher o envio sem cifra.
- **Sugestão:** aviso na partida. A chave de configuração para a CA é contrato público: depende do usuário.

### 06-08 — Poucas origens ocupam todas as vagas de handshake da sincronização
- **Severidade:** baixa · **Categoria:** segurança
- **Confiança:** limite por origem provado por execução; ocupação total provada por leitura
- **Onde:** `internal/sync/types.go:124` e `:125` (padrões), `internal/sync/engine.go` (`handshakeGate`, `acceptLoop`)
- **Spec/decisão:** specs/003 "Portas" (restrição no firewall)
- **Situação:** limite conhecido (tarefa 246, rodada 9); este efeito residual não foi achado em `ESTADO.md`
- **Problema:** são 8 vagas por rede (/32 ou /56) e 64 no total, cada uma presa por até 10 s. Oito redes bastam para
  ocupar todas, e um único /48 de IPv6 tem 256 redes /56.
- **Evidência:** com 8 conexões mudas, a nona da mesma origem recebeu EOF; `slots total=8 sources=1 of 64`.
- **Impacto:** com a porta aberta à internet, conexões novas de servidores do grupo são recusadas durante o ataque. As
  já abertas continuam, e o servidor atacado ainda pode conectar aos outros. O DNS não para.
- **Sugestão:** reservar vagas para endereços da lista de servidores.

### 06-09 — Exemplo com Traefik usa imagem sem digest, em versão antiga, com o soquete do Docker
- **Severidade:** baixa · **Categoria:** segurança
- **Confiança:** configuração provada por leitura; vulnerabilidade da versão é suspeita
- **Onde:** `deploy/examples/traefik/docker-compose.yml:16` e `:56`
- **Spec/decisão:** specs/003 "Em contêiner"
- **Situação:** novo
- **Problema:** `traefik:v3.3.5` é fixado só por tag, enquanto as imagens base do projeto usam digest. O contêiner fica
  exposto nas portas 80 e 443 e lê `/var/run/docker.sock`. O `:ro` não limita a API do Docker.
- **Impacto:** uma falha no proxy pode dar controle do host. De memória, a 3.3.6 corrigiu uma falha de rotas
  (CVE-2025-32431); não confirmei, porque a análise não consulta serviços externos.
- **Sugestão:** atualizar, fixar por digest e documentar o risco, ou usar a configuração do Traefik por arquivo.

### 06-10 — Alarme de identidade duplicada não sai até reiniciar
- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por leitura
- **Onde:** `internal/sync/engine.go:2090` e `:2093`
- **Spec/decisão:** specs/008 "Troca de dados"
- **Situação:** novo
- **Problema:** `recordDuplicateIdentity` grava o aviso, e nenhum outro ponto do motor o remove. Os avisos de relógio e
  de versão são removidos quando a causa acaba.
- **Impacto:** depois de resolvido, o aviso continua na tela e esconde uma repetição do problema.
- **Sugestão:** definir na spec quando o aviso termina.

### 06-11 — Sem procedimento para trocar a chave mestra
- **Severidade:** informativa · **Categoria:** spec ausente
- **Confiança:** provado por leitura
- **Onde:** `internal/store/masterkey.go`; mensagem em `internal/store/store.go` (`useKey`)
- **Spec/decisão:** D-0035; specs/003 "Segredos"
- **Situação:** novo
- **Problema:** se `master.key` estava legível por outros, o servidor manda trocar os segredos, mas não encontrei
  comando nem roteiro para trocar a própria chave. O caminho indireto é recriar o servidor a partir do grupo.
- **Sugestão:** documentar esse caminho. Um comando novo é contrato público: depende do usuário.

### 06-12 — Unidade systemd sem filtro de chamadas de sistema nem de famílias de endereço
- **Severidade:** informativa · **Categoria:** segurança
- **Confiança:** provado por leitura
- **Onde:** `deploy/systemd/udns-server.service`
- **Spec/decisão:** specs/003 "No host, com systemd" (requisitos atendidos)
- **Situação:** novo
- **Problema:** faltam `SystemCallFilter`, `RestrictAddressFamilies`, `RestrictNamespaces`, `MemoryDenyWriteExecute` e
  `ProtectKernelLogs`. São camadas extras; usuário próprio, capability única e disco restrito já estão corretos.
- **Sugestão:** acrescentar e testar em Linux.

## Verificado sem problemas
- Canal: TLS 1.3 obrigatório; prova ligada à sessão pelo material exportado e ao papel, o que barra repetição,
  reflexão e intermediário; comparação em tempo constante.
- Antes da prova: mensagem limitada a 4 KiB, prazo de 10 s, log limitado; nenhum dado é aceito.
- Troca do segredo: conexões feitas com segredo retirado são encerradas, também na corrida com a aceitação.
- Relógio no futuro: lote ou cópia com mais de 24 h à frente não é aplicado; o caso de anos está em `docs/storage.md`.
- Dados do par: identidade, sequência, versões, criações, tipos e tamanhos são conferidos antes da gravação. Quem tem o
  segredo pode mudar papéis de contas: risco aceito em D-0011.
- Cifra do banco: AES-256-GCM, chave derivada por HKDF, nonce aleatório; tipo e identificador autenticados, então um
  segredo copiado para outra linha não abre.
- Chave mestra: 0600, criação exclusiva com gravação durável, sem links simbólicos, conferida contra o banco.
- E-mail de conta: fica na parte cifrada e fora do histórico.
- Backup: cabeçalho autenticado, conferência completa antes de gravar, limite de descompressão eficaz contra bomba,
  recusa de links e de arquivos especiais, 0600 em pasta 0700. O arquivo não contém caminhos.
- S3: assinatura V4, sem seguir redirecionamento, TLS 1.2 ou superior, nomes conferidos antes de apagar. Com `http://`,
  a chave secreta não trafega e o conteúdo já vai cifrado.
- Logs: JSON com campos ocultados pelo nome, arquivos 0600 abertos sem seguir links, limites de tamanho e idade.
- Configuração: segredos nunca aparecem em mensagens; aviso para arquivo legível por outros.
- Imagem: `scratch`, usuário 10001, bases por digest, `npm ci --ignore-scripts`, sem segredos em camadas.
- Release: compila de cópia limpa do commit, sem cache compartilhado, e compara o binário da imagem com o da release.
- `govulncheck`: nenhuma vulnerabilidade. `npm audit`: 0.
- `gitleaks` em 543 commits: 0 com as regras do projeto. Com as regras padrão, 3 alertas em testes de
  `internal/config` (commit 8e4fa18), que são as chaves fictícias já listadas em `scripts/gitleaks.toml`. Nenhum
  banco, chave ou `.env.local` foi versionado.
- IPs e e-mails versionados: exemplos, OIDs, resolvedores públicos e autores de dependências.

## Não verificado
- Encerramento por falta de memória em contêiner de 256 MB: Docker estava proibido nesta análise.
- Conteúdo da imagem publicada no Docker Hub e das releases no GitHub: sem acesso externo.
- Vulnerabilidades do Traefik 3.3.5 e das imagens base.
- Unidade systemd em execução e `systemd-analyze security`: exige Linux.
- Ocupação das 64 vagas de handshake a partir de 8 redes reais.
- Falta de assinatura das versões: pendência P-02, já adiada pelo usuário.
- `scripts/check-*.sh` e os ganchos do Git: lidos só em parte.

## Fora do escopo
- specs/002 ainda descreve o repositório remoto como privado; D-0049 já registra que ele é público.
