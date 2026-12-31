# 003 — Infraestrutura e operação

Status: aprovada
Depende de: 001, 016

## Contexto

O servidor é instalado por terceiros, direto no host ou em Docker, com ou sem proxy reverso na parte HTTP.

## Requisitos

- RF-01: rodar no host com systemd, sem root.
- RF-02: rodar em contêiner com raiz somente leitura, sem root.
- RF-03: atender HTTP e HTTPS direto, em portas redirecionadas ou atrás de proxy reverso.
- RF-04: obter o certificado do próprio servidor por arquivo ou por ACME.
- RF-05: atualizar um servidor por vez sem parar o DNS do grupo.

## Comportamento

### Portas

| Serviço | No host | No contêiner | Protocolo |
|---|---|---|---|
| DNS | 53 | 2053 | UDP e TCP |
| HTTP | 80 | 2080 | TCP |
| HTTPS / DoH (HTTP/1.1, HTTP/2 e HTTP/3 na F14) | 443 | 2443 | TCP e UDP (UDP para HTTP/3) |
| Sincronização | 2054 | 2054 | TCP |
| Métricas e saúde | 2055, só em 127.0.0.1 | 2055, só em 127.0.0.1 | TCP |
| DNS sobre TLS / QUIC (F7: DoT; F14: DoQ; F15: XoT/XoQ) | 853 | 2853 | TCP (DoT/XoT) e UDP (DoQ/XoQ) |

Todas são configuráveis. No contêiner, o operador redireciona as portas do host, usa 2080 e 2443 diretamente, ou
usa a rede do host.

A porta de sincronização só deve aceitar conexões dos outros servidores; a documentação orienta a restringi-la no
firewall.

### Modos da parte HTTP

| Modo | Quem termina o HTTPS | IP do cliente |
|---|---|---|
| Direto | udns-server | o da conexão |
| Portas redirecionadas | udns-server | o da conexão, se o Docker o preservar |
| Atrás de proxy (ex.: Traefik) | proxy | `X-Forwarded-For`, só de proxy listado em `http.trusted_proxies` |

Regras do IP do cliente:

- Sem proxy listado, o cabeçalho é ignorado.
- Com proxy listado, vale o endereço mais à direita do cabeçalho que não seja de um proxy confiável.
- `X-Forwarded-Proto` segue a mesma regra de confiança.
- Login e requisição autenticada, por sessão ou token, em HTTP sem criptografia são recusados, exceto vindo da própria máquina ou de proxy confiável que informe HTTPS.

### No host, com systemd

- Binário em `/usr/local/bin/udns-server`; configuração em `/etc/udns/server/config.yaml`; dados em
  `/var/lib/udns/server/`.
- Usuário próprio `udns`, sem root, só com `CAP_NET_BIND_SERVICE`.
- Unidade de exemplo em `deploy/systemd/`, com reinício automático e acesso ao disco restrito à pasta de dados. Na F17 (`D-0064`), o processo envia `READY=1` via `NOTIFY_SOCKET` (`sd_notify` em Go puro, sem `libsystemd`) assim que os listeners DNS e a cópia inicial estão prontos, suportando `Type=notify`.
- Em ambientes anycast Linux (BGP/FRR/Keepalived), a F16 (`D-0063`) permite habilitar `IP_FREEBIND` nos sockets DNS para iniciar antes de o VIP estar presente na interface.

### Em contêiner

| Item | Valor |
|---|---|
| Imagem | `tmsoftbrasil/udns-server` (Docker Hub, `:<versão>` e `:latest`), amd64 e arm64 |
| CPU e memória | 1 CPU e 256 MB, sem swap |
| Processos e arquivos abertos | 256 processos; 4096 (soft) e 8192 (hard) arquivos |
| Raiz | somente leitura |
| `/run` e `/tmp` | tmpfs, com `noexec,nosuid,nodev` |
| Escrita | só em `/data/`, volume com configuração e dados |
| Usuário | 10001, sem root, `cap_drop: ALL`, `no-new-privileges` |
| IPC | nenhuma: sem `/dev/shm`, sem filas POSIX e sem IPC System V (D-0053) |
| Logs do Docker | driver `local`, 3 arquivos de 10 MB |
| Saúde | `udns-server healthcheck`, a cada 10 s, com limite de 5 s e 3 tentativas (D-0053) |

**Exceção registrada (D-0028):** em produção, o host publica 53, 80, 443 e 853, abaixo de 1024.

O `Dockerfile` usa estágios: dependências, compilação da interface, compilação do binário, testes e execução. As
imagens base têm versão fixada por digest. Com portas redirecionadas, o Docker pode esconder o IP de origem das
consultas DNS; quem usar views deve usar a rede do host.

### Arquivos Compose

- `docker-compose.yml`, na raiz, só inclui `deploy/dev/docker-compose.yml`.
- `deploy/dev/` sobe três servidores em um grupo, com portas publicadas só em 127.0.0.1.
  Durante a F2, ainda sem sincronização, as três instâncias de desenvolvimento iniciam com `sync.new_group`
  para que o teste de prontidão funcione sem uma cópia de outro servidor. Só a primeira cria o administrador.
  Na F3, retirar essa opção da segunda e da terceira ao ligar a primeira cópia e testar com volumes vazios.
- `deploy/examples/` traz exemplos de produção: direto, com Traefik e com rede do host.
- `.env`, na raiz, é versionado e traz só valores não secretos. Segredos usam `${VAR:?mensagem}`.

### Certificado do servidor

- **Arquivo:** caminhos de certificado e chave; recarregados quando mudam, sem reiniciar.
- **ACME:** emite para `server.name`, pelo desafio HTTP-01 ou TLS-ALPN-01, e renova quando faltar um terço da
  validade. Só ocorre depois que o operador aceita os termos do emissor na configuração.
- **Gerenciado pela interface (F20, [020](020-gestao-de-chaves-privadas.md), `D-0071`):** par certificado + chave privada instalado via Web, API ou MCP (ou gerado via CSR local), armazenado em `<data_dir>/tls/` com chave privada cifrada pela `master.key` (ou `0600` sem symlinks) e recarregado a quente em HTTPS, DoH, DoT, DoQ, XoT e XoQ.
- Se a renovação falhar, o certificado atual continua em uso, com sinal na tela, nas métricas e nos logs.
- **Certificados de domínios hospedados (F23, [025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`):** emissão automática via ACME (`dns-01`/`dns-account-01`/`dns-persist-01`) e upload manual para zonas e registros específicos, com chaves privadas identificadas (clássicas e PQC) e contas ACME compartilhadas sincronizadas via P2P `v5` e cifradas com `master.key`.

### Ambientes

| Ambiente | Para quê |
|---|---|
| Local | um servidor na máquina do desenvolvedor, em portas altas |
| Grupo de desenvolvimento | três servidores em Docker, para sincronização e falhas |
| Produção | instalação do operador |

### Segredos

| Segredo | Onde vive |
|---|---|
| Segredo do grupo, credencial inicial, chave do backup, credencial do S3 | configuração local (arquivo com permissão 0600 ou variável) |
| Chave mestra | arquivo `master.key`, na pasta de dados, com permissão 0600; gerado no primeiro início |
| Chaves DNSSEC, TSIG, chaves privadas identificadas (`KindManagedKeyVersion`) e contas ACME compartilhadas de zonas (`KindZoneCertAccount`, F23) | banco, cifradas com a chave mestra |
| Senhas e tokens | banco, só o resumo criptográfico |
| Chave de assinatura das versões | máquina do mantenedor, nunca no repositório |

Em desenvolvimento, os segredos vêm de `.env.local`, ignorado pelo Git. Na F17 (`D-0064`), buffers temporários em memória contendo material criptográfico (chaves privadas DNSSEC, segredos TSIG, `master.key` e `backup.key`) são zerados explicitamente (`clear()`) imediatamente após o uso.

### Versões e publicação completa

Toda versão produzida deve executar automaticamente o procedimento de **publicação completa** (D-0058):

1. `make check-full` passa (ou `make check` nos ciclos definidos pelo plano).
2. Teste de restauração de backup e teste de convivência com a versão anterior passam.
3. Enviar os commits para o branch `main` no GitHub (`git push origin main`).
4. Criar a tag `v<versão>`, gerar os binários Linux `amd64` e `arm64` com `SHA256SUMS` (assinados quando houver chave) e publicar a release no GitHub marcada como `latest`.
5. Publicar a imagem Docker multi-arch (`linux/amd64` e `linux/arm64`) no Docker Hub com as tags `tmsoftbrasil/udns-server:<versão>` e `tmsoftbrasil/udns-server:latest`.
6. Depois de concluídas as publicações no GitHub e no Docker Hub, aplicar a versão nos servidores de desenvolvimento (`vps604` baixando o binário da release com conferência de `SHA256SUMS` e `vps603` puxando a imagem do Docker Hub), um servidor por vez (rolling upgrade), validando saúde (`/readyz`), DNS/DNSSEC e sincronização entre nós.

Cada fase do plano gera uma versão (D-0050). A release no GitHub leva os binários Linux amd64 e arm64 e as somas
SHA-256. Enquanto o usuário não fornecer a chave de assinatura, as versões saem sem assinatura. As versões 0.0.x,
anteriores ao MVP, dispensam o teste de convivência com a versão anterior.

A partir da 0.1.0, cada versão é instalada e testada com domínio real (D-0051).

Para atualizar um grupo: um servidor por vez, esperando que ele volte a ficar sincronizado antes do próximo.

O que é publicado, binário ou imagem, é compilado sem nenhum cache compartilhado e só com as variáveis de ambiente que a
verificação aceita. A imagem leva o mesmo binário da release, com a mesma soma (D-0027). Módulos e toolchain só entram depois de
conferidos pelo `go.sum` ou pelo banco de somas do Go.

### Ameaças principais

| Ameaça | Resposta |
|---|---|
| Uso para amplificar ataques | limite de respostas, ANY mínimo, UDP de até 1232 bytes ([005](005-protocolo-dns.md)) |
| Mensagem malformada que derruba o processo | fuzzing contínuo e isolamento de falhas por consulta |
| Senha vazada ou adivinhada | limite de tentativas, 12 caracteres, HTTPS obrigatório ([010](010-contas-e-acesso.md)) |
| Segredo do grupo vazado | troca sem parada e restrição de rede ([008](008-sincronizacao.md)) |
| Cópia do banco ou do backup vazada | segredos cifrados e backup cifrado ([015](015-backup.md)) |
| Cabeçalho de IP forjado | só proxies listados são confiáveis |
| Dependência vulnerável | govulncheck e npm audit em `make check` |

## Arquivos fora do Git

Nunca são versionados: segredos locais (`.env.local`), chaves e certificados, bancos e dados locais, backups, logs,
perfis de diagnóstico, saídas de compilação e cobertura, dependências, arquivos de editor e configuração pessoal de
agentes. As pastas `tmp/` e `tasks/` também ficam fora; de `tasks/`, só os arquivos de controle da raiz são versionados
(D-0065). O `.env` da raiz é versionado.

## Dados

Retenção de logs, backups e perfis em [004](004-dados-e-retencao.md).

## Critérios de aceite

- [ ] Os três modos da parte HTTP têm teste automatizado, inclusive com cabeçalho forjado.
- [ ] O contêiner funciona com raiz somente leitura e sem root.
- [ ] `docker compose config` não aponta serviço sem limites de CPU, memória, processos e arquivos abertos.
- [ ] Nenhuma variável secreta tem valor no `.env` ou nos arquivos Compose.
- [ ] Um grupo de três servidores é atualizado um a um sem consulta DNS perdida no grupo.

## Fora de escopo

- Kubernetes, pacotes .deb e .rpm, FreeBSD.
- Integração contínua na plataforma, até o gatilho de D-0033.

## Decisões relacionadas

D-0027, D-0028, D-0029 (emendada por D-0074), D-0033, D-0034, D-0035, D-0043, D-0050, D-0051, D-0058, D-0061, D-0062, D-0063, D-0064, D-0071 (emendada por D-0074), D-0074
