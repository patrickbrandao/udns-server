---
id: "032"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [.dockerignore, .gitignore, deploy/dev/, docs/docker.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 026

Achados da revisão do commit `bbe620c`, de severidade baixa. Os quatro itens da tarefa 026 estão atendidos, o
critério de Docker da fase F0 continua provado e não resta falha de segurança aberta.

## O que fazer

1. Os padrões de segredo do `.gitignore` e do `.dockerignore` só casam em minúsculas: `ID_RSA`, `x.CRT`, `X.PEM`,
   `X.KEY`, `.NETRC`, `Credentials.JSON`, `HTPASSWD` e `x.Token` chegam ao estágio `source` do build. No Git, o
   macOS os ignora (`core.ignorecase=true`), mas o Linux não (`git -c core.ignorecase=false check-ignore`). Os dois
   arquivos passam a cobrir os mesmos nomes sem diferença de caixa, nos dois sistemas.
2. Nomes de segredo que ainda passam nos dois arquivos: `*.ppk`, `*.pk8`, `*.pkcs12`, `*.jceks`, `*.ovpn`,
   `kubeconfig`, `.dockercfg`, `service-account.json`, `secrets.yaml`, `secrets.yml`, `credentials.yaml`,
   `credentials.yml`, e cópias de chave com sufixo (`id_rsa.old`, `x.key.bak`, `x.pem.old`). Acrescentar. Ficam de
   fora, por serem públicos ou legítimos: `*.pub`, `*.csr`, `*.asc`, `*.gpg`.
3. O `.dockerignore` é mais rígido que o `.gitignore` em `.env` de subpasta e em `*.sqlite`: igualar pelo mais
   rígido.
4. Os textos do Compose (linhas 27-34), de `docs/docker.md` (linhas 36-38) e de `deploy/dev/README.md` (linhas
   87-89) não dizem que o limite `msgqueue: 0` sozinho já nega a criação de filas e que o tmpfs somente leitura é a
   camada extra que deixa a montagem `ro`. Ajustar o texto.
5. IPC System V: como 10001, `shmget`, `msgget` e `semget` funcionam no namespace privado. A memória compartilhada
   conta no limite do contêiner (o processo é morto aos 240 MiB). Não foi medido se a memória das filas de mensagens
   (32000 filas de 16 KiB, cerca de 512 MB no pior caso) conta no limite. Fechar pelos parâmetros do namespace de IPC
   (`sysctls` `kernel.shmmax`, `kernel.shmall`, `kernel.shmmni`, `kernel.msgmni`, `kernel.msgmnb`, `kernel.sem` no
   mínimo que o Docker aceitar), no Compose e no exemplo de `docker run`, e provar por execução, como 10001, que
   `shmget`, `msgget` e `semget` passam a ser negados e que o servidor continua `healthy`. Se o Docker recusar os
   parâmetros com `ipc: none`, não afrouxar nada: medir se as filas contam no limite de memória, documentar o fato em
   `docs/docker.md` e relatar cada tentativa.

## Critérios de aceite

- [ ] Com as iscas dos itens 1 e 2 presentes, em maiúsculas e minúsculas, nenhuma chega ao estágio `source`, e
      `git -c core.ignorecase=false check-ignore` ignora todas; `git ls-files -ci --exclude-standard` sai vazio; todos
      os arquivos versionados continuam chegando ao build.
- [ ] O grupo sobe com os três servidores `healthy`; o exemplo de `docker run` funciona copiado.
- [ ] Definition of Done (specs/002) atendida.
