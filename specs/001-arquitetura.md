# 001 — Arquitetura

Status: aprovada
Depende de: 000

## Contexto

Um único processo reúne DNS, sincronização, API, interface web e MCP. Não há serviço auxiliar: cada servidor tem o
próprio banco e a própria cópia de tudo.

## Requisitos

- RF-01: o processo roda sozinho, sem banco, cache ou mensageria externos.
- RF-02: uma falha na API, na web ou na sincronização não interrompe as respostas DNS.
- RF-03: as respostas DNS saem da memória; nenhuma consulta DNS acessa o banco.
- RNF-01: binário estático, compilado com `CGO_ENABLED=0`, para Linux amd64 e arm64.

## Comportamento

### Componentes

| Pacote | Responsabilidade | Spec |
|---|---|---|
| `cmd/udns-server` | início, encerramento e CLI | [016](016-configuracao-e-cli.md) |
| `internal/dns` | formato das mensagens, tipos de registro, EDNS(0), TSIG | [005](005-protocolo-dns.md) |
| `internal/server` | escuta UDP, TCP, DoT (RFC 7858), DoQ/XoQ (RFC 9250) e XoT (RFC 9103), resposta às consultas (inclusive DoH H1/H2/H3, views e ECS), limite de respostas, DNS UPDATE, Update Forwarding, AXFR/IXFR e NOTIFY | [005](005-protocolo-dns.md), [013](013-acme-e-dns-update.md), [017](017-views-e-geoip.md), [018](018-dot-e-doh.md), [019](019-transferencias-secundarias-e-catalogo.md) |
| `internal/dnssec` | chaves (RSA, ECDSA, Ed25519, Ed448), assinaturas, rollover CSK, NSEC e NSEC3 | [006](006-dnssec.md) |
| `internal/store` | banco, versões, lotes, histórico (e diffs IXFR), zonas secundárias locais e cópia das zonas em memória | [007](007-armazenamento.md), [019](019-transferencias-secundarias-e-catalogo.md) |
| `internal/sync` | conexão entre servidores e conciliação | [008](008-sincronizacao.md) |
| `internal/api` | rotas HTTP, HTTPS e entrega da interface web | [009](009-api-http.md) |
| `internal/auth` | contas, senhas, sessões, tokens e permissões | [010](010-contas-e-acesso.md) |
| `internal/mcp` | servidor MCP sobre a mesma camada da API | [012](012-mcp.md) |
| `internal/config` | leitura e validação da configuração | [016](016-configuracao-e-cli.md) |
| `internal/log` | fila, destinos e rotação dos logs | [014](014-logs-e-metricas.md) |
| `internal/metrics` | métricas e verificação de saúde | [014](014-logs-e-metricas.md) |
| `internal/backup` | geração, envio e restauração de backups | [015](015-backup.md) |
| `internal/cert` | certificado do servidor, por arquivo ou ACME | [003](003-infraestrutura-e-operacao.md) |
| `internal/geoip` | leitor MaxMind DB v2 puro Go e recarga ao vivo para views por país | [017](017-views-e-geoip.md) |
| `web/` | interface em React e TypeScript | [011](011-interface-web.md) |

### Caminho de uma edição

1. API, MCP ou DNS UPDATE autentica e confere a permissão.
2. `store` valida o lote, atribui a versão e grava tudo em uma transação.
3. `store` troca a cópia em memória da zona; `dnssec` refaz só as assinaturas afetadas, antes da troca.
4. `sync` envia o lote aos outros servidores, que repetem os passos 2 e 3 com a mesma versão.

### Falhas

| Falha | Comportamento |
|---|---|
| Outro servidor fora do ar | segue ativo e envia o que faltou quando ele voltar |
| Todos os outros fora do ar | segue respondendo e aceitando edições, com sinal de isolado |
| Banco sem espaço ou com erro de escrita | recusa edições, segue respondendo da memória e sinaliza erro |
| Destino de log indisponível | descarta e conta; o DNS não espera |
| S3 ou ACME indisponível | tenta de novo depois e sinaliza; o DNS não é afetado |

### Stack

| Parte | Escolha |
|---|---|
| Servidor | Go, versão estável mais recente no início da F0, fixada em `go.mod` |
| Banco | SQLite, com `modernc.org/sqlite` |
| Interface | React e TypeScript; Node.js LTS só na compilação |
| Configuração | YAML e variáveis de ambiente |
| Protocolo DNS | próprio (`D-0024`), com criptografia da biblioteca padrão e `github.com/cloudflare/circl` autorizado exclusivamente para Ed448 em `internal/dnssec` (`D-0059`) |
| Transporte QUIC / HTTP/3 | `github.com/quic-go/quic-go` autorizado exclusivamente como transporte para DoQ, XoQ e DoH sobre HTTP/3 (`D-0061`) |

## Interfaces e contratos

- API HTTP: contrato em `openapi.yaml` (OpenAPI 3.1), na raiz, criado na fase F2 junto com as primeiras rotas.
- Sincronização entre servidores: contrato em [008](008-sincronizacao.md).
- DNS: contratos são as RFCs listadas em [005](005-protocolo-dns.md).

Dependências permitidas entre pacotes: `dns` não importa nenhum outro pacote interno; `dnssec` importa só `dns`;
`store` importa `dns` e `dnssec`; os demais usam `store` pelas interfaces dele.

O teste de dependências confere essas regras nos arquivos e no grafo real de compilação para Linux. Para que nada
as contorne, o módulo não usa `replace`, `vendor/`, `go.work`, módulos aninhados, a diretiva `tool`, `//go:linkname`,
cgo nem arquivos de assembly ou objetos prontos. Uma biblioteca externa é autorizada pelo caminho exato do módulo
(D-0024, D-0053).

## Dados

Todos os dados persistentes pertencem a `internal/store`. Nenhum outro pacote acessa o banco diretamente.
Exceção: `test/crash`, programa só de teste e fora do binário, confere com SQL o banco deixado por um processo
interrompido (D-0053). Nenhum pacote fora de `test/` importa pacotes de `test/`.

## Critérios de aceite

- [ ] O binário inicia em uma máquina Linux limpa, sem instalar nada além dele.
- [ ] Um teste interrompe API e sincronização com erro forçado, e o DNS continua respondendo.
- [ ] Um teste confere as dependências permitidas entre pacotes.

## Fora de escopo

- Separar componentes em serviços.
- Banco externo.

## Decisões relacionadas

D-0010, D-0018, D-0023, D-0024, D-0025, D-0026, D-0043, D-0059, D-0061, D-0062
