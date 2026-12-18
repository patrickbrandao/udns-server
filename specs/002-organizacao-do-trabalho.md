# 002 — Organização do trabalho

Status: aprovada
Depende de: 000, 001

## Contexto

Um mantenedor trabalha com vários agentes em paralelo. Estas regras evitam conflito entre eles e preservam as
decisões tomadas.

## Papéis e propriedade

| Papel | Responsabilidade | Pastas que pode alterar |
|---|---|---|
| `dns` | protocolo, respostas, DNSSEC, DNS UPDATE | `internal/dns`, `internal/dnssec`, `internal/server` |
| `dados` | banco, versões, sincronização, logs, backup, leitor GeoIP MMDB | `internal/store`, `internal/sync`, `internal/log`, `internal/backup`, `internal/geoip` |
| `api` | API, acesso, MCP, configuração, métricas, certificado, CLI, empacotamento | `internal/api`, `internal/auth`, `internal/mcp`, `internal/config`, `internal/metrics`, `internal/cert`, `cmd/`, `deploy/`, `Dockerfile`, `openapi.yaml` |
| `web` | interface web | `web/` |
| `revisor` | testes de ponta a ponta, comparação, carga, revisão e verificação local | `test/`, `scripts/`, `.githooks/`, `Makefile`, `.golangci.yml` |

- Testes de unidade ficam junto do código e pertencem ao papel dono da pasta.
- Cada papel escreve em `docs/` as páginas da própria área.
- O revisor não altera código do produto: abre uma tarefa para o papel responsável. Ele pode acrescentar entradas de
  fuzzing em `internal/**/testdata/fuzz/` (D-0053).
- **Arquivos comuns** (`go.mod`, `go.sum`, migrações, `openapi.yaml`, `Dockerfile`, `.env`, `.gitignore`,
  `.editorconfig`, `README.md`, `CHANGELOG.md`, `AGENTS.md`): só um agente por vez, e só quando a tarefa os lista em `arquivos`.
- **Exceção (D-0053):** `CHANGELOG.md` e o índice `docs/README.md` só recebem acréscimos. Toda tarefa pode acrescentar
  a própria linha; um conflito no rebase é resolvido mantendo as duas.

### Quem altera specs, contratos e migrações

| O quê | Quem |
|---|---|
| Detalhe técnico de uma spec | o agente da tarefa, no mesmo commit do código |
| Requisito, meta, contrato público, segurança, retenção, escopo | só com aprovação do usuário |
| `specs/decisions/` | só com aprovação do usuário |
| Migrações do banco | papel `dados` |

**É detalhe técnico:** nome interno, mensagem, exemplo, esclarecimento e correção de texto.
**Não é:** qualquer item da segunda linha da tabela. Contrato público inclui API, configuração, CLI e protocolo
de sincronização. Na dúvida, não é detalhe.

## Fila de tarefas

As tarefas ficam em `tasks/nnn-titulo.md`, no formato de [TEMPLATE](../tasks/TEMPLATE.md), e são versionadas.

Protocolo de reserva:

1. Atualize o branch principal (`git pull --rebase`).
2. Marque a tarefa como `em-andamento`, preencha `responsavel` e `reservada-em`, faça commit
   (`chore(tasks): claim task 012`) e envie ao branch principal.
3. Se o envio for rejeitado, atualize de novo. Se a tarefa já estiver reservada, escolha outra.
4. Só então crie a worktree da tarefa, a partir do principal atualizado.
5. Ao concluir, remova o arquivo da tarefa no mesmo commit da entrega. Ao desistir, devolva-a para `aberta` pelo
   mesmo protocolo.

O remoto é `github.com/patrickbrandao/udns-server`, privado (D-0049). Na sessão autônoma (D-0048), a sessão
principal faz a reserva, na pasta principal, e só então despacha o sub-agente, que trabalha em worktree própria e
envia a entrega com `git push origin $(git rev-parse HEAD):main`. O envio é pelo hash: por HTTPS, o Git resolve o
nome `HEAD` de novo depois do gancho, e um commit gravado nesse meio-tempo iria sem verificação.

No Codex, a implementação pode usar o GPT-6.2 Astra no lugar do Opus, com esforço alto. A revisão independente
pode usar o GPT-6.3 Astra no lugar do Fable, com esforço médio. Os papéis são os mesmos da
[D-0048](decisions/0048-coordenacao-modelos-e-revisao.md).

No Antigravity, a implementação pode usar o Gemini 4 Neon (`gemini-4-neon`) no lugar do Opus, com esforço alto. A
revisão independente pode usar o Gemini 4 Carbon (`gemini-4-carbon`) no lugar do Fable, com esforço médio. Os papéis
são os mesmos da [D-0048](decisions/0048-coordenacao-modelos-e-revisao.md).

Arquivos de controle da sessão autônoma, mantidos pela sessão principal:

- `tasks/ESTADO.md`: fase atual, tarefas em andamento, pendências e resultado da última auditoria;
- `tasks/PENDENCIAS.md`: só o que depende do usuário, com o que falta e o que foi tentado.

Regras:

- Só pegue tarefa `aberta`, do seu papel e com todas as dependências concluídas. Uma dependência está concluída
  quando o arquivo dela não existe mais em `tasks/`.
- Altere apenas os arquivos listados em `arquivos` e as pastas do seu papel.
- Problema encontrado em inspeção vira tarefa nova.
- As tarefas de uma fase são criadas quando a anterior termina.

## Git

- As mudanças vão direto ao branch principal (`main`), sem PR.
- Cada tarefa é feita em worktree própria.
- Antes de enviar: atualize a partir do principal, rode `make check` inteiro e só envie se passar.
- Commits em inglês, no padrão Conventional Commits, com o número da tarefa: `feat(dns): parse SVCB records (task 012)`.
- Nunca reescreva o histórico do branch principal.

Depois do envio, o revisor analisa a entrega contra a spec. Um problema vira tarefa. Se o principal quebrar, a
entrega é revertida primeiro e corrigida depois. Quem implementa nunca revisa a própria entrega (D-0048).

Nunca use `--force` no `main`. Nunca envie segredos, bancos, chaves nem `tmp/`.

Cada fase concluída gera uma tag e uma release, conforme D-0050.

## Verificação

`make check` é o único comando necessário antes de enviar. Ele reúne:

| Etapa | Ferramentas |
|---|---|
| Formatação e lint em Go | gofmt, `go mod tidy -diff`, arquivos Go que nenhum alvo Linux verificado compila, golangci-lint para a máquina e para Linux amd64 e arm64 |
| Formatação, lint e tipos na interface | Prettier, ESLint, tsc |
| Testes | testes de unidade e integração, com detector de corrida e cobertura mínima, na máquina e em Linux (contêiner Docker); estágio de testes da imagem Docker; limite de tamanho do primeiro acesso à interface |
| Segurança | govulncheck, npm audit, busca de segredos (gitleaks) |
| Compilação | todos os pacotes e testes para Linux amd64 e arm64; binários Linux amd64 e arm64 |

`make check-full` acrescenta pacotes importados com vulnerabilidade conhecida (D-0053), teste da interface em
navegador, comparação com outros servidores DNS, fuzzing longo, carga e falhas de rede. O revisor o executa ao fim de
cada fase e antes de cada versão.

O gancho em `.githooks/pre-push` executa `make check` sobre cada commit enviado, em cópia limpa do commit.

### Cobertura mínima

| Pacotes | Mínimo |
|---|---|
| `internal/dns`, `internal/dnssec`, `internal/server`, `internal/store`, `internal/sync`, `internal/auth` | 90% |
| Demais, incluindo `web/` | 70% |

A cobertura dos pacotes Go é medida em Linux, onde o produto roda (D-0027). Nenhum pacote escapa do mínimo, porque um
arquivo Go que nenhum alvo Linux compila reprova na verificação (D-0053).

## Definition of Done

Uma tarefa está concluída quando:

- o código está implementado e os critérios da tarefa, atendidos;
- `make check` passa, com a cobertura mínima;
- a spec e os contratos estão atualizados, se mudaram;
- a página em `docs/` está atualizada, quando há mudança visível ao usuário;
- o `CHANGELOG.md` tem uma linha, quando há mudança visível ao usuário;
- nenhum segredo nem arquivo do `.gitignore` foi versionado;
- todo dado novo tem linha em [004](004-dados-e-retencao.md);
- se algum contêiner mudou, as verificações de [003](003-infraestrutura-e-operacao.md) passam;
- o arquivo da tarefa foi removido.

## Escalonamento

**Sessão autônoma (D-0047):** enquanto ela durar, o agente não para. O sub-agente relata o caso à sessão principal,
que decide conforme D-0047: decisão provisória, item em `tasks/PENDENCIAS.md` ou tarefa de prioridade máxima.

Fora da sessão autônoma, o agente para e pergunta ao usuário em caso de:

- conflito entre a tarefa e uma spec, ou entre specs;
- impedimento real em uma decisão travada: relata o fato, a decisão e o impacto, sem propor substituta;
- ação irreversível ou fora do repositório, como publicar versão ou criar repositório remoto;
- mudança de contrato público;
- dependência externa fora da lista de D-0024;
- falha de segurança.

## Critérios de aceite

- [ ] Todo arquivo do repositório tem um papel dono ou está na lista de arquivos comuns.
- [ ] `make check` roda do início ao fim em uma máquina com Go, Node.js e Docker.

## Decisões relacionadas

D-0001, D-0032, D-0033, D-0040, D-0041, D-0042, D-0047, D-0048, D-0049, D-0050, D-0052
