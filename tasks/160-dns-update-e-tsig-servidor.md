---
id: "160"
status: em-andamento
responsavel: agy/dns-160
reservada-em: 2026-12-16
papel: dns
fase: F3
spec: specs/013-acme-e-dns-update.md
depende-de: []
arquivos:
  - internal/dns/update.go
  - internal/dns/update_test.go
  - internal/dns/message.go
  - internal/dns/builder.go
  - internal/dns/tsig.go
  - internal/dns/tsig_test.go
  - internal/server/respond.go
  - internal/server/respond_test.go
  - internal/server/update.go
  - internal/server/update_test.go
  - internal/server/listen.go
  - internal/server/tcp.go
  - internal/server/limit.go
  - internal/server/limit_test.go
  - docs/dns.md
---

# DNS UPDATE (RFC 2136/3007) e TSIG (RFC 8945) em consultas e atualizações

## O que fazer

Implementar DNS UPDATE com TSIG obrigatório (`specs/013-acme-e-dns-update.md`) e verificação/assinatura TSIG em consultas comuns (`QUERY`), observando integralmente as notas técnicas registradas em `tasks/ESTADO.md` ("Para a F3: DNS UPDATE com TSIG"):

1. **Pacote `internal/dns` (sem biblioteca DNS externa, D-0024):**
   - Leitura e validação de mensagens `OpcodeUpdate` (RFC 2136): seção Zone (1 registro `SOA`, classe `IN`), seção Prerequisite (regras exatas da RFC 2136 §2.4 e §3.2: `YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`, `FORMERR`, `NOTZONE`), seção Update (RFC 2136 §2.5 e §3.4: adicionar RR, excluir RRset, excluir todos RRsets de um nome, excluir RR específico, `FORMERR`/`NOTZONE`) e seção Additional (com TSIG).
   - `Builder.Reserve(ts.Len())` logo após `Reset`; se a resposta assinada não couber no limite, responder só pergunta + TSIG com `TC` (tratando com segurança nomes perto de 255 bytes em limite de 512 bytes).
2. **TSIG em consultas comuns (`QUERY`) e ordem estrita (`internal/server`):**
   - Ordem obrigatória: `Unpack` -> `VerifyTSIG` -> checagem de repetição -> `Records`.
   - Conferir e assinar também respostas de `QUERY` que chegam com TSIG (RFC 8945).
   - Proteção contra repetição (`Stamp()` / `Repeated()` -> `BADTIME` antes de `Reserve`): tabela atômica por chave com janela de 300 s e limite de resumos por instante; recusar timestamps anteriores ao início do servidor (após reinício) para impedir reenvio pós-restart; documentar em `docs/dns.md` o comportamento adotado para reenvios idênticos / fora de ordem / entre servidores e cobrir por testes.
   - Contabilizar o custo de verificação TSIG no limitador de taxa (`internal/server/limit.go`).
3. **Processamento de `OpcodeUpdate` em `internal/server`:**
   - Interface limpa para lookup de chave TSIG + checagem de permissão via `auth.Manager.Key` na vez de gravar (sem acoplar `internal/server` a `cmd/`, pronta para `cmd/udns-server` ligar na tarefa 163).
   - Execução assíncrona fora das goroutines de leitura TCP (fila/workers limitados, para que gravações em disco de DNS UPDATE nunca travem consultas TCP na mesma ou em outras conexões).
   - Tabela exata de `specs/013`:
     - Sem TSIG -> `REFUSED`
     - TSIG inválido -> `NOTAUTH` com o erro de TSIG
     - Zona não hospedada -> `NOTAUTH`
     - Fora do alcance da chave / conta perdeu permissão -> `REFUSED`
     - Chave restrita ACME (`acme_only`, `acme_name` opcional): permite **apenas** TXT cujo primeiro rótulo seja `_acme-challenge` na zona (e sob `acme_name`, se definido); qualquer outro nome ou tipo -> `REFUSED`
     - Alteração de `SOA` ou `NS` da raiz da zona -> `REFUSED`
     - Alteração de registros gerados por DNSSEC (`RRSIG`, `NSEC`, `NSEC3`, `DNSKEY`, `NSEC3PARAM`, `CDS`, `CDNSKEY`) -> `REFUSED`
     - Pré-requisito não atendido -> RCode exato da RFC 2136 (`YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`)
     - Aceito -> um único lote atômico (`store.Commit`, revalidando permissão na gravação), respondendo `NOERROR` assinado com TSIG somente depois de gravado e publicado em memória (ou `SERVFAIL` se gravação falhar/estiver parada ou em espera).
4. **Atualização de testes e docs:**
   - Atualizar `internal/server/respond_test.go` (onde `UPDATE` antes retornava `NOTIMP`, agora retorna `REFUSED` sem TSIG) e adicionar suíte abrangente em `internal/dns/update_test.go` e `internal/server/update_test.go` (UDP e TCP, pré-requisitos, ACME restriction, replay, clock skew, assinatura adulterada, conta desativada/sem papel, SOA/NS raiz, DNSSEC types, concorrência TCP sem bloqueio).
   - Documentar regras e limites de DNS UPDATE / TSIG em `docs/dns.md`.

## Critérios de aceite

- [ ] `OpcodeUpdate` funciona por UDP e TCP, sem bloquear consultas TCP concorrentes.
- [ ] Todos os casos da tabela de `specs/013` (sem TSIG, TSIG inválido, fora do alcance, zona não hospedada, pré-requisitos RFC 2136, SOA/NS raiz, tipos DNSSEC, aceito) cobertos e corretos.
- [ ] Chave TSIG restrita a ACME recusa qualquer nome ou tipo fora de `_acme-challenge` TXT (e fora de `acme_name` quando definido).
- [ ] Mensagens repetidas, com hora fora da tolerância de 300 s, anteriores ao início do processo ou com assinatura adulterada são recusadas.
- [ ] `QUERY` com TSIG é verificado e assinado conforme RFC 8945.
- [ ] `make check` passa por inteiro (`internal/dns >= 90%`, `internal/server >= 90%`) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
