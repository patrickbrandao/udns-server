---
id: "200"
status: em-andamento
responsavel: agy/dns-200
reservada-em: 2026-12-17
papel: dns
fase: F7
spec: specs/018-dot-e-doh.md
depende-de: []
arquivos:
  - internal/server/
---

# DNS sobre TLS (DoT RFC 7858) e suporte a transporte DoH em `internal/server/`

## Contexto

Frente `dns` da **Fase F7 — DoT e DoH (`0.3.0`)** conforme `specs/018-dot-e-doh.md` e `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md` ("Contratos da F7").

## O que fazer

1. **Novos transportes em `internal/server/`:**
   - Adicionar `TransportDoT` (`"dot"`) e `TransportDoH` (`"doh"`) ao enum `Transport` (`internal/server/metrics.go` / `respond.go`), garantindo que `String()` retorne `"dot"` e `"doh"`, que as métricas `udns_dns_queries_total` / duração / rate-limit contabilizem ambos os transportes corretamente, e que `QueryLogEvent` e `DebugEvent` registrem `"dot"` e `"doh"` (`specs/018:31`).
2. **Escuta DNS sobre TLS (`DoT`, RFC 7858 — `specs/018:12,18-22,36`):**
   - Estender `Listener` / `ListenOptions` (ou criar `DoTListener` reaproveitando `conn`, `connTable`, `tcpWorkers` e `tcp.go` — note `tcp.go:55: stream net.Conn // what carries the messages: it is tcp, until there is TLS over it (specs/018)`!):
     - Aceitar conexões TCP na porta configurada (`dot.listen`), envolvendo cada conexão com `tls.Server(tcpConn, tlsCfg)` onde `tlsCfg` exige **`MinVersion: tls.VersionTLS12`**, `NextProtos: []string{"dot"}` e **`GetCertificate`** dinâmico!
     - **Critério de aceite crítico (`specs/018:36`):** trocar o certificado retornado por `GetCertificate` **NÃO derruba conexões DoT em andamento**, e novas conexões passam imediatamente a apresentar o novo certificado!
     - **Mesmos limites do TCP (`specs/018:22`):** total de conexões, conexões por IP, teto de 8 MB de buffers, 16 consultas pendentes por conexão (pipelining RFC 7858 §6.2.1), timeouts de handshake TLS (`HandshakeContext`) e de leitura/ociosidade, e limite por origem!
     - **Respostas idênticas ao TCP (`specs/018:18`):** até 65535 bytes, DNSSEC, EDNS(0), TSIG, `REFUSED` para zonas não hospedadas, zero biblioteca DNS externa (`D-0024`).
     - Se `TLS` falhar no handshake (ex.: TLS 1.0/1.1 ou cliente falando texto puro), encerrar a conexão limpo sem travar o acceptor nem vazar descritores/buffers.
3. **Ponto de entrada para DNS sobre HTTPS (`DoH`, RFC 8484) no `Responder`:**
   - Expor método limpo no `Responder` (ex.: `func (r *Responder) RespondDoH(ctx context.Context, source netip.Addr, port uint16, query []byte) (reply []byte, ok bool)`):
     - Usa o mesmo motor de resposta de TCP (respostas até `dns.MaxMessageLen`, DNSSEC, EDNS(0), `REFUSED` para zonas não hospedadas), aplica o **limite por origem** (`specs/018:22`), registra métricas com `TransportDoH`, e emite `QueryLogEvent` / `DebugEvent` com `Transport: TransportDoH`!
     - Se o limite por origem retiver a consulta, sinaliza claramente para a camada HTTP responder adequadamente (ou `SERVFAIL`/429 — retornar um código/status claro `limited bool` para o handler DoH em `api` decidir `429 Too Many Requests` ou wire response).
4. **Estabilizar `TestSignedApart` (`internal/server/signer_test.go:372`):**
   - Aproveitar o toque em `internal/server/` para inspecionar e corrigir a rara corrida de log em `TestSignedApart` (`signer_test.go:372: log: []`) vista no estágio `image-test` sem `-race` (aguardar a escrita no log ou drenar o logger antes de checar!).
5. **Testes completos em `internal/server/`:**
   - Conexão DoT real (TLS 1.2 e TLS 1.3), pipelining de várias consultas numa conexão DoT, recusa de TLS 1.1 / texto puro, **troca dinâmica de certificado em `GetCertificate` sem derrubar conexão DoT aberta** (consulta antes e depois da troca na mesma conexão + nova conexão vendo o novo certificado!), limites de conexão DoT e rate-limit, `RespondDoH` com consultas válidas/DNSSEC/REFUSED/malformadas/rate-limit, `QueryLogEvent` e `DebugEvent` com `"dot"` e `"doh"`, e cobertura de `internal/server >= 90%` em Linux `-race`!

## Critérios de aceite

- [ ] DoT (RFC 7858) atende consultas reais com TLS 1.2+, pipelining, limites do TCP, e troca de certificado sem derrubar conexões ativas (`specs/018:36`).
- [ ] `RespondDoH` exposto para a camada HTTP com rate-limit por origem, métricas e logs com transporte `"doh"`.
- [ ] `TestSignedApart` estabilizado (passa 30/30 sem `-race` e com `-race`).
- [ ] Cobertura `internal/server >= 90%` em Linux `-race`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
