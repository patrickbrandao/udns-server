# 018 — DNS sobre TLS, HTTPS e QUIC

Status: aprovada
Depende de: 003, 005

## Contexto

Consultas criptografadas: DoT e DoH (HTTP/1.1 e HTTP/2) entregues na fase F7; DoH sobre HTTP/3 e DoQ (DNS sobre QUIC) incorporados na fase F14 (`D-0061`), servindo também de base de transporte para XoT e XoQ na fase F15 ([019](019-transferencias-secundarias-e-catalogo.md)).

## Requisitos

- RF-01: DNS sobre TLS conforme a RFC 7858, na porta 853 TCP (`2853` no contêiner).
- RF-02: DNS sobre HTTPS conforme a RFC 8484, em `/dns-query`, com GET e POST, sobre HTTP/1.1, HTTP/2 (F7) e **HTTP/3 (RFC 9114, F14)**.
- RF-03: DNS sobre QUIC conforme a **RFC 9250**, na porta 853 UDP (`2853` no contêiner), ALPN `doq` (F14).
- RF-04: usar o mesmo certificado do servidor definido em [003](003-infraestrutura-e-operacao.md) com recarga a quente sem derrubar sessões ativas.

## Comportamento

- As respostas são iguais às de UDP e TCP, inclusive REFUSED para zonas não hospedadas.
- TLS 1.2 ou mais novo para DoT e DoH H1/H2; **TLS 1.3** obrigatório para DoQ e DoH sobre HTTP/3 (requisito do QUIC, RFC 9001).
- DoT e DoQ são sempre diretos, sem proxy reverso e sem PROXY Protocol (`D-0056`). DoH segue os modos da parte HTTP, inclusive atrás de proxy reverso (Traefik/Nginx/Caddy) ou direto com HTTP/3 nativo.
- Atrás de proxy confiável, as views usam o IP informado por ele.
- Os limites de conexão do TCP valem para DoT; o limite por origem vale para todos os transportes criptografados.
- **EDNS(0) Padding (F16, RFC 7830 / RFC 8467, código 12, `D-0063`):** quando uma consulta recebida por **DoT, DoH ou DoQ** incluir a opção EDNS(0) `PADDING`, a resposta é preenchida com zeros até o próximo múltiplo de **468 bytes**, mitigando análise de tráfego por tamanho de pacote.
- **DoH sobre HTTP/3 (F14, `D-0061`):**
  - Quando `doh.http3` estiver ativo e o servidor terminar HTTPS diretamente, escuta QUIC em UDP na mesma porta de `https.listen` (padrão `443` / `2443`), anuncia cabeçalho `Alt-Svc: h3=":<porta>"; ma=86400` nas respostas H1/H2 e serve `/dns-query` sobre HTTP/3 via `github.com/quic-go/quic-go`.
- **DoQ (F14, RFC 9250, `D-0061`):**
  - Escuta em `doq.listen` (padrão `:853` no host / `:2853` no contêiner, UDP), ALPN `doq`, via `github.com/quic-go/quic-go`.
  - Cada consulta usa um stream bidirecional próprio com framing de 2 bytes de comprimento (RFC 9250 §4.2); o cliente fecha o lado de escrita (`FIN`) após a mensagem e o servidor devolve a resposta e fecha o stream.
  - Mensagens com `Message ID` diferente de zero são toleradas/respondidas com o mesmo ID, mantendo conformidade com a RFC 9250 §4.2.1.
  - Limites padrão: `IdleTimeout = 60s`, máximo de `100` streams bidirecionais simultâneos por conexão e limite total/por origem equivalente ao de DoT/TCP. Códigos de encerramento: `DOQ_NO_ERROR (0x0)`, `DOQ_INTERNAL_ERROR (0x1)`, `DOQ_PROTOCOL_ERROR (0x2)`.
  - Na F15 ([019](019-transferencias-secundarias-e-catalogo.md)), a porta 853 TCP (ALPN `dot`) atende também **XoT (RFC 9103)** e a porta 853 UDP (ALPN `doq`) atende também **XoQ (RFC 9250)** quando autorizados pela ACL da zona.

## Interfaces e contratos

- Chaves de configuração: `dot.listen` (`UDNS_DOT_LISTEN`), `doh.enabled` (`UDNS_DOH_ENABLED`), `doh.http3` (`UDNS_DOH_HTTP3`, F14) e `doq.listen` (`UDNS_DOQ_LISTEN`, F14) — ver [016](016-configuracao-e-cli.md).

## Dados

O registro de consultas e as métricas distinguem o transporte usado (`dot`, `doh`, `doh-h3`, `doq`, além de `xot` e `xoq` em transferências na F15).

## Critérios de aceite

- [ ] Dois clientes independentes consultam por DoT e por DoH (H1/H2), com GET e POST.
- [ ] (F14) Clientes independentes consultam por DoQ (ALPN `doq`, RFC 9250) e por DoH sobre HTTP/3 (RFC 8484 + RFC 9114).
- [ ] Trocar o certificado não derruba conexões em andamento em DoT, DoH ou DoQ.
- [ ] Limites de streams e idle timeout protegem o servidor contra abuso em DoQ e HTTP/3.

## Fora de escopo

- PROXY Protocol sobre DoT ou DoQ.
- 0-RTT QUIC para operações com efeito colateral (ex.: `DNS UPDATE` via DoQ/DoH-H3).

## Decisões relacionadas

D-0003, D-0004, D-0024, D-0028, D-0029, D-0056, D-0061, D-0062, D-0063
