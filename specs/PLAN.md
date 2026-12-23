# Plano do projeto

Status: aprovada. O usuário aprovou todas as specs em 2026-12-11 (D-0047).

As fases terminam por critério de saída, não por data (D-0046). As tarefas de cada fase são criadas em `tasks/` quando
a anterior termina.

| Fase | Entrega | Depende de | Versão (D-0050) |
|---|---|---|---|
| F0 | Fundação | — | 0.0.1 |
| F1 | Base: protocolo, banco e protótipo da interface | F0 | 0.0.2 |
| F2 | Servidor autoritativo com DNSSEC, API e telas | F1 | 0.0.3 |
| F3 | Sincronização, histórico e ACME | F2 | 0.0.4 |
| F4 | Operação: MCP, CLI, certificado, métricas e backup | F3 | 0.0.5 |
| F5 | MVP | F4 | 0.1.0 |
| F6 | Views por IP e por país | F5 | 0.2.0 |
| F7 | DNS sobre TLS e HTTPS | F5 | 0.3.0 |
| F8 | Protocolo estendido: todos os RRtypes RFC, DNAME, ZONEMD, EDE, shuffle e TSIG TC | F7 | 0.4.0 |
| F9 | Rede e operação: PROXY Protocol UDP/TCP, UDS, Firewall DNS e exportação NDJSON/CSV | F8 | 0.5.0 |
| F10 | Produtividade e importação universal (BIND + nuvem), metadados, expiry, clone e helpers | F9 | 0.6.0 |
| F11 | Automação e roteamento avançado: DNS UPDATE granular, DDNS HTTP, Weighted RR, Auto-PTR e Templates | F10 | 0.7.0 |

Ao fim de cada fase: `make check-full`, conferência do critério de saída, tag e release. A partir da 0.1.0, cada
versão passa pelo teste com domínio real (D-0051). Depois da F7 vem o ciclo de auditoria (D-0052).

## F0 — Fundação

- **Objetivo:** repositório com verificação local, configuração, logs e processo que inicia e encerra.
- **Specs:** 001, 002, 003, 014, 016.
- **Frentes:** a tarefa 001 vem primeiro. Depois, em paralelo: `revisor` (verificação local), `api` (configuração e
  depois processo e CLI), `dados` (logs) e `web` (esqueleto da interface). O grupo em Docker fecha a fase.
- **Critério de saída:** `make check` passa; três servidores sobem em Docker, leem a configuração, escrevem logs em
  dois destinos e encerram em até 10 segundos.

## F1 — Base

- **Objetivo:** as partes mais arriscadas provadas isoladamente.
- **Specs:** 005, 007, 011.
- **Frentes:**
  - `dns`: mensagens, tipos de registro, EDNS(0), TSIG, escuta UDP e TCP;
  - `dados`: banco, versões, lotes, exclusões e zonas em memória;
  - `web`: protótipo navegável das telas, com dados simulados;
  - `revisor`: ambiente de comparação com outros servidores DNS e fuzzing.
- **Critério de saída:** respostas equivalentes às dos servidores de comparação nas zonas de teste; lote gravado por
  inteiro ou nada, com o processo interrompido em pontos aleatórios.

## F2 — Servidor autoritativo

- **Objetivo:** um servidor completo, sozinho.
- **Specs:** 005, 006, 009, 010, 011.
- **Frentes:**
  - `dns`: respostas a partir do banco, DNSSEC, limite de respostas;
  - `dados`: validação de zonas, restauração e cifra dos segredos;
  - `api`: `openapi.yaml`, contas, permissões, tokens e rotas;
  - `web`: telas de zonas, registros, DNSSEC e contas, depois do contrato da API.
- **Critério de saída:** validadores independentes aprovam as zonas assinadas; a matriz de papéis passa inteira; metas
  de desempenho atingidas em um servidor.

## F3 — Sincronização

- **Objetivo:** grupo de servidores independentes.
- **Specs:** 008, 011, 013.
- **Frentes:**
  - `dados`: conexão, conciliação, conflitos, troca do segredo e cópia completa;
  - `dns`: DNS UPDATE;
  - `api`: tokens restritos, rotas de histórico e servidores;
  - `web`: histórico, servidores e avisos;
  - `revisor`: falhas de rede simuladas e análise de segurança do canal (gatilho de D-0012).
- **Critério de saída:** servidores convergem após separações e quedas aleatórias; propagação em até 1 segundo em 99%
  das alterações; dois clientes ACME obtêm certificado em emissor de teste.

## F4 — Operação

- **Objetivo:** instalar, acompanhar e recuperar.
- **Specs:** 003, 004, 012, 014, 015, 016.
- **Frentes:**
  - `api`: MCP, CLI completa, certificado por ACME e métricas;
  - `dados`: backup local e S3, restauração e limpeza por prazo;
  - `web`: logs, auditoria e modo debug.
- **Critério de saída:** restauração completa testada; matriz de papéis passa no MCP; cada prazo de retenção tem teste.

## F5 — MVP 0.1.0

- **Objetivo:** provar as metas e publicar.
- **Specs:** todas, exceto 017 e 018.
- **Frentes:**
  - `revisor`: carga, fuzzing longo e falhas de rede;
  - `api`: unidade systemd, imagem final e exemplos de instalação;
  - todos: correções e documentação de uso da própria área.
- **Critério de saída:** todos os testes automatizados passam com 5 servidores, 500 zonas, 50 mil registros e 10 mil
  consultas/s por servidor (D-0007).
- **Antes de publicar:** avaliar o gatilho de D-0033, integração contínua na plataforma. Na sessão autônoma, o
  gatilho fica registrado em `tasks/PENDENCIAS.md`, para o usuário.

## F6 — Views

- **Objetivo:** respostas conforme IP e país de origem.
- **Specs:** 017.
- **Frentes:** `dns` e `dados`; `api` e `web` depois do contrato.
- **Critério de saída:** cada view responde e valida com DNSSEC dentro das metas.

## F7 — DNS criptografado

- **Objetivo:** DoT e DoH.
- **Specs:** 018.
- **Frentes:** `dns` (DoT) e `api` (DoH). Pode correr em paralelo com a F6.
- **Critério de saída:** clientes independentes consultam pelos dois transportes.

## F8 — Protocolo estendido e cobertura total de RRtypes RFC

- **Objetivo:** suportar todos os tipos de registro de RFCs ativas (texto, binário e `TYPEnnn` RFC 3597 editável), `DNAME` (RFC 6672), `ZONEMD` (RFC 8976), `EDE` (RFC 8914), shuffle aleatório de `A`/`AAAA`/`NS` e truncamento TSIG (RFC 8945 §5.3).
- **Specs:** 005, 006, 007, 009, D-0054.
- **Frentes:** `dns` (parsers/serializers de todos os RRtypes ativos, DNAME, ZONEMD, EDE, shuffle, TSIG TC), `dnssec` (assinatura de DNAME e ZONEMD), `dados`/`api` (aceitar todos os tipos não-obsoletos e `TYPEnnn`).
- **Critério de saída:** todos os RRtypes RFC ativos passam round-trip texto/binário; DNAME sintetiza CNAME e trata `YXDOMAIN`; ZONEMD gera digest SHA-384/SHA-512 válido; EDE emitido em erros; TSIG truncado conforme RFC 8945 §5.3; `make check` passa.

## F9 — Rede, borda e observabilidade

- **Objetivo:** PROXY Protocol v1/v2 (UDP/TCP), Unix Domain Sockets (HTTP/API/DoH), Firewall DNS local (`dns.firewall` com `DropSilently` e recarga `SIGHUP`) e exportação NDJSON/CSV de query logs.
- **Specs:** 003, 005, 009, 014, 016, 018, D-0056.
- **Frentes:** `dns`/`server` (PROXY Protocol UDP/TCP, Firewall DNS), `api` (UDS, exportação NDJSON/CSV), `web`/`cli` (exportação de query logs).
- **Critério de saída:** IP real preservado via PROXY Protocol atrás de proxy confiável (e recusado de origens não confiáveis); UDS atende API e DoH; Firewall descarta silenciosamente por CIDR/QTYPE/QNAME sem alocar resposta; exportação NDJSON/CSV validada.

## F10 — Produtividade e importação universal de zonas

- **Objetivo:** importação/exportação universal (BIND Zone File RFC 1035 + JSON nativos de Route 53, Cloudflare, GCP Cloud DNS, Azure DNS e Technitium, com detecção automática, `dry_run` e relatório de avisos/conversões), enable/disable de zonas e registros, comentários por RRset, `ExpiryTtl`, clonagem de zona, helper PEM→TLSA, auto-hints `SVCB`/`HTTPS` e sincronização opcional de `PTR` em `A`/`AAAA`.
- **Specs:** 000, 004, 006, 007, 008, 009, 011, 012, 016, D-0055, D-0057.
- **Frentes:** `dns`/`dados` (parsers/exporters, metadados, expiry, clone), `api`/`mcp`/`cli`/`web` (rotas, dry-run, helpers).
- **Critério de saída:** importação e exportação sem perda de recursos compatíveis nos formatos BIND e nuvem; `ExpiryTtl` expira via lote sincronizado e restaurável; enable/disable compatível com DNSSEC.

## F11 — Automação, roteamento avançado e templates

- **Objetivo:** políticas granulares de DNS UPDATE (`rules` por padrão de nome e lista de tipos), DDNS HTTP (`ip=request-ip`), Weighted Round Robin (em cima de `017`, com pré-assinatura DNSSEC por candidato/pool), Auto-PTR dinâmico (zonas sem DNSSEC) e Zone Alias / Templates (Default Records).
- **Specs:** 004, 006, 007, 008, 009, 011, 012, 013, 017, D-0057.
- **Frentes:** `dns`/`dnssec`/`dados` (motor pré-compilado de Weighted RR, Auto-PTR, Zone Alias, Templates, políticas TSIG), `api`/`mcp`/`web` (gestão e DDNS HTTP).
- **Critério de saída:** DNS UPDATE granular e DDNS HTTP validados; Weighted RR distribui pesos em `[0, totalWeight)` com DNSSEC válido; Auto-PTR e Zone Alias/Templates operam sem parsing JSON no hot path.
