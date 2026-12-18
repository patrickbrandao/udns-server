---
id: "205"
status: em-andamento
responsavel: agy/revisor-205
reservada-em: 2026-12-18
papel: revisor
fase: F7
spec: specs/018-dot-e-doh.md
depende-de: ["201", "202", "204"]
arquivos:
  - test/views/
  - test/dotdoh/
  - scripts/check-views.sh
  - scripts/check-dotdoh.sh
  - Makefile
  - docs/development.md
---

# Testes ponta a ponta da F6 (`make views`) e F7 (`make dot-doh`) integrados ao `make check-full`

## Contexto

Onda 4 das fases paralelas **F6 — Views (`0.2.0`)** e **F7 — DoT/DoH (`0.3.0`)**.
Todas as peças Go do produto (`internal/geoip`, `internal/store`, `internal/config`, `internal/server`, `internal/api`, `internal/metrics`, `cmd/udns-server`) já foram entregues e aprovadas na revisão independente.
Esta tarefa cria as etapas E2E reais em Docker `make views` e `make dot-doh`, provando TODOS os critérios de aceite de `specs/017-views-e-geoip.md`, `specs/018-dot-e-doh.md` e `specs/PLAN.md` (F6 e F7), e integra ambas em `CHECK_FULL_STEPS` no `Makefile`.

## O que fazer

1. **Etapa `make views` (`test/views/`, `scripts/check-views.sh`):**
   - Utilizar o binário real `udns-server` em contêineres Docker (seguindo o padrão de `scripts/check-sync.sh`, `scripts/check-backup.sh`, `scripts/check-mvp.sh`: limpeza garantida em `trap`, zero sobras Docker, zero rede externa após puxar/montar imagens pinadas; reutilizar a mesma base `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` + snapshot `20261201T000000Z` de `test/compare/Dockerfile` para `delv` / `unbound-host` / `kdig`).
   - Provar todos os cenários obrigatórios de `specs/017`:
     1. **Upgrade de banco `0.1.0` sem perda de dados (`specs/017:42`):** construir um banco SQLite populado no formato exato `0.1.0` (schema `0006`, com zonas, registros, contas, tokens, TSIG e DNSSEC, sem nenhuma view), subir o `udns-server` atual sobre esse banco, verificar que todos os dados pré-existentes (incluindo registros DNS, DS e contas) estão intactos, adicionar views nomeadas e sobrescritas, reiniciar e confirmar preservação integral.
     2. **5 views por zona por IP e por país com MMDB real + recarga ao vivo (`specs/017:13-16, 20-28`):**
        - Gerar arquivos MaxMind DB v2 `.mmdb` reais em tempo de teste (sem baixar bases da internet — `D-0044`), mapeando sub-redes de teste para países (ex.: `BR`, `DE`, `JP`).
        - Criar zonas com DNSSEC (**tanto `NSEC3` quanto `NSEC`**) e **5 views nomeadas** combinando redes CIDR, países, condições mistas (rede OU país) e desempate por prioridade/nome.
        - Consultar a partir de múltiplos IPs de origem (ex.: contêineres/IPs distintos na sub-rede Docker e/ou DoH atrás de proxy confiável com `X-Forwarded-For`) e confirmar:
          - cada view responde seus registros sobrescritos e herda os não sobrescritos da padrão;
          - fallback para a view padrão quando nenhuma condição casa;
          - `query.log` registra o campo `"view"` correto (nome da view ou `null` para padrão).
     3. **Validação DNSSEC independente de TODAS as views (`specs/017:41`):**
        - Usando `delv` (BIND 9.20) e/ou `unbound` reais com a **MESMA trust-anchor DS da zona padrão**, validar criptograficamente para a view padrão E para TODAS as 5 views nomeadas (tanto na zona `NSEC3` quanto na zona `NSEC`):
          - respostas positivas sobrescritas e herdadas (`A`, `AAAA`, `TXT`, curinga);
          - provas de inexistência `NXDOMAIN` e `NODATA`!
     4. **Recarga ao vivo da base MMDB e comportamento sem base (`specs/017:26`):**
        - Substituir atomicamente o arquivo `.mmdb` (mudando o país de um IP de teste de `BR` para `DE`) e comprovar que sem reiniciar o servidor a view selecionada muda após recarga (`SIGHUP` ou polling);
        - Testar arquivo `.mmdb` corrompido na troca (preserva última base válida);
        - Testar servidor sem `geoip.file` (ou arquivo ausente na partida): servidor sobe normalmente, views por país não casam com ninguém (cai na padrão), `GET /api/v1/status` retorna `geoip.loaded=false` e emite aviso `geoip_unavailable` para admin (e NÃO para `viewer`), e `udns-server status --json` reflete o mesmo estado.
     5. **Sincronização multi-nó de views com bases GeoIP independentes (`specs/017:28, 37`):**
        - Grupo real de 3 servidores (`ns1`, `ns2`, `ns3`) onde `ns1` e `ns2` têm bases MMDB **diferentes**; criar/editar/excluir views e RRsets em `ns1` e provar convergência em `ns2`/`ns3`, com `ns1` e `ns2` respondendo views diferentes para o mesmo IP conforme sua base local!
     6. **Desempenho `RNF-01` com 5 views por zona (`specs/017:16`):**
        - Contêiner restrito (`1 CPU`, `256 MB` RAM sem swap) com zonas assinadas DNSSEC possuindo **5 views nomeadas cada** (redes + países com MMDB real) recebendo `>= 10.000 QPS` (`DO=1`), comprovando latência `>= 99% <= 5 ms` (`p99 <= 5 ms`), `0` erros e memória dentro do teto `256 MiB` (sem OOM)!

2. **Etapa `make dot-doh` (`test/dotdoh/`, `scripts/check-dotdoh.sh`):**
   - Utilizar `udns-server` real em Docker e **DOIS clientes DNS independentes reais** (`specs/018:35`) na imagem pinada Debian Trixie (`20261201T000000Z`):
     - Cliente 1: **BIND 9 `dig`** (`bind9-dnsutils=1:9.20.30-1~deb13u1`, suportando `+tls`, `+https`, `+https-get`);
     - Cliente 2: **Knot `kdig`** (`knot-dnsutils=3.4.6-2`, suportando `+tls`, `+https`, `+https-get`);
     (ambos validando o certificado via CA de teste montada, TLS 1.2+!).
   - Provar todos os cenários obrigatórios de `specs/018`:
     1. **DoT (RFC 7858) e DoH (RFC 8484 GET e POST) com 2 clientes independentes (`specs/018:12-13, 18, 35`):**
        - `dig` e `kdig` consultam a mesma zona assinada por UDP, TCP, DoT (`:2853` / `:853`), DoH `POST` (`/dns-query`) e DoH `GET` (`/dns-query?dns=...`): respostas idênticas (incluindo RRSIG com `+dnssec`), E **`REFUSED` para zona não hospedada** em todos os transportes!
        - Provar rejeição de TLS 1.1 na porta DoT e na porta HTTPS/DoH (`specs/018:19`), e recusa de HTTP plano (`403`) em `/dns-query` fora de loopback e fora de proxy confiável (`specs/018:20`).
     2. **DoH atrás de proxy reverso confiável + seleção de view pelo IP real (`specs/018:20-21`):**
        - Subir um proxy reverso TLS real (ex.: proxy reverso Go mínimo ou Traefik terminando TLS e encaminhando para `udns-server` HTTP com `X-Forwarded-Proto: https` e `X-Forwarded-For: <client-ip>`), com `http.trusted_proxies` configurado.
        - Provar que tanto `dig` quanto `kdig` via proxy reverso HTTPS (`GET` e `POST`) recebem a **view correspondente ao `X-Forwarded-For`** (testando tanto view por rede CIDR quanto view por país com MMDB!), enquanto um cliente direto tentando forjar `X-Forwarded-For` tem o cabeçalho ignorado!
     3. **Rotação de certificado ao vivo SEM derrubar conexões em andamento (`specs/018:36`):**
        - Abrir e manter ativa: (a) uma conexão **DoT** persistente (TLS 1.3/1.2) e (b) uma conexão **HTTPS/DoH** persistente (`keep-alive`), enviar consultas e registrar o serial do certificado negociado.
        - Substituir o par `cert.pem`/`key.pem` por um novo certificado (serial distinto) assinado pela mesma CA e disparar `SIGHUP` (e/ou aguardar auto-reload).
        - Provar que:
          - as conexões DoT e HTTPS/DoH **já abertas** continuam respondendo múltiplas consultas subsequentes sem cair (`0` erros, mesma conexão TCP, mesmo serial original);
          - **novas** conexões DoT e HTTPS/DoH imediatamente recebem o **novo serial do certificado**!
     4. **Limites, `query.log` e `/metrics` (`specs/018:22, 31`):**
        - Provar rate-limit por origem em DoT (isolado de UDP) e em DoH (`429`), e limite de conexões em DoT;
        - Conferir `query.log` contendo `"transport":"dot"` e `"transport":"doh"` (e `"view"`!);
        - Conferir `/metrics` contendo `udns_dns_answers_total` e `udns_dns_answer_seconds` com `transport="dot"` e `transport="doh"`.

3. **Integração no `Makefile` e documentação (`Makefile`, `docs/development.md`):**
   - Adicionar targets `views` e `dot-doh` ao `Makefile` e incluí-los em `CHECK_FULL_STEPS` (ex.: logo após `mvp`, antes de `fuzz`).
   - Documentar `make views` e `make dot-doh` em `docs/development.md` (em inglês).
   - Adicionar testes unitários Go para os helpers de `test/views/` e `test/dotdoh/` garantindo cobertura `>= 70%` em ambos os pacotes no `make check`!
   - Comprovar ao menos 2 mutações reais (ex.: quebrar validação DNSSEC de uma view ou quebrar rotação de certificado DoT / DoH `X-Forwarded-For`) verificando que `make views` / `make dot-doh` falham (e reverter em seguida!).

## Critérios de aceite

- [ ] `make views` passa 100% em Docker (upgrade `0.1.0`, 5 views IP+país, `delv`/`unbound` DNSSEC em todas as views incluindo `NXDOMAIN`/`NODATA`, recarga MMDB ao vivo + `geoip_unavailable`, sync 3 nós com MMDBs distintas, carga `RNF-01` >= 10k QPS `p99 <= 5 ms`).
- [ ] `make dot-doh` passa 100% em Docker (2 clientes independentes BIND `dig` + Knot `kdig` em DoT + DoH GET/POST, `REFUSED`, TLS 1.1 rejeitado, DoH atrás de proxy confiável com views via `X-Forwarded-For`, rotação de cert ao vivo sem derrubar conexões DoT/HTTPS abertas, `query.log` e `/metrics` `"dot"`/`"doh"`).
- [ ] `views` e `dot-doh` integrados em `CHECK_FULL_STEPS` no `Makefile` e documentados em `docs/development.md`.
- [ ] Zero sobras de contêineres/redes/volumes Docker após execução; cobertura `test/views` e `test/dotdoh >= 70%`; `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
