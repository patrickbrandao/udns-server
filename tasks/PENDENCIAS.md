# Pendências para o usuário

Só entram aqui itens que dependem do usuário (D-0047). Cada item diz o que falta e o que foi tentado.

| # | Item | O que falta | O que foi tentado |
|---|---|---|---|
| P-02 | Assinatura dos binários e da imagem (D-0034) | chave de assinatura do usuário — **adiado pelo usuário em 2026-12-22 para antes da `v1.0.0`** | as versões `0.x.y` seguem publicadas sem assinatura (D-0050) |
| P-05 | Imagem Docker no Docker Hub (`tmsoftbrasil/udns-server`, D-0027 / D-0050) | autenticar `docker login -u tmsoftbrasil` e publicar `tmsoftbrasil/udns-server:<versão>` e `:latest` (multi-arch `linux/amd64` + `linux/arm64`) | decisão migrada de `ghcr.io/patrickbrandao/udns-server` para Docker Hub `tmsoftbrasil/udns-server` em 2026-12-22; aguardando push da release `v0.3.12` |
| P-09 | Teste com domínio real a partir da `0.1.0` (D-0051) | publicação do registro `DS` na zona pai `udns.com.br` pelo usuário após a janela `wait_zone_ttl` (`2026-12-23T00:19:57Z`) e validação pós-rolling-upgrade para `v0.3.12` (com pull do Docker Hub) | em 2026-12-22, implantado e validado em `vps604` (`systemd` `v0.3.11`, ACME nativo) + `vps603` (Docker atrás de Traefik) com `udns-dev.udns.com.br`: sync bidirecional, UDP/TCP IPv4+IPv6, DNSSEC (`RRSIG` tag `43735`), DoT `:853`, DoH `/dns-query`, API, MCP, Views, ACME DNS-01, backup cifrado e métricas 100% verdes |
