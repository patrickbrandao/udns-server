---
id: "191"
status: em-andamento
responsavel: agy/revisor-191
reservada-em: 2026-12-17
papel: revisor
fase: F5
spec: specs/PLAN.md
depende-de: []
arquivos:
  - test/mvp/
  - scripts/check-mvp.sh
  - Makefile
  - docs/development.md
---

# Etapa `make mvp`: escala completa (5 servidores × 500 zonas × 50k registros × 10k QPS/servidor), rolling upgrade sem perda DNS e segurança HTTP/web (P-08)

## O que fazer

Provar de ponta a ponta os critérios de saída da **Fase F5 — MVP (`0.1.0`)** (`specs/PLAN.md:78-89`, `D-0007`, `specs/003:163`, e fechamento da pendência `P-08` em execução real contra o servidor) em uma etapa reproduzível **`make mvp`** integrada ao `CHECK_FULL_STEPS` do `Makefile`:

1. **Cenário 1 — Escala completa do MVP (`D-0007`, `specs/PLAN.md:86-87`):**
   - Subir um grupo real de **5 servidores `udns-server` sincronizados em malha completa** em Docker (cada nó com `read_only`, sem root, 1 CPU e limite de memória realista, ex.: 512 MB ou 256 MB conforme `specs/003` — verificar que 500 zonas / 50k registros assinados cabem em 256 MB ou 512 MB; preferir 256 MB se couber com 5 conexões TLS de sync!).
   - Semear **500 zonas assinadas com DNSSEC e 50.000 registros** no nó 1 (ex.: reutilizando a abordagem rápida de seed de `test/load` + sincronização por snapshot para os outros 4 nós, ou seed + convergência confirmada nos 5 nós!).
   - Comprovar em execução real:
     - **>= 10.000 consultas/s (DO=1) por servidor** nos 5 servidores (podem ser medidos sequencialmente por servidor para que o gerador de carga no host Docker não gargale os 5 ao mesmo tempo, e também uma janela simultânea nos 5 servidores comprovando throughput agregado + zero `SERVFAIL`/erros/assinaturas faltantes!), com **99% do tempo de processamento DNS no servidor <= 5 ms**;
     - Edições concorrentes na API durante a carga DNS nos 5 servidores com leitura p99 <= 100 ms, gravação p99 <= 300 ms e **propagação para os outros 4 servidores em <= 1 s em 99%**;
     - **Falha de rede / queda na escala completa:** derrubar (`docker kill`/parar) 1 dos 5 servidores enquanto consultas e edições continuam nos 4 restantes (0 consultas perdidas nos 4 ativos), religar o 5º servidor e comprovar convergência exata (`500` zonas, mesma contagem/conteúdo das edições novas e respostas DNSSEC válidas nos 5 nós).

2. **Cenário 2 — Atualização contínua (rolling upgrade) sem consulta DNS perdida (`specs/003:163`):**
   - Subir um grupo sincronizado de **3 servidores** em Docker com zona assinada DNSSEC.
   - Manter um cliente DNS contínuo consultando o grupo com failover automático entre os 3 IPs (como resolvedores recursivos reais fazem ao consultar os NS autoritativos do domínio) durante toda a janela, junto com edições periódicas.
   - Atualizar/reiniciar **um servidor por vez** (parada limpa `SIGTERM` + reinício do contêiner), aguardando `/readyz == 200` e estado `synchronized` com todos os peers antes de avançar para o próximo servidor.
   - Comprovar **zero consultas DNS falhadas/perdidas no grupo** durante toda a atualização dos 3 servidores e convergência exata ao final.

3. **Cenário 3 — Verificação defensiva de segurança HTTP e separação página-API em execução real (`P-08` — tarefas 122 e 129):**
   - Contra um `udns-server` real em contêiner (direto em HTTPS/HTTP e atrás de um proxy reverso HTTP real na rede Docker):
     - **Separação página vs API com caminhos incomuns:** testar `/api`, `/api/`, `/./api/v1/status`, `/x/../api/v1/status`, `/%61pi/v1/status`, `//api/v1/status`, `/api/v1/zones/..%2f..%2fstatus`, `/api/v1/nonexistent`, `/./mcp`, `/x/../mcp` — confirmar que **nenhum** devolve HTML da interface web nem contorna autenticação ou rate-limit da API;
     - **Limites de conexão e proteção contra abuso na interface e na API:** testar 64+ conexões simultâneas de um mesmo IP (esperando recusa acima do teto por IP sem afetar outro IP), limite de corpo > 32 KB em `POST /api/v1/session`, conexão lenta (gotejamento) encerrada no prazo, e rajada de requisições simultâneas na interface estática `/` + API enquanto o DNS continua respondendo com 0 erros e memória dentro de 256 MB (`cgroup memory.peak`);
     - **Cabeçalhos de proxy forjados e transporte inseguro:** testar múltiplos `X-Forwarded-For`, IP spoofado à esquerda, `X-Forwarded-Proto: https` vindo de IP não listado em `trusted_proxies`, mistura de cabeçalhos e credenciais (cookie/token) em HTTP plano — todos recusados com segurança.

4. **Integração e provas de eficácia:**
   - Adicionar `mvp` ao `Makefile` (`make mvp` e em `CHECK_FULL_STEPS`) e documentar em `docs/development.md`.
   - Provar eficácia com ao menos 2 mutações temporárias (ex.: derrubar os 3 nós ao mesmo tempo no rolling upgrade -> falha; relaxar validação de caminho normalizado `/api` ou quebrar propagação no cenário de 5 nós -> falha) e reverter antes do commit.
   - Garantir cobertura >= 70% em `test/mvp` e **0 sobras Docker** após término normal ou erro.

## Critérios de aceite

- [ ] `make mvp` passa por inteiro provando: 5 nós × 500 zonas × 50k registros × >= 10k QPS/servidor + falha/convergência, rolling upgrade de 3 nós com 0 consultas DNS perdidas, e suite de segurança HTTP/web de `P-08`.
- [ ] 0 sobras Docker (contêineres, redes, volumes, imagens temporárias) após `make mvp`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
