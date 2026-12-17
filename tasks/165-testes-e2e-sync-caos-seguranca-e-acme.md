---
id: "165"
status: em-andamento
responsavel: agy/revisor-165
reservada-em: 2026-12-16
papel: revisor
fase: F3
spec: specs/008-sincronizacao.md
depende-de: ["163", "164"]
arquivos:
  - test/sync/
  - test/acme/
  - scripts/check-sync.sh
  - scripts/check-acme.sh
  - Makefile
  - docs/development.md
---

# Testes E2E da F3: sincronização com caos/latência, segurança do canal (D-0012) e ACME DNS-01 com dois clientes reais

## O que fazer

Provar todos os critérios de saída da fase F3 (`specs/PLAN.md`, `specs/008-sincronizacao.md`, `specs/013-acme-e-dns-update.md` e gatilho de `D-0012`) em etapas reproduzíveis integradas ao `make check-full`:

1. **Etapa `sync` (`test/sync/`, `scripts/check-sync.sh`, `make sync`):**
   - **Meta de propagação (`specs/008` RNF-01):** 5 servidores reais em contêineres/processos com 100 ms de latência simulada (ex.: proxy TCP de atraso controlado entre os nós) e edições em todos os 5 -> provar que **99% das alterações ficam visíveis em todos os conectados em até 1 segundo**.
   - **Caos e convergência (`specs/008:150`):** separações (partições de rede), quedas (`SIGKILL`) e reinícios aleatórios, mais recuperação por cópia completa (`snapshot`) -> provar que todos os servidores convergem exatamente ao mesmo estado (itens, zonas DNS, histórico, DNSSEC).
   - **Servidor lento/travado (`specs/008:151`):** um peer que para de ler o socket TCP não altera o tempo de gravação dos demais nem trava o grupo.
   - **Troca de segredo sem parada (`specs/008:153`):** rotação do segredo em 3 servidores reais (`group_secret` + `group_secret_previous` -> remoção do anterior) sem perda de conexão por mais de 5 segundos.
   - **Compatibilidade de versão (`specs/008:154`):** sincronização bidirecional entre versão atual e minor anterior do protocolo, e recusa clara com versão incompatível.
   - **Análise e prova de segurança do canal (`D-0012`, `specs/008:152`):**
     - Segredo errado recusado;
     - HMAC capturado/repetido de outra sessão TLS recusado;
     - Intermediário (MITM) com certificado próprio recusado;
     - Servidor removido da lista recusado;
     - Quadros malformados / > 4 MB recusados sem derrubar o servidor;
     - Registrar veredito fundamentado sobre o gatilho da decisão provisória `D-0012`.
2. **Etapa `acme` (`test/acme/`, `scripts/check-acme.sh`, `make acme`):**
   - Subir um emissor ACME de teste real em Docker (**Pebble**, configurado para consultar o DNS do nosso grupo de servidores).
   - Provar emissão real de certificado válido (validando cadeia contra a CA raiz do Pebble e SANs) por **dois clientes ACME independentes** (`specs/013:70`):
     - **Cliente 1 (via API HTTP):** usa token restrito `acme_only` contra a API de registros (`_acme-challenge` TXT);
     - **Cliente 2 (via DNS UPDATE):** usa chave TSIG restrita `acme_only` via RFC 2136 (ex.: `lego` com provedor `rfc2136` e outro cliente independente como `certbot`/`acme.sh`/hook externo para a API — dois clientes realmente distintos!).
   - Provar que o TXT gravado em um servidor do grupo propaga e é validado pelo Pebble consultando outro servidor do grupo.
   - Provar testes negativos obrigatórios (`specs/013:71-72`):
     - Chave TSIG / token restrito recusa alterar qualquer outro nome ou tipo fora de `_acme-challenge` TXT;
     - Mensagens DNS UPDATE repetidas, com relógio fora da tolerância (> 300 s) ou com assinatura adulterada são recusadas.
3. **Integração no `make check-full`:**
   - Adicionar `sync` e `acme` em `CHECK_FULL_STEPS` no `Makefile` e documentar em `docs/development.md`.
   - Provar eficácia com mutações (quebrar verificação de HMAC, quebrar restrição `acme_only` ou quebrar propagação e confirmar falha das etapas).

## Critérios de aceite

- [ ] `make sync` passa comprovando 5 servidores / 100 ms latência / 99% <= 1 s, convergência após partições e `SIGKILL`, peer travado sem atrasar gravações, troca de segredo <= 5 s, compatibilidade minor e todos os ataques de `D-0012` recusados.
- [ ] `make acme` passa com dois clientes ACME independentes obtendo certificados reais do Pebble (um por API, outro por DNS UPDATE) e com todos os testes negativos aprovados.
- [ ] `sync` e `acme` integrados a `make check-full`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
