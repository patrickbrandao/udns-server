---
id: "199"
status: em-andamento
responsavel: agy/api-199
reservada-em: 2026-12-17
papel: api
fase: F6
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos:
  - internal/config/
  - deploy/examples/config.yaml
  - docs/configuration.md
---

# Chaves de configuração da F6 (`geoip.file`) e da F7 (`dot.listen`, `doh.enabled`)

## Contexto

Contratos provisórios definidos em `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md` para `specs/017:32` (F6 Views/GeoIP) e `specs/018:26` (F7 DoT/DoH).

## O que fazer

1. **Adicionar as novas chaves em `internal/config/` (`config.go`, `schema.go`, `validate.go`, `reload.go`):**
   - **`geoip.file`** (`UDNS_GEOIP_FILE`, string de caminho opcional, padrão `""`):
     - Validações normais de caminho não secreto (sem caracteres de controle/invisíveis `D-0053`, aceitando vazio = desabilitado).
     - **Recarregável via `SIGHUP`** (alterar `geoip.file` entra em vigor sem reiniciar o processo, ou se o servidor precisar recarregar o watcher).
   - **`dot.listen`** (`UDNS_DOT_LISTEN`, `listenField` com `emptyTurnsOff: true`, padrão `""`):
     - Vazio = DoT desligado (padrão seguro para compatibilidade com `0.1.0`, `deploy/dev` e ambientes sem TLS).
     - Quando definido (ex.: `:853` no host ou `:2853` no contêiner), exige que exista certificado TLS configurado (`https.cert_file`+`https.key_file` ou `https.acme.enabled=true`); caso contrário, erro de validação claro citando `dot.listen` (sem repetir valores!).
     - Também entra na checagem de "todas as escutas desligadas" e conflito de endereço de escuta (ex.: `dot.listen` não pode colidir com `dns.listen`, `http.listen`, `https.listen`, `sync.listen`, `metrics.listen`).
     - Alteração de `dot.listen` exige reinício (como as demais escutas em `specs/016`).
   - **`doh.enabled`** (`UDNS_DOH_ENABLED`, `boolField`, padrão `false`):
     - Quando `true`, exige que ao menos `https.listen` ou `http.listen` esteja habilitado (se ambos estiverem vazios, erro de validação claro citando `doh.enabled`).
     - Se `doh.enabled: true` com `https.listen` vazio e `http.listen` ativo sem `http.trusted_proxies`, emitir aviso orientando que DoH em produção exige HTTPS ou proxy confiável (`specs/018:20`).
     - Alteração de `doh.enabled` exige reinício (ou recarregável — definir explicitamente na tabela de `reload.go` e documentar!).
2. **Atualizar `deploy/examples/config.yaml` e `docs/configuration.md`:**
   - Adicionar comentários claros para `geoip.file`, `dot.listen` e `doh.enabled` em `deploy/examples/config.yaml` (mantendo-os comentados/desligados por padrão para manter `config check` e `test/containers` 100% válidos!).
   - Documentar todas as 3 chaves, variáveis `UDNS_GEOIP_FILE`, `UDNS_DOT_LISTEN`, `UDNS_DOH_ENABLED`, regras de validação, padrões e comportamento no `SIGHUP` em `docs/configuration.md`.
3. **Testes em `internal/config/`:**
   - Cobrir leitura YAML + env, padrões, erros de validação (`dot.listen` sem TLS, `doh.enabled` sem HTTP/HTTPS, colisão de porta de `dot.listen`, caracteres invisíveis em `geoip.file`), aviso de `doh.enabled` só em HTTP sem proxy, `SIGHUP` reload vs restart warning, e `TestConfigCheckExample` sobre `deploy/examples/config.yaml`.
   - Manter cobertura de `internal/config >= 95%` e testar com `make check`.

## Critérios de aceite

- [ ] `geoip.file`, `dot.listen` e `doh.enabled` implementados, validados e documentados em `internal/config/`, `deploy/examples/config.yaml` e `docs/configuration.md`.
- [ ] Nenhuma mensagem de erro/aviso repete valores lidos (`D-0053`).
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
