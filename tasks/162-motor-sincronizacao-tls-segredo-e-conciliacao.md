---
id: "162"
status: em-andamento
responsavel: agy/dados-162
reservada-em: 2026-12-16
papel: dados
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - internal/sync/
---

# Motor de sincronização multi-master (TLS 1.3, prova do segredo e conciliação)

## O que fazer

Implementar o pacote `internal/sync/` cumprindo integralmente `specs/008-sincronizacao.md`, `D-0011`, `D-0012` e as notas da F3 em `tasks/ESTADO.md`:

1. **Transporte e autenticação (`D-0011`, `D-0012`):**
   - Escuta e conexão TCP com TLS 1.3 obrigatório (`MinVersion: tls.VersionTLS13`, porta padrão `2054`), usando certificado próprio gerado em memória/local pelo servidor (`InsecureSkipVerify: true` no TLS porque a confiança vem do segredo do grupo).
   - Após o handshake, cada lado envia `auth` com HMAC-SHA-256 calculado com o segredo do grupo sobre o material exportado da sessão TLS (`ExportKeyingMaterial` com rótulo próprio) + papel (`client` ou `server`). Nenhum dado é aceito antes da verificação mútua em tempo constante (`hmac.Equal`).
   - Suporte à troca de segredo sem parada: aceita `sync.group_secret` e `sync.group_secret_previous` na verificação recebida; ao discar, autentica com o segredo atual e, se recusado quando há anterior, pode tentar/aceitar transição sem queda > 5 s (`specs/008:44-50`, `specs/008:153`).
2. **Protocolo e framing (`specs/008:126-141`):**
   - Mensagens JSON UTF-8 precedidas por tamanho big-endian de 4 bytes, limite estrito de 4 MB (`hello`, `auth`, `have`, `batch`, `snapshot`, `ping`, `error`).
   - Negociação de versão de protocolo no `hello`: fala versão atual e minor anterior; sem versão em comum, envia `error` claro e fecha.
   - Verificação de `group_id`: recusa servidor de outro grupo; se este servidor está em espera (sem `group_id`), adota o `group_id` do peer autenticado e executa a primeira cópia.
   - Auto-registro na lista sincronizada `KindServer` com os endereços configurados; descoberta automática de todos os peers da lista; desempate de conexões simultâneas (permanece a aberta pelo servidor de menor `ServerID`); recusa imediata de servidor removido da lista `KindServer`.
   - `ping` a cada 5 s, queda após 15 s sem resposta; reconexão com backoff de 1 s dobrando até 30 s com jitter aleatório.
3. **Troca de lotes, reenvio de segredos e cópia completa (`specs/008:52-95`):**
   - Ao conectar, troca `have` (resumo de maiores sequências por origem + lista de lotes com parte sigilosa ausente).
   - Envia lotes faltantes por origem em ordem (inclusive de terceiros); aplica em blocos (`ApplyBatches`) quando em recuperação; envia lote novo imediatamente a todos conectados via `store.Subscribe()`; confirma gravação com `have` atualizado.
   - Pedido de parte sigilosa ausente atendido **no máximo uma vez por lote e por conexão** (evita laço de reenvio).
   - Quando os lotes necessários já foram apagados (ou na primeira cópia de servidor novo), envia cópia completa em mensagens `snapshot` (início/meio/fim) via `ExportSnapshot`/`ImportSnapshot`.
   - Trata `Result.Ahead` / `ErrTooFarAhead` (adia, tenta novamente e gera aviso), lote inválido (mantém resumo parado na origem com aviso ao operador) e `ErrDuplicateServerID` (gera alarme próprio e fecha/avisa).
   - Fila de saída limitada por conexão: se encher (servidor lento/travado), encerra a conexão sem atrasar gravações locais nem outros peers.
4. **Estados, `server.Group`, `api.SyncProvider` e métricas:**
   - Calcula estado do servidor (`waiting`, `synchronized`, `delayed`, `partial`, `isolated` — conforme `openapi.yaml` / `api.SyncDelayed`), `peers_total`, `peers_connected`, `pending_batches`, `lag_ms`, `last_confirmed_at` e avisos por peer e globais (`clock_skew`, `incompatible_version`, `duplicate_identity`).
   - Implementa `server.Group` (`Received(ago)` e `Served(zone, key)`) e expõe snapshot de estado/peers compatível com `api.SyncProvider` e métricas Prometheus (`internal/metrics`).
   - Callback `onFirstCopyDone` acionado somente quando a primeira cópia inteira está gravada e em memória.
5. **Testes e cobertura:**
   - Cobertura >= 90% em Linux (`scripts/check-coverage.sh`), testes com `-race`: grupo de 3 e 5 servidores em memória/loopback, latência simulada, partições, quedas, peer lento/travado (sem impacto em gravação local), rotação de segredo, snapshot completo, segredo errado, HMAC repetido de outra sessão, MITM com cert próprio, versão de protocolo incompatível, servidor removido e identidade duplicada.

## Critérios de aceite

- [ ] TLS 1.3 + HMAC-SHA-256 sobre material exportado da sessão TLS + papel; segredo errado, HMAC de outra sessão e MITM recusados.
- [ ] Troca de segredo (`group_secret` + `group_secret_previous`) funciona sem perda prolongada de conexão.
- [ ] Convergência completa após partições, quedas e snapshot; servidor lento não atrasa gravações locais.
- [ ] Implementa `server.Group` e fornece estado/peers/métricas para API e `/metrics`.
- [ ] `make check` passa por inteiro (`internal/sync >= 90%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
