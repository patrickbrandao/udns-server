---
id: "135"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: ["136"]
arquivos: [internal/api/, internal/cert/, cmd/, openapi.yaml, web/src/api/, docs/api.md, docs/cli.md, CHANGELOG.md]
---

# Achados da revisão da API (119 e 122)

## O que fazer

1. **Média, requisito sem código:** enquanto `admin.username` e `admin.password` continuarem configurados depois de a conta existir, cada partida avisa no log, em nível
   `warn` (specs/010). Hoje `CreateFirstAdministrator` devolve `created=false` e nada é registrado (`cmd/udns-server/api.go:35-47`). Vale com e sem
   `sync.new_group`.
2. **Média, regras certas no código que nenhum teste protege.** Testar com o valor da spec escrito no teste, e não com a constante do produto: cabeçalhos
   `X-Content-Type-Options`, `Cache-Control: no-store` e CSP, com lista própria de esperados; `/status` não renova a sessão; TLS 1.2 como mínimo; corpo de 1 MB e de
   32 KB no login; 100 itens por página como padrão; 256 conexões e 64 por endereço; 20 requisições simultâneas; cabeçalho de 16 KB; prazos de
   escrita (60 s) e total (50 s); `Max-Age` vindo de `auth.session_max`; certificado relido a cada minuto sem `SIGHUP`.
3. **Baixas:**
   - `docs/api.md`: a conexão nova só toma o lugar de uma parada no limite de 256, e não no de 64 por endereço; o login também exige `X-UDNS-Request: web`;
     `127.0.0.1` listado como proxy faz a requisição local sem `X-Forwarded-Proto` ser recusada em HTTP;
   - alerta em `docs/api.md`: proxy na própria máquina que não envia cabeçalho de encaminhamento faz o cliente parecer local, e a senha passa em HTTP;
   - `PUT /me/password` usa o limite de 32 KB: dizer no contrato e na documentação;
   - contrato: `DELETE /session` aceita o cookie em HTTP, para encerrar a sessão; `GET /me` não devolve `ETag`.
   - `CHANGELOG.md`, versão ainda não publicada: tirar "Enabling DNSSEC is not in `serve` yet", que deixou de valer com a 127 (única correção permitida fora do acréscimo).

## Critérios de aceite

- [ ] Cada regra do item 2, desfeita uma por vez, reprova nos testes.
- [ ] O aviso do item 1 aparece na segunda partida, sem a senha no texto.
- [ ] Definition of Done (specs/002) atendida
