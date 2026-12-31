# 020 — Gestão completa de chaves privadas (Web, API e MCP)

Status: aprovada (fase F20, versão `0.17.0`, aprovada pelo usuário em 2026-12-28 — D-0071)
Depende de: 003, 006, 007, 009, 010, 011, 012, 013, 018

## Contexto

Até a fase F17, o gerenciamento de chaves privadas no `udns-server` é fragmentado e intencionalmente restrito:

- Chaves DNSSEC (`006`) possuem ciclo de vida por zona apenas na API e na interface web (sem inventário global, sem importação/exportação de chaves privadas e fora do MCP).
- Chaves TSIG (`013`) podem ser criadas e excluídas por zona apenas via sessão web (recusadas para tokens de API e fora do MCP, sem importação de segredo existente, edição de escopo, rotação ou exportação controlada).
- Certificados e chaves privadas TLS do servidor (`003`, `018`, usados por HTTPS, DoH H1/H2/H3, DoT, DoQ, XoT e XoQ) e a chave da conta ACME são geridos apenas por arquivos locais ou renovação automática, sem controle pela Web, API ou MCP.
- Chaves operacionais do nó e do grupo (`master.key`, `backup.key`, `sync.group_secret`) têm gestão restrita à CLI e a arquivos/variáveis.

Esta especificação define uma camada unificada e completa de gestão de todas as chaves privadas do software nas interfaces **Web**, **API HTTP** e **MCP**, preservando cifragem em repouso (`D-0035`), higiene de memória (`D-0064`), isolamento multi-tenant (`D-0067`) e proteção contra abuso por agentes/tokens vazados.

## Requisitos

- RF-01: oferecer gestão completa de ciclo de vida na **Web**, na **API HTTP** (`/api/v1`) e no **MCP** (`/mcp`) para:
  1. **Chaves privadas DNSSEC** (CSK por zona: gerar, listar globalmente e por zona, importar chave existente, exportar sob controle rigoroso, iniciar/avançar/cancelar rollover, desativar, recuperar `lost_private` e diagnosticar `private_missing`).
  2. **Chaves TSIG** (gerar, listar globalmente e por zona, importar segredo existente, atualizar escopo/expiração, rotacionar, exportar sob controle rigoroso e revogar/excluir).
  3. **Certificados e chaves privadas TLS do servidor e conta ACME** (inspecionar estado e fingerprint SHA-256, enviar par certificado + chave privada PEM com recarga a quente, gerar chave privada + CSR no servidor, concluir instalação do certificado assinado, acionar renovação ACME, rotacionar chave de conta ACME via RFC 8555 §7.3.5 e exportar par/chave sob controle rigoroso).
  4. **Chaves operacionais locais e de cluster** (inspecionar estado/fingerprint/verificador de `master.key`, `backup.key` e `sync.group_secret`/`sync.group_secret_previous`; gerar segredos criptográficos; coordenar rotação de `sync.group_secret` e re-cifragem local de `master.key` quando autorizado ao administrador global).
- RF-02: manter toda chave privada cifrada em repouso no banco (`master.key` + AES-256-GCM + HKDF, `007`) ou em arquivos `0600` sem symlinks, e zerar buffers temporários (`clear()`, `D-0064`).
- RF-03: separar explicitamente as permissões de **gestão de ciclo de vida de chaves** (`manage_keys`) e **exportação/leitura de material privado** (`export_private_keys`), ambas desligadas por padrão em tokens comuns e registradas obrigatoriamente na auditoria.
- RF-04: impedir vazamento de material privado em logs de serviço, logs de acesso, logs de consulta, histórico de alterações (`change`), métricas Prometheus, mensagens de erro RFC 9457 e respostas de listagem.
- RF-05: sincronizar chaves DNSSEC e TSIG criadas/importadas/rotacionadas via P2P (`008`) com compatibilidade com versões vizinhas (`D-0034`); manter chaves TLS/ACME e chaves locais por servidor, com visibilidade por nó quando aplicável.
- RNF-01: importação, geração ou troca de chave não bloqueia consultas DNS nem derruba conexões TLS/DoT/DoH/DoQ ativas.

## Comportamento

### 1. Classificação das chaves gerenciadas

| Categoria | Escopo | Sincronizada via P2P | Onde vive em repouso |
|---|---|---|---|
| **DNSSEC (CSK)** | Por zona `primary` (compartilhada entre views da zona) | Sim (`KindDNSSECKey`, cifrada por cada nó com sua `master.key`) | SQLite `udns.db` (AES-256-GCM) |
| **TSIG** | Por zona (`primary`, `secondary`, `catalog`, `secondary_catalog`) | Sim (`KindTSIGKey`, cifrada por cada nó com sua `master.key`) | SQLite `udns.db` (AES-256-GCM) |
| **TLS do servidor (HTTPS/DoH/DoT/DoQ/XoT/XoQ)** | Local do nó (ou distribuída pelo operador) | Não (específica do nó/hostname) | `<data_dir>/tls/` cifrada ou PEM `0600` sem symlink (ou `<data_dir>/acme/`) |
| **Conta ACME do servidor** | Local do nó | Não | `<data_dir>/acme/account.key` (`0600`, sem symlink) |
| **Chaves operacionais (`master.key`, `backup.key`, `sync.group_secret`)** | Local do nó / grupo | Não (nunca gravadas em claro no SQLite) | Arquivos `0600` / configuração local |

### 2. Chaves DNSSEC

- **Inventário global e por zona:** lista metadados públicos (`id`, `zone`, `key_tag`, `algorithm`, `key_bits`, `role`, `ds_state`, `ds_records` SHA-256 e SHA-384, `dnskey`, `private_status`: `present` | `missing` | `lost`, `created_at`). Administradores globais veem todas as zonas; usuários multi-tenant com capacidade `manage_dnssec` (ver [022](022-multi-tenancy-e-views-granulares.md)) veem apenas suas zonas autorizadas.
- **Geração e ciclo de vida:** todas as ações já definidas em [006](006-dnssec.md) (`enable`, `roll-key`, `confirm-ds`, `cancel`, `disable`, `set-denial`, `confirm-ds-removed`, `lost_private`) passam a estar disponíveis também via **MCP** (para tokens com capacidade `manage_keys`) e via painel central **Keys** na Web UI.
- **Importação de chave privada DNSSEC:**
  - Aceita os algoritmos ativos de `D-0059` (`8`, `10`, `13`, `14`, `15`, `16`; RSA `2048`/`3072`/`4096` bits) e recusa algoritmos obsoletos pela RFC 8624 (`1`, `5`, `7`) ou RSA `< 2048` bits.
  - Formatos de entrada aceitos:
    - **PEM PKCS#8** (`PRIVATE KEY`), **SEC1** (`EC PRIVATE KEY`) ou **PKCS#1** (`RSA PRIVATE KEY`), opcionalmente **PKCS#8 cifrado** (`ENCRYPTED PRIVATE KEY` com `passphrase` informada na requisição);
    - **Formato BIND (`Private-key-format: v1.3`)** + chave pública (ou derivada automaticamente da privada).
  - Permite importar como chave inicial (para migrar uma zona já assinada em outro servidor DNS preservando o mesmo `DS` no registrador, com flag `ds_already_published: true` para entrar diretamente em estado `active` após pré-assinatura) ou como chave entrante de rollover (`roll_import`).
  - Valida colisão de `key_tag` na zona, integridade matemática da chave e estimativa de memória antes de gravar (`006`).
- **Exportação controlada de chave privada DNSSEC:**
  - Nunca retornada em `GET`. Exige `POST /api/v1/zones/{zone}/dnssec/keys/{id}/export` (ou ferramenta MCP `export_dnssec_key` quando `mcp.key_management: full`).
  - Formatos de saída suportados (decisão `D-0071`, emendada por `D-0074`):
    - `pkcs8_pem` *(padrão direto sem senha quando `keys.require_encrypted_export: false`, F23)*: PEM PKCS#8 em texto claro;
    - `pkcs8_encrypted_pem` *(opcional por padrão; obrigatório quando o operador ativa `keys.require_encrypted_export: true`)*: PKCS#8 PEM cifrado com AES-256-GCM / PBKDF2-HMAC-SHA256 usando `passphrase` (mínimo 12 caracteres) fornecida na chamada;
    - `bind_private`: par `K<zone>+<alg>+<tag>.key` e `.private` (v1.3).
  - Resposta HTTP sempre inclui `Cache-Control: no-store`, `Pragma: no-cache` e nunca é registrada em corpo de log.
  - Na Web UI, a confirmação recente de senha (`POST /session/reauthenticate`, janela de 5 min) é **configurável** via `keys.require_reauth_for_download` (padrão `false` a partir da F23, `D-0074`, permitindo ao operador ativar a camada extra quando desejar). Na API/MCP, a exigência de `export_private_keys: true` em tokens obedece à chave configurável `keys.require_special_token_capability` (padrão `true` preservando `D-0053`/`D-0071`, desligável pelo operador).

### 3. Chaves TSIG

- **Inventário global e por zona:** lista `id`, `name`, `key_name`, `zone`, `algorithm`, `owner`, `acme_only`, `acme_name`, `rules`, `allow_transfer_eligible`, `expires_at`, `private_status` (`present` | `missing`), sem retornar o segredo.
- **Criação e importação:**
  - Criação com segredo gerado pelo servidor via `crypto/rand` (32 bytes para `hmac-sha256`, 64 bytes para `hmac-sha512`) ou **importação** de segredo existente em Base64 (ou bloco BIND `key "..." { algorithm ...; secret "..."; };`), respeitando os tamanhos mínimos da RFC 8945 §8 (≥ 32 B para `hmac-sha256`, ≥ 64 B para `hmac-sha512`).
- **Edição de metadados e rotação:**
  - Permite atualizar `expires_at`, `acme_only`, `acme_name` e `rules` sem recriar a chave (respeitando `If-Match` e removendo imediatamente do cache TSIG em caso de incompatibilidade com transferências, `D-0067`).
  - **Rotação (`rotate`):** gera ou importa um novo segredo criando uma chave sucessora (ou substituindo o segredo com confirmação), atualizando o cache TSIG em memória atomicamente após commit.
- **Exportação controlada:** `POST /api/v1/zones/{zone}/tsig-keys/{id}/export` devolve o segredo em `base64` ou bloco `bind_conf`, sujeito aos mesmos controles configuráveis (`keys.require_reauth_for_download`, `keys.require_special_token_capability`) e auditoria das chaves DNSSEC.

### 4. Certificados e chaves privadas TLS do servidor e conta ACME

- **Estado e inspeção:** expõe certificado folha e cadeia PEM pública (sem chave privada), `subject`, `sans`, `issuer`, `not_before`, `not_after`, `key_algorithm`, `key_bits`, `sha256_fingerprint` (útil para copiar diretamente em `cert_sha256` de zonas Secondary XoT/XoQ, `019`), fonte (`file` | `acme` | `managed`), status de renovação e metadados da conta ACME (`directory`, `account_url`, `email`, `account_key_thumbprint`).
- **Upload / instalação de certificado e chave privada (`managed`):**
  - Aceita certificado folha + cadeia intermediária PEM e chave privada PEM (ECDSA P-256/P-384, RSA ≥ 2048 bits ou Ed25519; suporta PKCS#8 cifrado com `passphrase`).
  - Valida correspondência criptográfica entre chave pública do certificado folha e chave privada, integridade da cadeia X.509 e validade temporal (avisa se próximo da expiração; recusa se já expirado salvo `allow_expired: true` explícito).
  - Grava atomicamente em `<data_dir>/tls/` com chave privada cifrada pela `master.key` (em `managed.key.enc`) ou arquivo `0600` sem symlinks, e aplica **recarga a quente** em HTTPS, DoH (H1/H2/H3), DoT, DoQ, XoT e XoQ sem derrubar conexões em andamento.
- **Geração de chave privada + CSR no servidor:**
  - Gera a nova chave privada localmente (ECDSA P-256 padrão, ECDSA P-384, Ed25519 ou RSA 2048/3072/4096) como chave pendente cifrada e retorna o CSR (PKCS#10 PEM) com `common_name` e `sans`.
  - Quando a CA emitir o certificado, o administrador envia **apenas a cadeia pública PEM** (`complete-csr`), que o servidor casa com a chave pendente e ativa a quente — sem que a chave privada jamais saia do servidor.
- **Gestão ACME:**
  - Acionar emissão/renovação imediata (`POST /api/v1/keys/tls/acme/renew`).
  - Rotacionar a chave privada da conta ACME (`POST /api/v1/keys/tls/acme/roll-account-key`, RFC 8555 §7.3.5 `keyChange`), gravando a nova chave atomicamente somente após confirmação da CA.
- **Exportação controlada:** exportação de chave privada TLS/ACME (`pkcs8_encrypted_pem` ou `pkcs8_pem`) segue exatamente o mesmo controle de `export_private_keys`, reautenticação e auditoria.

### 5. Chaves operacionais do servidor (`master.key`, `backup.key`, `sync.group_secret`)

- Exclusivas do **Administrador Global**.
- **Inspeção (`GET /api/v1/keys/system`):** retorna apenas metadados não sigilosos:
  - `master_key`: fingerprint truncado do verificador (nunca a chave), data de última rotação/mtime, contagem de segredos cifrados no banco;
  - `backup_key`: se está configurada (`configured: true|false`), origem (`config`/`env`), fingerprint SHA-256 truncado de verificação (nunca o valor);
  - `group_secret`: se há `previous` configurado (rotação em andamento), quantos pares autenticam com o segredo atual vs anterior (`008`).
- **Gerador criptográfico (`POST /api/v1/keys/system/generate-secret`):** gera e devolve uma única vez segredos de 32 bytes em hex/Base64 para uso como `backup.key` ou `sync.group_secret` (nunca gravado em log).
- **Rotação de `master.key` (`POST /api/v1/keys/system/rotate-master-key`):** operação local atômica em transação exclusiva: gera nova `master.key` (ou aceita chave de 32 bytes fornecida), re-cifra todos os itens sigilosos do SQLite e o verificador, atualiza `master.key` com `fsync` + rename atômico e zera a chave antiga em memória (`clear()`). Exige confirmação explícita e backup recente (ou flag `force`).
- **Atualização assistida de `sync.group_secret` / `sync.group_secret_previous`:** quando o servidor opera com arquivo de segredos gerenciado (opcional em `016`), permite aplicar a troca em 3 passos de [008](008-sincronizacao.md) via API/Web/MCP; quando o segredo vem de variável de ambiente imutável ou arquivo somente leitura, a API responde `409 read_only_secret_source` com instruções claras para atualização externa.

### 6. Segurança para Tokens de API e MCP

Para conciliar a gestão total de chaves via API e MCP com a proteção contra tokens comprometidos e *prompt injection* em agentes de IA:

1. **Capacidades explícitas e opt-in no token (`010`):**
   - `manage_keys` (`bool`, padrão `false`): autoriza o token (na API HTTP e no MCP) a criar, importar, rotacionar, alterar e revogar chaves dentro do papel e das zonas/escopo da conta. Sem esta flag, o comportamento restritivo atual (`D-0053`) permanece intacto.
   - `export_private_keys` (`bool`, padrão `false`): autoriza exclusivamente operações de exportação de material privado (DNSSEC, TSIG, TLS/ACME). Mesmo um token de administrador global **não** exporta chaves privadas sem esta flag explícita.
2. **Interruptor global de servidor para MCP (`016`):**
   - `mcp.key_management`: `disabled` | `lifecycle` *(padrão)* | `full` (inclui `export_private_keys`).
   - Em `lifecycle`, ferramentas MCP de exportação de material privado bruto não aparecem em `tools/list` e retornam `403`. Em `full`, ficam disponíveis somente para tokens com `export_private_keys: true`.
3. **Confirmação explícita em operações destrutivas e sensíveis no MCP:**
   - Todas as ferramentas de escrita/exportação de chaves no MCP levam `DestructiveHint: true` (ou anotação equivalente), exigem parâmetros explícitos de confirmação (`confirm_target`) e nunca incluem valores de registros DNS na definição de `tools/list`.
4. **Auditoria obrigatória (`004`, `014`):**
   - Toda geração, importação, exportação, rotação, instalação TLS ou revogação gera evento de auditoria de severidade `security` contendo: conta, tipo de credencial (`session`/`token`/`mcp`), ID do token (se aplicável), IP, categoria da chave, zona/ID/`key_tag`/fingerprint, formato de exportação (se houver) e resultado — **jamais** o material da chave ou passphrase.

## Interfaces e contratos

### API HTTP (`/api/v1`)

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET /keys` | resumo unificado de todas as chaves visíveis (DNSSEC, TSIG, TLS e sistema) | leitor / editor / admin (filtrado pelo escopo) |
| `GET /keys/dnssec` | listar chaves DNSSEC de todas as zonas visíveis | leitor (filtrado por zona) |
| `POST /zones/{zone}/dnssec/keys/import` | importar chave privada DNSSEC (PEM/BIND) | admin da zona + `manage_keys` (se token) |
| `POST /zones/{zone}/dnssec/keys/{id}/export` | exportar chave privada DNSSEC (cifrada/PEM/BIND) | admin da zona + senha recente (sessão) ou `export_private_keys` (token) |
| `GET /keys/tsig` | listar chaves TSIG de todas as zonas visíveis | editor da zona (filtrado por zona) |
| `POST /zones/{zone}/tsig-keys` | criar ou importar chave TSIG (campo opcional `secret`) | editor da zona + `manage_keys` (se token) |
| `PUT /zones/{zone}/tsig-keys/{id}` | atualizar escopo/regras/expiração de chave TSIG | editor da zona + `manage_keys` (se token) |
| `POST /zones/{zone}/tsig-keys/{id}/rotate` | rotacionar segredo de chave TSIG | editor da zona + `manage_keys` (se token) |
| `POST /zones/{zone}/tsig-keys/{id}/export` | exportar segredo TSIG (Base64/BIND) | editor da zona + senha recente ou `export_private_keys` |
| `GET /keys/tls` | inspecionar certificado TLS ativo, cadeia pública, fingerprint e estado ACME | administrador global |
| `PUT /keys/tls/certificate` | instalar/atualizar par certificado + chave privada (ou concluir CSR) com hot-reload | administrador global + `manage_keys` (se token) |
| `POST /keys/tls/csr` | gerar nova chave privada pendente no servidor e retornar CSR PEM | administrador global + `manage_keys` (se token) |
| `POST /keys/tls/export` | exportar chave privada TLS ou conta ACME | administrador global + senha recente ou `export_private_keys` |
| `POST /keys/tls/acme/renew`, `POST /keys/tls/acme/roll-account-key` | renovar certificado ou rotacionar chave de conta ACME | administrador global + `manage_keys` (se token) |
| `GET /keys/system` | status e fingerprints das chaves operacionais locais (`master.key`, `backup.key`, `group_secret`) | administrador global |
| `POST /keys/system/generate-secret` | gerar segredo criptográfico de 32 bytes | administrador global + `manage_keys` (se token) |
| `POST /keys/system/rotate-master-key` | re-cifrar banco local sob nova `master.key` | administrador global + senha recente ou `manage_keys` |

### Interface Web (`011`)

- Nova seção dedicada **Keys** no menu principal, com abas: **DNSSEC Keys**, **TSIG Keys**, **Server TLS & ACME**, **System Keys** e, a partir da F23 ([025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`), **Zone Certificates** (inventário global de certificados por zona/registro + contas ACME compartilhadas) e **Managed Keys** (cofre completo de chaves privadas identificadas e versionadas cobrindo toda a suíte assimétrica clássica e PQC: ML-DSA, SLH-DSA, ML-KEM, Composite ML-DSA, RSA 2048–16384 com padrão 4096, ECDSA/OpenSSL, Ed25519, Ed448, X25519/X448), exibindo apenas as abas permitidas ao usuário.
- Ações por zona (`DnssecPage` e `TsigKeysPage`) ganham botões de **Import key**, **Export key** (com diálogo de reautenticação e passphrase opcional/padrão), **Edit scope** e **Rotate**.
- Tela **Server TLS & ACME** com upload/cola de PEM, gerador de CSR em 1 clique, cópia do fingerprint SHA-256 para pinning XoT/XoQ, renovação ACME e rotação da chave de conta ACME.

### Servidor MCP (`012`)

Novas ferramentas (expostas em `tools/list` somente conforme o papel do token, `manage_keys`/`export_private_keys` e `mcp.key_management`):

- **DNSSEC:** `list_dnssec_keys`, `manage_dnssec`, `import_dnssec_key`, `export_dnssec_key`.
- **TSIG:** `list_tsig_keys`, `create_tsig_key`, `import_tsig_key`, `update_tsig_key`, `rotate_tsig_key`, `delete_tsig_key`, `export_tsig_key`.
- **TLS / ACME:** `get_tls_status`, `install_tls_certificate`, `generate_tls_csr`, `export_tls_key`, `renew_acme_certificate`, `roll_acme_account_key`.
- **Sistema:** `get_system_keys_status`, `generate_secret`, `rotate_master_key`.

## Dados

Ver [004-dados-e-retencao.md](004-dados-e-retencao.md):

- Par certificado + chave privada TLS gerenciado pela interface (`<data_dir>/tls/managed.pem`, `managed.key.enc`): local, vital até substituição ou remoção.
- Chave privada TLS pendente de CSR (`<data_dir>/tls/pending-csr.key.enc`): local, expurgo automático após 30 dias na limpeza diária (ou imediatamente ao concluir/cancelar).
- Eventos de auditoria de importação, exportação e rotação de chaves: 1 ano (tabela `audit`, sem material privado).

## Critérios de aceite

- [ ] Uma chave DNSSEC gerada no BIND (ECDSA P-256, P-384, Ed25519, Ed448 e RSA 2048) pode ser importada via Web, API e MCP e passa a assinar a zona produzindo o mesmo `key_tag` e `DS` validado por resolvedor independente.
- [ ] A exportação de chave privada DNSSEC/TSIG/TLS é recusada sem reautenticação (sessão) ou sem `export_private_keys: true` (token/MCP), sempre grava auditoria e nunca vaza material privado nos logs da suíte.
- [ ] O upload de um novo par certificado + chave privada TLS e o fluxo `generate-csr` → `install-certificate` recarregam HTTPS, DoH, DoT e DoQ a quente sem derrubar conexões em andamento.
- [ ] Tokens sem `manage_keys: true` continuam estritamente bloqueados em operações de chaves na API e no MCP (regressão de `D-0053`).
- [ ] `rotate-master-key` re-cifra todos os segredos do SQLite de forma atômica, mantém o servidor íntegro após reinício e zera a chave antiga em memória.

## Fora de escopo

- Integração com HSM físico (PKCS#11) ou cofres externos (Vault/KMS) — continua rejeitada por `D-0035`.
- Separação automática KSK/ZSK ou RFC 5011 — continua fora de escopo por `D-0014` e `D-0059`.
- Sincronização automática do certificado TLS do servidor entre nós via P2P (cada nó possui hostname/certificado próprio; o operador pode instalar via API/MCP em cada nó).

## Decisões relacionadas

D-0011, D-0012, D-0013, D-0014, D-0029, D-0035, D-0053, D-0059, D-0064, D-0067, D-0071 (emendada por D-0074), D-0074
