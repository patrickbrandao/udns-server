# 025 — Certificados automáticos por zona/registro, suíte assimétrica completa e criptografia pós-quântica (PQC)

Status: aprovada (fase F23, versão `0.20.0`, aprovada pelo usuário em 2026-12-31 — D-0074)
Depende de: 000, 003, 004, 005, 006, 007, 008, 009, 010, 011, 012, 013, 014, 016, 020, 022

## Contexto

Com a reabertura formal de `D-0006` e emenda a `D-0029`, `D-0039` e `D-0071` via **`D-0074`**, o `udns-server` passa a atuar também como emissor automatizado (via cliente ACME nativo em `dns-01`, `dns-account-01` e `dns-persist-01`), repositório versionado e distribuidor seguro de certificados TLS e chaves privadas assimétricas para os domínios hospedados — cobrindo tanto o certificado principal da zona (`[zone, *.zone]`) quanto certificados específicos marcados diretamente em registros (ex.: `mail.example.com`) e certificados enviados manualmente (validade curta ou comprados de 1+ ano).

Ao mesmo tempo, a indústria converge para dois marcos entre 2026 e 2027:
1. **Ciclos curtos obrigatórios (CA/B Forum Ballot SC-081v3):** redução da validade máxima de certificados públicos TLS de 200 dias (mar/2026) para 100 dias (mar/2027) e 47 dias (mar/2029), somada à desconfiança de CAs intermediárias ECDSA P-256 no Chrome em 15/03/2027 e à validação MPIC com 6–7 perspectivas.
2. **Transição Pós-Quântica (PQC):** publicação das RFCs finais **9881** (ML-DSA), **9909** (SLH-DSA), **9935** (ML-KEM), **10073** (Composite ML-DSA) e **9964** (JWS ML-DSA), suporte nativo em Go `1.27.5` (`crypto/mldsa`, `crypto/mlkem`, `crypto/x509`) e `github.com/cloudflare/circl` (já em `go.mod`, sem novas dependências externas — `D-0024`), além da adoção imediata em CAs privadas/ACME (`EJBCA 9.9`, `step-ca v0.31+`, `DigiCert Private PQC`), contas ACME ML-DSA em produção (`Google Trust Services`) e *Merkle Tree Certificates (MTCs)* em 2027.

Esta especificação adota o princípio de **configuração com padrões simples e seguros, sem amarras hard-coded**: todo comportamento operacional e toda camada extra de segurança nasce com um valor padrão direto e útil, mas pode ser personalizado pelo operador no `config.yaml` ou pelo dono do domínio na zona/chave/certificado.

As especificações individuais e atualizáveis semanalmente de cada provedor ACME DNS-01 e dos padrões PQC vivem em [specs/acme-providers/README.md](acme-providers/README.md).

## Requisitos

- RF-01: emitir, renovar e revogar automaticamente certificados TLS via ACME (`dns-01` padrão, mais `dns-account-01` e `dns-persist-01` opcionais) para zonas `primary` diretas (não reversas e ativas) e para registros individuais marcados para possuir certificado próprio.
- RF-02: herdar `zone_certificates.default_enabled` (padrão `false`) na criação de novas zonas `primary` diretas, permitindo ativação manual pelo administrador ou dono do domínio, ou ativação automática global quando configurado pelo operador.
- RF-03: gerar por padrão **`[zone, *.zone]`** (`include_apex: true`, `include_wildcard: true`) no certificado principal da zona, permitindo desmarcar apex/wildcard e adicionar `extra_sans` pertencentes à própria zona.
- RF-04: permitir marcar registros individuais (ex.: `mail.example.com`) para possuir certificado dedicado diretamente na criação/edição do registro; quando a zona tem certificados DNS-01 habilitados, qualquer editor com poder de edição sobre aquele registro na view padrão (`@default`, respeitando `record_rules` de `022`) pode pedir, renovar, subir e baixar o certificado daquele registro sem acesso à configuração global.
- RF-05: oferecer gestão completa de **chaves privadas identificadas e versionadas** (criação no sistema e upload de chaves pré-existentes), cobrindo toda a suíte assimétrica clássica, DNSSEC, OpenSSL e PQC (ML-DSA, SLH-DSA, ML-KEM, Composite ML-DSA, RSA 2048–16384 com padrão 4096 bits, ECDSA P-224/256/384/521 e curvas OpenSSL, Ed25519, Ed448, X25519/X448), usando exclusivamente Go `1.27.5` stdlib e `circl` já presente no `go.mod` (`D-0024`).
- RF-06: associar cada certificado a uma chave privada identificada; por padrão reutilizar a mesma chave nas renovações (`rotate_on_renew: false`) e, quando a rotação estiver ativa (ou disparada manualmente / exigida pela CA), criar versões numeradas (`v1`, `v2`, ...) mantendo a última versão como oficial.
- RF-07: suportar **upload manual** de certificados já obtidos (curta validade ou comprados de 1 ano ou mais), casados automaticamente com uma chave identificada do cofre ou enviados com a própria chave privada, distribuídos pela mesma API, hashes, P2P e CLI.
- RF-08: garantir atomicamente que toda requisição de download dos arquivos recentes entregue artefatos **amarrados entre si pela mesma chave privada** (`privkey.pem`, `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`, `SHA256SUMS` + `ETag`/`If-None-Match` → `304`).
- RF-09: disponibilizar na API, na Web UI e no MCP acesso a **todas as chaves e certificados anteriores**, com retenção configurável em `retention.certificates` (padrão **`5 anos`**, faixa permitida de **`90 dias` a `30 anos`**), nunca expurgando a versão oficial ativa.
- RF-10: permitir download da chave privada **sem senha** por padrão para usuários e tokens API/MCP autorizados, tornando configuráveis (nunca hard-coded) a exigência de reautenticação na Web, a cifragem obrigatória na exportação e a exigência de capacidades especiais de token.
- RF-11: realizar verificação prévia de `CAA` e de delegação global antes de criar ordens na CA (evitando consumo de rate limit), usando por padrão um **resolvedor interno iterativo próprio** (`internal/dns` + root hints, sem abrir recursão externa), com opção configurável para **resolvedores públicos/customizados** (`1.1.1.1`, `8.8.8.8`, `9.9.9.9` ou corporativo) ou `disabled` (CA interna).
- RF-12: suportar múltiplos perfis nomeados de provedores ACME no `config.yaml` (EAB `HS256`, `ca_bundle_file`, ACME Profiles, ARI RFC 9773 best-effort, `keyChange`, `revokeCert`, conta ACME compartilhada cifrada no cluster) aderentes aos dossiês de [specs/acme-providers/](acme-providers/README.md).
- RF-13: coordenar emissão e renovação em cluster multi-master P2P (`D-0010`) por eleição determinística (*rendezvous hashing*) e quórum configurável (`require_quorum: true` padrão), sincronizando metadados, históricos e chaves privadas cifradas via protocolo P2P **`v5`** compatível com nós `v4` (`D-0034`).
- RF-14: oferecer subcomando CLI **`udns-server cert pull`** (modo único e `--watch`), telas completas na Interface Web (`011` + `020`), ferramentas no Servidor MCP (`012`) e métricas Prometheus (`014`).
- RNF-01: manter **zero impacto no hot path DNS** (chaves, certificados e histórico de 5–30 anos ficam apenas no SQLite e são lidos sob demanda pela API/MCP/cert-manager, preservando 10.000 qps, p99 ≤ 5 ms e limite de 256 MB RAM do contêiner).
- RNF-02: nunca vazar chaves privadas em logs, histórico de zona (`change`), métricas ou respostas de listagem, mantendo cifragem AES-256-GCM com `master.key` (`D-0035`) e zeragem `clear()` em memória (`D-0064`).

## Comportamento

### 1. Suíte Assimétrica Completa, PQC e Cofre de Chaves Privadas Identificadas

O `udns-server` implementa um pacote unificado de criptografia assimétrica (reutilizando apenas biblioteca padrão do Go `1.27.5` e `github.com/cloudflare/circl` já presente no `go.mod`, sem violar `D-0024`) capaz de **gerar, validar, importar, versionar, assinar CSRs PKCS#10, assinar JWS ACME e exportar** chaves privadas de toda a suíte abaixo:

| Família | Identificadores suportados | Padrão / RFC | Uso principal | Biblioteca Go |
|---|---|---|---|---|
| **ML-DSA (PQC Assinatura)** | `ml-dsa-44`, **`ml-dsa-65`**, `ml-dsa-87` | FIPS 204, RFC 9881 (X.509/PKCS#8), RFC 9964 (JWS) | Certificados TLS PQC (EJBCA, `step-ca v0.31+`, DigiCert Private, MTC 2027), contas ACME PQC (GTS, `step-ca`, LE staging), cofre | stdlib Go 1.27 (`crypto/mldsa`, `crypto/x509`) |
| **SLH-DSA (PQC Hash-Based)** | `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f`, `slh-dsa-sha2-192s`, `slh-dsa-sha2-192f`, `slh-dsa-sha2-256s`, `slh-dsa-sha2-256f`, `slh-dsa-shake-128s`, `slh-dsa-shake-128f`, `slh-dsa-shake-192s`, `slh-dsa-shake-192f`, `slh-dsa-shake-256s`, `slh-dsa-shake-256f` | FIPS 205, RFC 9909 (X.509/PKCS#8) | Certificados PQC stateless (EJBCA 9.3+, PKI privada), CSR PKCS#10 próprio, cofre | `github.com/cloudflare/circl/sign/slhdsa` |
| **Composite ML-DSA (PQC Híbrido)** | Todas as 18 combinações da RFC 10073 (ex.: `mldsa44-ecdsa-p256-sha256`, `mldsa65-ecdsa-p384-sha512`, `mldsa65-rsa4096-pss-sha512`, `mldsa65-ed25519-sha512`, `mldsa87-ecdsa-p384-sha512`, `mldsa87-ed448-shake256`, `mldsa87-ecdsa-p521-sha512`, etc.) | RFC 10073 (`1.3.6.1.5.5.7.6.37..54`) | Certificados híbridos (EJBCA 9.5+, PKI privada), CSR PKCS#10 próprio, cofre | stdlib Go 1.27 + `circl` |
| **ML-KEM (PQC Encapsulamento)** | `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` *(+ `xwing` híbrido opcional no cofre)* | FIPS 203, RFC 9935 (PKCS#8/SPKI) | Cofre de chaves privadas, distribuição/exportação OpenSSL 3.5+ *(não assina CSR PKCS#10)* | stdlib `crypto/mlkem` (768/1024) + `circl/kem/mlkem` (512) |
| **ECDSA (NIST + OpenSSL)** | `ecdsa-p224`, `ecdsa-p256`, **`ecdsa-p384`**, `ecdsa-p521`; importação/preservação de curvas OpenSSL nomeadas (`brainpoolP256r1`, `brainpoolP384r1`, `brainpoolP512r1`) | RFC 5480, RFC 5915, RFC 5639 | Certificados TLS públicos/privados (`P-384` padrão WebPKI 2026), contas ACME (`ES256`/`ES384`), DNSSEC (`13`/`14`), cofre | stdlib `crypto/ecdsa` + parser ASN.1 PKCS#8 |
| **RSA** | `rsa-2048`, `rsa-3072`, **`rsa-4096` *(padrão RSA)***, `rsa-8192`, e opcional até **`rsa-16384`** *(alinhado a `OPENSSL_RSA_MAX_MODULUS_BITS` no OpenSSL 3.5–4.1)* | RFC 8017, RFC 5702 | Certificados TLS (`2048–4096` WebPKI pública; até `8192` em `step-ca`/Vault/EJBCA; até `16384` em PKI privada/upload manual), contas ACME (`RS256`), DNSSEC (`8`/`10` até 4096), cofre | stdlib `crypto/rsa` |
| **EdDSA (Edwards)** | `ed25519`, `ed448` | RFC 8032, RFC 8410, RFC 8080 | Certificados privados (`step-ca`, Vault, EJBCA), contas ACME (`EdDSA` em `step-ca`), DNSSEC (`15`/`16`), cofre | stdlib `crypto/ed25519` + `circl/sign/ed448` |
| **XDH (Montgomery)** | `x25519`, `x448` | RFC 7748, RFC 8410 | Cofre de chaves privadas OpenSSL/troca de chaves *(não assina CSR PKCS#10)* | stdlib `crypto/ecdh` + `circl/dh/x448` |

#### Regras de escolha padrão de algoritmo (`auto` vs explícito) e RSA
- **Escolha inteligente (`auto`, padrão configurável em `zone_certificates.default_key_algorithm`):**
  - Quando o perfil ACME declara suporte a PQC folha (ex.: `ejbca`, `step-ca v0.31+`, `digicert-private-pqc` ou `pqc_leaf_supported: true` no perfil): seleciona **`ml-dsa-65`** (ou `ml-dsa-87` se configurado como preferência Categoria 5 / CNSA 2.0).
  - Quando o perfil ACME é WebPKI pública (Let's Encrypt, Google Trust Services, ZeroSSL, DigiCert Public, Sectigo Public, SSL.com, GlobalSign, HARICA, Actalis) enquanto ML-DSA/MTC público não estiver habilitado no perfil: seleciona **`ecdsa-p384`** (maior nível de segurança clássico universalmente aceito por todas as CAs públicas em 2026–2027, inclusive compatível com o corte Chrome P-256 em 15/03/2027).
  - **Chaves de conta ACME (`account_key_algorithm: "auto"`):** seleciona **`ml-dsa-65`** (ou `ml-dsa-44` quando indicado pelo perfil, como Let's Encrypt staging) nos provedores que suportam JWS ML-DSA RFC 9964 (`kty: "AKP"`, como GTS e `step-ca v0.31+`), e **`ecdsa-p384`** (`ES384`, com fallback `ecdsa-p256` se configurado) nos demais.
- **Família RSA:** sempre que o usuário selecionar RSA sem informar tamanho (ou usar o atalho `rsa`), o padrão é **`rsa-4096`**. Tamanhos `rsa-2048`, `rsa-3072`, `rsa-4096` e `rsa-8192` são gerados e aceitos diretamente; `rsa-8192` e `rsa-16384` (geração opcional condicionada a `keys.allow_rsa_16384_generate: true` por custo de CPU, upload sempre aceito) emitem aviso claro na UI/API caso o perfil ACME selecionado imponha teto menor (ex.: `4096` em CAs públicas ou `8192` em Vault/EJBCA).
- **Interoperabilidade PKCS#8 PQC (RFC 9881, RFC 9909, RFC 9935, RFC 10073 e OpenSSL 3.5–4.1):**
  - **Leitura/Importação:** aceita `PRIVATE KEY` (PKCS#8 não cifrado), `ENCRYPTED PRIVATE KEY` (PBES2 com `passphrase` opcional), `RSA PRIVATE KEY` (PKCS#1), `EC PRIVATE KEY` (SEC1) e BIND v1.3 (`Private-key-format: v1.3`). Para ML-DSA e ML-KEM, aceita todas as três variantes ASN.1 `CHOICE` da RFC 9881/9935 e OpenSSL (`seed` / `seed-only`, `expandedKey` / `priv-only` e `both` / `seed-priv`), validando rigorosamente bit-a-bit que `KeyGen(seed) == expandedKey` quando `both` for importado (rejeitando divergências). Para Composite ML-DSA (RFC 10073), aceita a concatenação normativa `mldsaSeed || tradSK`.
  - **Escrita/Exportação:** gera `PRIVATE KEY` (PKCS#8 texto claro) usando **`seed` (`seed-only`) por padrão** para ML-DSA e ML-KEM (recomendação RFC 9881/9935, compatível com Go 1.27 e OpenSSL 3.5+), aceitando opcionalmente o parâmetro `pqc_format: seed | expanded | both`.
- **Relação com DNSSEC (`006` / `020`):** chaves gerenciadas marcadas com uso `dnssec` continuam respeitando estritamente os algoritmos ativos da `D-0059` (`8`, `10`, `13`, `14`, `15`, `16`; RSA 2048/3072/4096) ao serem vinculadas a DNSSEC, enquanto o cofre unificado permite visualizar, criar, importar, versionar e exportar tanto chaves DNSSEC/TSIG quanto chaves TLS/PQC/OpenSSL no mesmo painel.

### 2. Chaves Privadas Identificadas, Versionamento e Amarração Atômica

Cada chave privada cadastrada no sistema pertence a uma **Chave Identificada (`ManagedKey`)**:
- **Identificação:** escopo por zona (`zone`, `key_id` — slug `^[a-z0-9][a-z0-9_-]{0,62}$`, ex.: `default` para o par `zone` + `*.zone`, ou `mail-key`, `edge-pqc`) ou global/tenant (administrador global).
- **Cadastro e associação:**
  - Quando `auto_certificate` é ativado pela primeira vez na zona sem informar `key_id`, o sistema cria automaticamente a chave identificada **`default`** naquela zona, devidamente associada a `[zone, *.zone]` (constando visivelmente no cadastro de chaves da zona).
  - O usuário pode criar chaves novas antes ou durante a configuração, fazer upload de chave privada pré-existente, ou escolher uma **chave identificada diferente** para um registro específico (ex.: `mail.example.com` usando `mail-key` enquanto o wildcard usa `default`).
- **Política de rotação e versionamento (`rotate_on_renew`):**
  - **`rotate_on_renew: false` *(padrão)*:** nas renovações ACME, o sistema gera o CSR com a **mesma versão oficial atual** da chave identificada (preservando DANE/TLSA e estabilidade de chave no cadastro).
  - **`rotate_on_renew: true` (ou rotação manual `POST /zones/{zone}/keys/{key_id}/rotate`):** gera uma **nova versão numerada (`version = current_version + 1`)** na mesma chave identificada (mantendo o algoritmo configurado ou aplicando um novo algoritmo informado na rotação).
  - **Conciliação automática com CAs que vedam reuso (ex.: Google Trust Services CP/CPS §4.6.1) ou após `keyCompromise`:** cada perfil ACME possui a opção configurável `auto_rotate_on_ca_reject` (padrão **`true`**). Quando a política do provedor proíbe reuso de chave folha ou a CA rejeita a ordem com `badPublicKey` / recusa de reuso (ou após revogação por `keyCompromise`), o sistema cria automaticamente a versão `vN+1` da mesma chave identificada, registra o motivo em auditoria/metadados e conclui a emissão sem derrubar o serviço. Se o operador configurar `auto_rotate_on_ca_reject: false`, o certificado entra em estado `error` com diagnóstico explícito aguardando ação manual.
  - **Versão oficial e amarração atômica:**
    - A última versão ativa promovida (`current_version`) é sempre a **oficial** da chave identificada.
    - Durante uma renovação com nova versão de chave (`vN+1`), a nova versão nasce em estado `staged` (ainda não oficial) até a CA emitir o certificado e o servidor validar X.509 + correspondência criptográfica `cert.PublicKey == key(vN+1).PublicKey`.
    - Somente após validação completa, um **único lote atômico no SQLite** grava a nova versão do certificado (`cert_version = M+1`, apontando para `(key_id, key_version = N+1)`), promove `vN+1` a oficial e preserva `(cert_version = M, key_version = N)` no histórico!
    - Consequentemente, **todo download dos arquivos recentes (`/certificate/*`, `/certificates/{id}/*`, `cert pull`) devolve sempre o conjunto consistente e amarrado entre si pela mesma chave privada** — nunca mistura certificado novo com chave antiga nem vice-versa.

### 3. Escopo de Certificados: Zona Principal, Registros Individuais e Upload Manual

Uma zona `primary` direta (não reversa, não `secondary`/`catalog`, `disabled: false`) pode possuir **múltiplos certificados** (`ZoneCertificate`), identificados por `cert_id` (slug `^[a-z0-9][a-z0-9_.-]{0,127}$`):

#### A. Certificado principal da zona (`cert_id = "default"`, `scope = "zone"`)
- **Ativação na criação de zona:** herda `zone_certificates.default_enabled` do `config.yaml` (padrão **`false`**). Na criação da zona via API/Web/MCP, o criador pode marcar ou desmarcar explicitamente `auto_certificate: true|false` (sobrescrevendo o padrão global).
- **SANs padrão:** **`[zone, "*." + zone]`** (`include_apex: true`, `include_wildcard: true`). Ambos os flags são configuráveis por zona e no `config.yaml` (`zone_certificates.default_include_apex`, `zone_certificates.default_include_wildcard`), além de `extra_sans` (lista opcional de FQDNs ou wildcards pertencentes à própria zona, ex.: `*.api.example.com`, respeitando o teto do perfil ACME e o limite configurável `zone_certificates.max_sans_per_cert`, padrão `25`).
- **Habilitação de certificados DNS-01 na zona (`dns01_enabled`):** além do certificado principal, a configuração de certificados da zona expõe a flag `dns01_enabled` (automaticamente `true` quando o certificado principal ACME está ativo, ou ativável independentemente pelo `zone_admin`/admin para permitir certificados por registro mesmo sem wildcard global).

#### B. Certificados específicos por registro (`scope = "record"`)
- **Marcação direta no registro:** ao criar ou editar um conjunto de registros (`RRset`, ex.: `mail.example.com` tipo `A`, `AAAA`, `CNAME`, `SVCB`, `HTTPS`, etc.) na view padrão (`@default`), os metadados do registro (`RRsetMeta`, `007`) aceitam a opção **`auto_certificate: true`** (e campos opcionais `certificate_key_id`, `certificate_profile`, `certificate_extra_sans` restritos a subnomes permitidos). Também pode ser criado/gerenciado diretamente via `/api/v1/zones/{zone}/certificates`.
- **Poder self-service do editor do registro (sem acesso à configuração global):**
  - Se a zona tiver certificados DNS-01 ativos (`dns01_enabled: true` ou certificado principal ACME ativo), **qualquer usuário ou token com permissão de edição sobre aquele registro na view padrão `@default`** (respeitando estritamente `record_rules` de `022`) ganha automaticamente poder para:
    1. ativar/desativar o certificado dedicado daquele registro (SAN padrão `[owner_fqdn]`, ex.: `["mail.example.com"]`);
    2. escolher a chave identificada da zona ou criar/subir uma chave privada dedicada para aquele registro;
    3. fazer upload de certificado manual para aquele registro;
    4. disparar rechecagem/renovação e baixar os arquivos (`privkey.pem`, `cert.pem`, `fullchain.pem`, `chain.pem`, `pubkey.pem`, `SHA256SUMS`) e o histórico daquele registro.
  - **Limites de proteção multi-tenant:**
    - Um editor restrito por `record_rules` a `mail.example.com` só pode solicitar certificado para `mail.example.com` (nunca `*.example.com`, nunca `example.com`, nunca outro host fora das suas `record_rules`);
    - Usuários sem permissão na view padrão (`@default`) recebem `403 view_access_denied` (pois `_acme-challenge` público opera na view padrão);
    - Respeita `max_zone_certificates` no Tenant (`022`) e o teto configurável por zona (`zone_certificates.max_certs_per_zone`, padrão `50`);
    - Se o registro DNS for excluído, o certificado deixa de renovar automaticamente (muda para `paused_record_deleted`) preservando o último certificado válido e todo o histórico até ação explícita ou expiração da retenção.

#### C. Upload manual de certificados já obtidos (`mode = "manual"`)
- Tanto no certificado principal da zona quanto em qualquer certificado por registro, o usuário autorizado pode fazer **upload de um certificado já obtido** (gerado externamente com validade curta ou comprado com validade de 1 ano ou mais):
  - **Com chave já cadastrada no cofre:** envia apenas a cadeia PEM (`cert_pem` / `fullchain_pem`); o servidor identifica automaticamente a `(key_id, key_version)` correspondente no cofre (ou valida contra o `key_id` informado), conferindo correspondência criptográfica exata da chave pública;
  - **Com par completo:** envia certificado + chave privada PEM (texto claro ou cifrada com passphrase opcional); o servidor importa a chave como nova chave identificada (ou nova versão `vN+1` da chave selecionada), valida integridade X.509, SANs pertencentes à zona e correspondência chave ↔ certificado, gera `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`, `SHA256SUMS` e `ETag`, e replica via P2P `v5`.
  - Aceita certificados de qualquer algoritmo da suíte (inclusive RSA 8192/16384, Ed25519, Ed448, ML-DSA, SLH-DSA e Composite ML-DSA). Certificados já expirados são recusados salvo flag explícita `allow_expired: true` (útil para arquivamento histórico).
  - Permite alternar posteriormente entre `mode: "manual"` e `mode: "acme"` preservando todo o histórico de versões anteriores.

### 4. Fluxo Automático ACME, Verificação Prévia de CAA e Delegação (Resolvedor Interno Padrão)

Quando um certificado em `mode: "acme"` está ativo (`enabled: true`) e precisa emitir ou renovar:

1. **Verificação local de `CAA` (RFC 8659 + RFC 8657):**
   - Antes de abrir ordem na CA, inspeciona os registros `CAA` efetivos da zona (considerando herança de grupos `021` e hierarquia até o apex).
   - Se existirem `CAA` na zona que bloqueiem `issue` ou `issuewild` (ou `validationmethods`/`accounturi`) para o `caa_identity` do perfil ACME escolhido (ex.: `letsencrypt.org`, `sectigo.com` para ZeroSSL/Sectigo, `pki.goog` para GTS, `digicert.com`, `ssl.com`, `harica.gr`), o certificado entra em estado **`caa_blocked`** com diagnóstico exato (inclusive alertando peculiaridades conhecidas, como ZeroSSL exigir `sectigo.com` e DigiCert exigir `issue` junto de `issuewild`) e **não chama a CA**.
2. **Sonda de delegação global anti-rate-limit (`delegation_check`):**
   - Evita gastar cota de *Failed Validation* / *Pending Authorizations* da CA enquanto o domínio ainda não aponta para este cluster.
   - **Modos configuráveis em `zone_certificates.delegation_check.mode` (e sobrescrevíveis por perfil ACME):**
     - **`iterative` *(padrão)* — Resolvedor interno iterativo próprio:** executa caminhada iterativa a partir dos **root hints IANA embutidos** (configuráveis/atualizáveis via `delegation_check.root_hints_file`) usando exclusivamente o codec DNS próprio (`internal/dns`, zero biblioteca externa `D-0024`), sobre UDP/TCP IPv4/IPv6 com limite rígido de saltos (máx. 16), tempo (padrão `10s`) e validação de ausência de `SERVFAIL`/laço. **Importante:** trata-se de cliente de saída estritamente interno para checagem ACME; o `udns-server` **nunca** abre serviço de recursão nem cache para consultas recebidas na porta DNS (`000`).
     - **`resolvers` *(opcional)* — Resolvedores públicos ou corporativos configuráveis:** consulta a lista configurada em `delegation_check.resolvers` (padrão sugerido quando escolhido: `["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"]`, ou resolvedor corporativo interno para redes privadas), exigindo consenso configurável.
     - **`disabled` *(opcional)*:** pula a verificação externa de delegação (recomendado para CAs privadas internas como `step-ca`, Vault PKI, EJBCA ou Pebble em laboratório).
   - **Critério de delegação válida:** confirma que a cadeia pública alcança os `NS` autoritativos configurados no apex da zona (ou o `SOA` correspondente sem `SERVFAIL`/DNSSEC quebrado).
   - Enquanto não estiver delegado, o certificado permanece em estado **`waiting_delegation`** com backoff exponencial configurável (padrão `30s → 1m → 5m → 15m → 1h`, teto `6h`), **sem tocar na CA**. O operador/usuário pode acionar rechecagem imediata via `POST .../renew`.
3. **Execução atômica do desafio DNS (`dns-01`, `dns-account-01` ou `dns-persist-01`):**
   - Abre a ordem ACME (com `profile` opcional conforme `draft-ietf-acme-profiles`, `replaces` quando em renovação ARI válida e sem enviar `notBefore`/`notAfter` zero-value).
   - Se a autorização já vier em `status: "valid"` (pré-validação OV/EV em DigiCert/Sectigo/HARICA ou cache de autorização), pula a gravação de TXT e segue direto para finalização.
   - Para desafios pendentes **`dns-01`** (padrão): calcula os digests e grava **todos os valores TXT simultaneamente em um único lote atômico** no `store` (origem `server`), **preservando eventuais TXTs existentes de clientes externos** no mesmo `_acme-challenge.<domínio>` (crucial para apex + wildcard, que gravam dois TXTs distintos no mesmo RRset!). Se a zona tiver DNSSEC ativo, o motor assina automaticamente.
   - Aguarda confirmação de replicação do lote em **todos os peers conectados** (`peerHave` do `sync.Engine`, satisfazendo MPIC de 6–7 perspectivas) e opcionalmente confirma a visibilidade do TXT via `delegation_check` antes de sinalizar o desafio pronto à CA.
   - Emite o CSR PKCS#10 assinado pela chave identificada (versão oficial atual ou nova versão `vN+1` em staging), finaliza a ordem respeitando `Retry-After` (nunca bloqueando goroutines com `time.Sleep` longo — reagenda via `next_attempt_at` para `Retry-After` altos de ZeroSSL/Sectigo), baixa a cadeia completa (com suporte opcional a `preferred_chain` via `Link: rel="alternate"`), valida cadeia X.509 + correspondência chave ↔ certificado, persiste atomicamente a nova versão oficial e **remove exatamente os valores TXT criados por esta execução** (inclusive em erro, cancelamento ou timeout, via limpeza garantida `defer` e varredura de órfãos na partida).
   - Extensões opcionais configuráveis por perfil: **`dns-account-01`** (`_<hash>._acme-challenge.<domínio>`, GTS e EJBCA 9.3+) e **`dns-persist-01`** (`_validation-persist.<domínio>`, GTS e Actalis).
4. **Renovação automática sem queda e ACME ARI (RFC 9773):**
   - **Proporcional à validade real:** renova automaticamente quando restar a fração configurada em `zone_certificates.renew_before_fraction` (padrão **`0.333` — 1/3 restante**, compatível com certs de 24h do `step-ca` = 8h, `shortlived` de 6d = 2d, `tlsserver` de 45d = 15d, 90d = 30d e 200d = 66d) com jitter aleatório anti-*thundering herd*.
   - **ACME ARI (RFC 9773):** habilitado por padrão (`ari_enabled: true`), usando `GET` puro não autenticado em `<renewalInfo>/<base64url(AKI)>.<base64url(DERSerial)>` (permitindo origem HTTPS distinta anunciada pelo directory confiável, como `ari.trust-provider.com` na ZeroSSL, sob proteção anti-SSRF). Opera de forma **best-effort não-fatal** (falhas `403`/`404`/`5xx` como no gateway da SSL.com ou ausência de `renewalInfo` no `step-ca`/Vault recaem silenciosamente no agendamento proporcional). Quando a CA envia `suggestedWindow`, agenda renovação dentro da janela sugerida e inclui `replaces` (com fallback limpo sem `replaces` em erro `401`/`alreadyReplaced`).
   - **Revogação explícita (`POST .../revoke`):** envia `revokeCert` (RFC 8555 §7.6) com motivo RFC 5280 configurável (`unspecified`, `keyCompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`), assinando pela conta ACME com fallback automático pela chave privada do certificado (compatibilidade SSL.com), e opção `reissue: true` que imediatamente cria versão `vN+1` da chave (obrigatório em `keyCompromise`) e emite substituto.

### 5. Perfis Nomeados de Provedores ACME e Robustez Inter-Provedores

O `config.yaml` suporta múltiplos perfis nomeados em `zone_certificates.profiles` (com um perfil padrão `letsencrypt` pronto sem exigir configuração complexa, bastando ativar `zone_certificates.enabled: true` e `accept_terms: true`):

- Cada perfil suporta:
  - `directory`: URL do Directory ACME (preservando query strings como `?chain_attributes=ecc` no GTS ou `?action=enroll` na DigiCert);
  - `email`: contato opcional (pode ser omitido na Let's Encrypt pós-2025);
  - `accept_terms`: obrigatório `true` para perfis ACME ativos;
  - `eab_kid` e `eab_hmac_key` (ou `_file`, segredo): EAB `HS256` (enviado **sempre** que configurado, mesmo se `meta.externalAccountRequired` vier `false` como na SSL.com!);
  - `ca_bundle_file`: bundle PEM de root CA privada (`step-ca`, Vault PKI, EJBCA, Pebble);
  - `acme_profile`: nome opcional de perfil `draft-ietf-acme-profiles` (ex.: `classic`, `tlsserver`, `shortlived` na LE; `standard`, `minimal` na GTS);
  - `preferred_chain`: opcional para negociar `Link: rel="alternate"`;
  - `challenge_type`: `dns-01` *(padrão)*, `dns-account-01` ou `dns-persist-01`;
  - `caa_identities`: lista opcional sobrescrevendo/complementando `meta.caaIdentities` (ex.: `["sectigo.com"]` para ZeroSSL);
  - `account_key_algorithm`: `auto` *(padrão)*, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `ecdsa-p384`, `ecdsa-p256`, `rsa-4096`, `ed25519`;
  - `default_key_algorithm`: sobrescrita opcional do algoritmo folha padrão do perfil;
  - `auto_rotate_on_ca_reject`: `true` *(padrão)*;
  - `ari_enabled`: `true` *(padrão)*;
  - `delegation_check`: sobrescrita opcional de modo/resolvedores por perfil (ex.: `disabled` para perfil `step-ca` interno enquanto o perfil `letsencrypt` usa `iterative`).
- **Compatibilidade real garantida no cliente ACME Go (extraída dos 11 dossiês em `specs/acme-providers/`):**
  1. Parser JSON tolerante a campos desconhecidos (sem `DisallowUnknownFields`, devido à chave aleatória do Boulder e extensões `meta` de GTS/DigiCert);
  2. Aceitar `HTTP 200` e `HTTP 204` em `HEAD newNonce` (SSL.com);
  3. Preservar `resp.Body` intacto em erros `4xx` para retry automático transparente de `badNonce` (até 3 tentativas) com pool de nonce serializado por conta;
  4. Tratar `HTTP 502`/`504` em HTML (Nginx da ZeroSSL) como retentáveis com backoff exponencial + jitter;
  5. Tratar `HTTP 501` em `keyChange` (`step-ca` Issue `#2906`) como `not_supported` sem retry infinito;
  6. Tratar `authz.Status == "valid"` / `order.Status == "ready"` pulando publicação de desafio (DigiCert/Sectigo/HARICA pré-validados);
  7. Em erro de challenge, criar nova ordem na próxima tentativa em vez de reacionar o mesmo challenge (divergência oficial da GTS);
  8. Não depender de `account.orders` (ausente na GTS e SSL.com);
  9. Preservar texto integral de erros `429` no campo `last_error` (retendo o link JWT de *unpause* da Let's Encrypt) e nunca fazer `time.Sleep` longo em `Retry-After` extremos (persistir `next_attempt_at`).
- **Conta ACME compartilhada por perfil no cluster:** a chave privada e a `account_url` de cada perfil ACME ficam cifradas no banco (`KindZoneCertAccount`, `master.key`) e sincronizadas via P2P `v5`, permitindo que qualquer nó eleito renove sob a mesma conta (compatível com `CAA accounturi`, EAB single-use da GTS/Sectigo e cache de autorizações), além de suportar rotação `keyChange` (RFC 8555 §7.3.5) via API/Web/MCP.

### 6. Coordenação Multi-Master P2P (`v5`), Eleição e Quórum

- **Eleição determinística sem líder central (`D-0010`):** para cada `(zone, cert_id)`, cada servidor calcula o executor entre os servidores ativos conectados + si mesmo usando *rendezvous hashing* (`SHA-256(zone || "\x00" || cert_id || "\x00" || server_id)`), vencendo o maior digest. Se o nó eleito cair ou desconectar, o próximo na ordenação assume automaticamente sem configuração manual.
- **Proteção anti-split-brain por quórum (configurável):**
  - `zone_certificates.require_quorum` (padrão **`true`**): em grupo com `N` servidores cadastrados em `KindServer`, o nó eleito só abre ordens ACME ou renova quando `(peers_conectados_sincronizados + 1) > N/2`. Assim:
    - `N = 1`: `1 > 0.5` → emite normalmente;
    - `N = 2` (ex.: `vps604` + `vps603`): `2 > 1` quando conectados → emite; se 1 cair (`1 <= 1`) → aguarda reconexão ou remoção do nó morto, evitando split-brain e duplicação na CA;
    - `N = 3`: `2 > 1.5` → emite mesmo com 1 nó fora; nó isolado (`1 <= 1.5`) não emite.
  - O operador pode definir `require_quorum: false` no `config.yaml` caso queira permitir emissão mesmo em minoria/isolamento (com aviso operacional registrado em logs e métricas).
  - *Nota:* o download de certificados já emitidos e sincronizados continua funcionando **em qualquer nó, inclusive isolado** (`D-0010`).
- **Sincronização P2P `v5` e rolling upgrade (`D-0034`):**
  - O protocolo P2P avança de `v4` para **`v5`**, mantendo convivência bidirecional com nós `v4` (`v0.19.x`).
  - Os cinco novos tipos de item versionado possuem `KindMinProtocolVersion == 5` (logo lotes que contenham esses itens não são rejeitados por nós `v4`, sendo retidos/filtrados até a atualização gradual do par, exatamente como `v3` em F19 e `v4` em F21):
    - `KindManagedKey` (`managed-key`, `Zone`, `ID = key_id`): metadados públicos da chave identificada (`algorithm`, `key_bits`, `usage`, `current_version`, `rotate_on_renew`, vínculos);
    - `KindManagedKeyVersion` (`managed-key-version`, `Zone`, `ID = key_id + ":" + version`, `private: true`): chave pública SPKI, hashes SHA-256, algoritmo, status (`staged`|`active`|`retired`|`compromised`), timestamps e material privado PKCS#8 na parte sigilosa cifrada (`Private`, `master.key`);
    - `KindZoneCertificate` (`zone-cert`, `Zone`, `ID = cert_id`): configuração (`scope`, `record_name`, `mode`, `enabled`, `profile`, `include_apex`, `include_wildcard`, `extra_sans`, `key_id`), estado operacional (`disabled`|`waiting_delegation`|`issuing`|`active`|`renewing`|`error`|`caa_blocked`|`paused_record_deleted`), `current_version`, `last_error`, `next_attempt_at`, `ari_window` e resumo/hashes da versão oficial;
    - `KindZoneCertificateVersion` (`zone-cert-version`, `Zone`, `ID = cert_id + ":" + version`): artefatos PEM públicos (`cert.pem`, `chain.pem`, `fullchain.pem`, `pubkey.pem`), referência amarrada `(key_id, key_version)`, `sans`, `issuer`, `serial`, `not_before`, `not_after`, `revoked_at`, `revocation_reason`, e todos os 6 hashes SHA-256 (`private_key_sha256`, `public_key_sha256`, `certificate_sha256`, `intermediate_sha256`, `fullchain_sha256`, `bundle_sha256`);
    - `KindZoneCertAccount` (`zone-cert-account`, `ID = profile_name`, `private: true`): `directory`, `account_url`, `email`, `algorithm`, `thumbprint` e chave privada da conta ACME na parte sigilosa cifrada (`Private`).
  - Cada versão histórica é um item individual (~4–24 KB, bem abaixo do teto de 511 KB de `007`), sincronizado incrementalmente e **nunca carregado na RAM do motor de respostas DNS**.

### 7. Histórico de Chaves e Certificados Anteriores e Retenção (`5 anos`, `90d`–`30y`)

- **Retenção configurável (`retention.certificates` / `UDNS_RETENTION_CERTIFICATES`):**
  - **Padrão:** **`5y`** (`1825d` / 5 anos).
  - **Faixa permitida:** mínimo **`90d`**, máximo **`30y`** (`10950d` / 30 anos). Valores fora dessa faixa são recusados na validação da configuração (`config check` e partida).
  - **Regra de expurgo na limpeza diária (`004`):**
    - A versão **oficial ativa** (`current_version`) de cada chave identificada e de cada certificado (e a versão de chave referenciada por qualquer certificado ainda retido no histórico!) **nunca é removida** pela rotina de retenção;
    - Versões **históricas anteriores** (`retired` / substituídas / expiradas) de certificados são purgadas localmente quando `now - replaced_or_expired_at > retention.certificates`;
    - Versões históricas de chaves privadas são purgadas somente quando **tanto** passaram de `retention.certificates` após substituição **quanto** não existe mais nenhum certificado (ativo ou histórico) apontando para aquela `(key_id, key_version)`.
- **Acesso completo ao histórico na API, Web e MCP:**
  - Listar todas as versões anteriores de certificados e chaves identificadas (paginável, incluindo `per_page=all` conforme `024`);
  - Baixar qualquer versão histórica específica (PEMs públicos, chave privada correspondente amarrada àquela versão e `SHA256SUMS`).

### 8. Controles de Segurança Configuráveis e Multi-Tenancy (`020`, `022`)

#### A. Controles configuráveis (zero hard-coded — emenda `D-0071`)
Todas as camadas extras de proteção para download/exportação de chaves privadas são **configuráveis no `config.yaml`**:

| Chave YAML | Variável `UDNS_*` | Padrão | Comportamento |
|---|---|---|---|
| `keys.require_reauth_for_download` | `UDNS_KEYS_REQUIRE_REAUTH_FOR_DOWNLOAD` | **`false`** | Quando `false`, usuário autenticado na sessão Web com permissão baixa chaves privadas (`020` e `025`) diretamente sem reconfirmação de senha. Quando `true`, exige reautenticação recente (`POST /session/reauthenticate`, janela de 5 min). |
| `keys.require_encrypted_export` | `UDNS_KEYS_REQUIRE_ENCRYPTED_EXPORT` | **`false`** | Quando `false`, download/exportação entrega PEM PKCS#8 texto claro sem passphrase por padrão (`pkcs8_pem` / `privkey.pem`), mantendo `pkcs8_encrypted_pem` com passphrase apenas como opção voluntária no pedido. Quando `true`, exige passphrase obrigatória (≥ 12 chars) em exportações de chaves privadas. |
| `keys.zone_cert_require_special_capability` | `UDNS_KEYS_ZONE_CERT_REQUIRE_SPECIAL_CAPABILITY` | **`false`** | Quando `false`, qualquer token API/MCP autorizado a gerenciar/editar o certificado ou a zona/registro (exceto tokens restritos `acme_only`) já pode baixar `privkey.pem` sem flag extra; tokens `viewer` continuam exigindo `download_zone_certificates: true`. Quando `true`, exige explicitamente `download_zone_certificates: true` em **todos** os tokens (inclusive admin/editor). |
| `keys.require_special_token_capability` | `UDNS_KEYS_REQUIRE_SPECIAL_TOKEN_CAPABILITY` | **`true`** | Controla se tokens API/MCP continuam exigindo `manage_keys`/`export_private_keys` para chaves DNSSEC/TSIG/TLS-do-servidor/sistema de `020` (padrão `true` preserva regressão de `D-0053`/`D-0071`; o operador pode pôr `false` para liberar conforme o papel normal da conta). |
| `mcp.zone_certificates_private_key` | `UDNS_MCP_ZONE_CERTIFICATES_PRIVATE_KEY` | **`true`** | Quando `true`, tokens MCP autorizados podem baixar `privkey.pem` de certificados de zona/registro e chaves de domínio de `025` sem senha. Quando `false`, o MCP retorna apenas metadados/PEMs públicos e oculta ferramentas de download de chave privada de `025`. |

#### B. Permissões granulares e Multi-Tenancy (`022`)
- **Capacidades na zona (`KindScopedPermission`):**
  - `manage_certificates`: ativar/desativar certificados da zona, configurar SANs/perfil/algoritmo, gerenciar chaves identificadas da zona, renovar, revogar e fazer upload manual. Ligada por padrão em **Administrador Global** e **`zone_admin`**; atribuível individualmente a `editor`.
  - `download_certificates`: baixar `privkey.pem` (e bundle com chave privada) dos certificados da zona e criar tokens restritos com `download_zone_certificates: true`. Ligada por padrão em **Administrador Global**, **`zone_admin`** e quem possui `manage_certificates`; atribuível individualmente a `editor`/`viewer`.
- **Self-service por registro:** quando a zona tem `dns01_enabled: true`, um `editor` com poder de edição sobre o registro `X` na view padrão `@default` (respeitando `record_rules`) recebe implicitamente permissão de gestão e download **exclusivamente** para o certificado de `scope: "record"` daquele FQDN `X` (e da chave dedicada vinculada a `X`), sem ganhar acesso ao certificado principal `*.zone` nem a outros registros.
- **Capacidade opt-in dedicada de token (`010`):** `download_zone_certificates: true` (`false` por padrão), combinável com `role: "viewer"` e lista específica de `zones` (e opcional `certificates: ["default", "mail.example.com"]`), permitindo dar a um Nginx/HAProxy/Caddy/Traefik acesso de download **apenas** ao certificado e chave do próprio domínio/host, sem permissão para alterar DNS nem ler chaves DNSSEC/TSIG!
- **Cota por Tenant (`KindTenant`):** novo campo opcional `max_zone_certificates` (0 = ilimitado), limitando quantos certificados ativos (zona + registros) o tenant pode manter simultaneamente.
- **Cabeçalhos HTTP e Auditoria:** toda resposta que entrega chave privada inclui `Cache-Control: no-store`, `Pragma: no-cache`, registra evento de auditoria `security` (com conta, credencial, token ID, IP, zona, `cert_id`/`key_id`, versão e resultado — nunca o material da chave) e zera buffers temporários com `clear()` (`D-0064`).

## Interfaces e contratos

### API HTTP (`/api/v1`)

#### Certificados da zona (atalho para o certificado principal `default` + coleção completa zona e registros)

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET /zones/{zone}/certificate` | status, validade, SANs, `key_id`/`key_version`, `cert_version` e **hashes SHA-256 dos 5 arquivos + `bundle_sha256`** (sem chave privada); suporta `ETag` / `If-None-Match` → `304` | leitor da zona |
| `GET /zones/{zone}/certificate/bundle` | JSON com todos os 5 PEMs amarrados (`private_key`, `public_key`, `certificate`, `intermediate`, `fullchain`) + hashes SHA-256 + `key_id`/`key_version`/`cert_version`; suporta `ETag` / `If-None-Match` → `304`; opcional `?encrypted=true&passphrase=...` (ou header/POST) | `download_certificates` / `download_zone_certificates` (conforme config) |
| `GET /zones/{zone}/certificate/files/{file}` | download direto (`application/x-pem-file` / `text/plain`) de `privkey.pem`, `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem` ou `SHA256SUMS`; suporta `ETag` / `If-None-Match` → `304` | leitor para arquivos públicos; permissão de download para `privkey.pem` |
| `PUT /zones/{zone}/certificate/config` | configurar `enabled`, `dns01_enabled`, `profile`, `include_apex`, `include_wildcard`, `extra_sans`, `key_id`, `key_algorithm`, `rotate_on_renew`, `acme_profile` (`If-Match`) | `manage_certificates` |
| `POST /zones/{zone}/certificate/renew` | forçar rechecagem de delegação/CAA ou renovação imediata | `manage_certificates` |
| `POST /zones/{zone}/certificate/revoke` | revogar certificado atual via ACME (`reason`, `reissue: bool`) | `manage_certificates` |
| `PUT /zones/{zone}/certificate/upload` | upload manual de certificado já obtido (com ou sem chave privada; `allow_expired` opcional) | `manage_certificates` |
| `DELETE /zones/{zone}/certificate` | remover certificado da zona (mantendo histórico se solicitado ou purgando registro ativo) | `manage_certificates` |
| `GET /zones/{zone}/certificate/history` | listar todas as versões anteriores do certificado principal (retidas por `retention.certificates`) | leitor da zona |
| `GET /zones/{zone}/certificate/history/{version}` | baixar metadados, PEMs e (com permissão de download e `?include_private=true`) chave privada amarrada daquela versão histórica | leitor / download |
| `GET /zones/{zone}/certificates` | listar todos os certificados da zona (principal + todos os certificados por registro visíveis ao chamador) | leitor da zona |
| `POST /zones/{zone}/certificates` | criar certificado para um registro específico (`scope: "record"`, `record_name`, `mode: "acme"|"manual"`, `key_id`, etc.) | `manage_certificates` ou editor autorizado do registro (quando `dns01_enabled`) |
| `GET/PUT/DELETE /zones/{zone}/certificates/{cert_id}` | ler, configurar ou remover certificado específico (`cert_id` = `default` ou slug do registro), mais sub-rotas idênticas `/bundle`, `/files/{file}`, `/renew`, `/revoke`, `/upload`, `/history`, `/history/{version}` | conforme escopo (zona ou editor do registro) |

#### Cofre de Chaves Privadas Identificadas (Suíte Assimétrica Completa) e Inventário Global

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET /zones/{zone}/keys` | listar chaves privadas identificadas da zona (algoritmo, `current_version`, `rotate_on_renew`, vínculos, sem material privado) | leitor da zona |
| `POST /zones/{zone}/keys` | criar nova chave assimétrica (qualquer algoritmo da tabela §1) ou importar chave pré-existente (`private_key_pem`, `passphrase` opcional) | `manage_certificates` ou editor do registro (chave própria) |
| `GET /zones/{zone}/keys/{key_id}` | inspecionar chave identificada, chave pública SPKI PEM, fingerprint SHA-256, política `rotate_on_renew` e lista de versões | leitor da zona |
| `PUT /zones/{zone}/keys/{key_id}` | atualizar política (`rotate_on_renew`, algoritmo padrão de próxima rotação, descrição) | `manage_certificates` / dono da chave |
| `POST /zones/{zone}/keys/{key_id}/rotate` | gerar (ou importar) nova versão `vN+1` oficial da chave identificada | `manage_certificates` / dono da chave |
| `GET /zones/{zone}/keys/{key_id}/versions` | listar todas as versões (oficial e anteriores retidas por 5 anos padrão) | leitor da zona |
| `GET /zones/{zone}/keys/{key_id}/versions/{version}/private` | baixar chave privada da versão solicitada (ou `latest`), em PEM PKCS#8 texto claro sem senha por padrão (ou cifrado opcional `?format=pkcs8_encrypted_pem` via POST equivalente `/export`) | permissão de download da zona/chave |
| `POST /zones/{zone}/keys/{key_id}/csr` | gerar CSR PKCS#10 PEM assinado pela chave identificada (para CA externa / compra de certificado 1+ ano) | `manage_certificates` / dono da chave |
| `DELETE /zones/{zone}/keys/{key_id}` | excluir chave identificada não vinculada a certificado ativo | `manage_certificates` |
| `GET /keys/zone-certificates` | inventário global de certificados de todas as zonas/registros visíveis + status das contas ACME compartilhadas por perfil | leitor (filtrado por escopo) |
| `GET /keys/managed` | inventário global de todas as chaves privadas identificadas visíveis | leitor (filtrado por escopo) |
| `GET /keys/zone-certificates/profiles` | listar perfis ACME disponíveis (`name`, `directory`, `caa_identities`, `pqc_supported`, `acme_profiles`, `account_url`, `account_key_algorithm`, sem segredos EAB) | leitor / autenticado |
| `POST /keys/zone-certificates/accounts/{profile}/roll-key` | rotacionar chave da conta ACME compartilhada do perfil via `keyChange` (RFC 8555 §7.3.5) | administrador global |

### CLI (`016`)

Novo grupo de comandos **`udns-server cert`**:
- **`udns-server cert pull`**: cliente ergonômico para servidores web (Nginx, HAProxy, Caddy, Traefik), cron, systemd timer ou container sidecar:
  - Flags: `--url` (`UDNS_API_URL`), `--token` / `--token-file` (`UDNS_API_TOKEN`), `--zone`, `--cert` (padrão `default`, aceitando FQDN de registro como `mail.example.com`), `--out <dir>`, `--reload-cmd "<cmd>"`, `--once` *(padrão)* ou `--watch --interval 5m`, `--ca-file`, `--json`;
  - Envia `If-None-Match` (ETag salvo em `<out>/.udns-etag`); em `304 Not Modified`, sai com código `0` sem tocar nos arquivos nem rodar `--reload-cmd`;
  - Quando há nova versão, baixa `/bundle`, valida **todos os hashes SHA-256** e correspondência chave ↔ certificado antes de gravar atomicamente (`tmp` + `fsync` + `rename`) com `0600` em `privkey.pem` e `0644` em `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem` e `SHA256SUMS`, e **só então** executa `--reload-cmd`.
- **`udns-server cert status --zone <zone> [--cert <id>]`**: consulta estado local via soquete administrativo (`--json` suportado).
- **`udns-server cert renew --zone <zone> [--cert <id>]`**: dispara rechecagem/renovação via soquete administrativo.

### Interface Web (`011` e `020`)

- **Criação de zona (`NewZonePage`):** checkbox **Enable automatic wildcard certificate (`zone` + `*.zone`)** pré-preenchido com `zone_certificates.default_enabled` (exibido quando `zone_certificates.enabled` estiver ativo).
- **Edição de registros (`RecordsPage`):** toggle/checkbox **Dedicated TLS certificate** ao criar/editar registros elegíveis (quando `dns01_enabled` estiver ativo na zona e o usuário puder editar aquele registro na view padrão `@default`), com badge de status do certificado ao lado do registro e link direto para o certificado.
- **Nova aba `Certificate` na tela da Zona (`ZonePage`):**
  - Seletor entre o certificado principal (`zone` + `*.zone`) e os certificados por registro da zona;
  - Cartão de estado (`active`, `waiting_delegation`, `issuing`, `renewing`, `caa_blocked`, `error`, `disabled`), SANs, modo (`ACME` / `Manual`), algoritmo, perfil ACME, emissor, serial, validade, janela ARI, próxima tentativa e erro detalhado;
  - **Hashes SHA-256 copiáveis** dos 5 arquivos + `bundle_sha256`, botões de download individual (`cert.pem`, `chain.pem`, `fullchain.pem`, `pubkey.pem`, `SHA256SUMS`, `privkey.pem` e bundle JSON — sem pedir senha por padrão, exibindo modal de reautenticação somente quando `keys.require_reauth_for_download: true`);
  - Formulário de configuração (ativar/desativar, `dns01_enabled`, `include_apex`, `include_wildcard`, `extra_sans`, perfil ACME, chave identificada vinculada, algoritmo, `rotate_on_renew`), botões **Check / Renew now**, **Revoke**, **Upload manual certificate**, histórico de versões anteriores com download e **snippets copiáveis** prontos para `curl` e `udns-server cert pull`.
- **Painel global `Keys` (`020`):** duas novas abas — **Zone Certificates** (inventário global de certificados de zonas/registros + perfis e contas ACME compartilhadas com `roll-key`) e **Managed Keys** (cofre completo de chaves assimétricas clássicas e PQC: gerar, importar, gerar CSR, rotacionar versões, baixar versão atual ou histórica).

### Servidor MCP (`012`)

Novas ferramentas MCP (expostas em `tools/list` conforme permissões do token e configuração):
- **Certificados de zona e registro:** `list_zone_certificates`, `get_zone_certificate`, `configure_zone_certificate`, `create_record_certificate`, `renew_zone_certificate`, `revoke_zone_certificate` (`DestructiveHint`), `upload_zone_certificate`, `delete_zone_certificate` (`DestructiveHint`), `download_zone_certificate_bundle` (inclui `privkey.pem` sem senha quando autorizado e `mcp.zone_certificates_private_key: true`), `list_zone_certificate_history`, `get_zone_certificate_version`.
- **Chaves privadas identificadas (suíte assimétrica + PQC):** `list_managed_keys`, `get_managed_key`, `create_managed_key`, `import_managed_key`, `rotate_managed_key`, `generate_managed_key_csr`, `list_managed_key_versions`, `get_managed_key_private` (sem senha quando autorizado), `delete_managed_key` (`DestructiveHint`).
- **Perfis e contas ACME:** `list_acme_profiles`, `roll_zone_acme_account_key` (`DestructiveHint`, admin global).

### Métricas Prometheus (`014`)

- `udns_zone_certificates_total{status=...}` (gauge por estado: `active`, `waiting_delegation`, `issuing`, `renewing`, `caa_blocked`, `error`, `disabled`, `paused_record_deleted`);
- `udns_zone_certificate_expiry_seconds` (gauge do menor tempo restante até expiração entre certificados ativos; e por zona quando métricas por zona estiverem ativas);
- `udns_zone_certificate_issuance_total{profile=...,result=...}` (counter: `success`, `delegation_waiting`, `caa_blocked`, `error`);
- `udns_zone_certificate_delegation_checks_total{mode=...,result=...}` (counter: `iterative`/`resolvers`, `ok`/`not_delegated`/`error`);
- `udns_zone_certificate_downloads_total{artifact=...,status=...}` (counter incluindo `304`).

## Dados

Ver [004-dados-e-retencao.md](004-dados-e-retencao.md):
- Versões oficiais ativas de `KindManagedKey`, `KindManagedKeyVersion`, `KindZoneCertificate`, `KindZoneCertificateVersion` e `KindZoneCertAccount`: dados vitais, sincronizados via P2P `v5` (chaves privadas cifradas com `master.key`, `D-0035`).
- Versões **anteriores/históricas** de chaves privadas identificadas e certificados de zona/registro: retidas por **`retention.certificates`** (padrão `5y`, faixa configurável `90d`–`30y`), purgadas na limpeza diária local sem jamais apagar a versão oficial nem chaves referenciadas por certificados ainda retidos.
- Estado temporário de sonda de delegação, cache de respostas ARI e registros TXT `_acme-challenge` criados pelo servidor: temporários/efêmeros (TXT removido imediatamente ao concluir/falhar o desafio e retido 7 dias no histórico ACME conforme `004`).

## Critérios de aceite

- [ ] A suíte assimétrica completa gera, importa, serializa em PKCS#8 (compatível com OpenSSL 3.5+ `seed`/`expanded`/`both`), assina CSR PKCS#10 e valida round-trip para: `ml-dsa-44/65/87` (RFC 9881), todas as 12 variantes `slh-dsa-*` (RFC 9909), `ml-kem-512/768/1024` (RFC 9935), combinações Composite ML-DSA (RFC 10073), `rsa-2048/3072/4096/8192` (e upload `16384`), `ecdsa-p224/256/384/521`, `ed25519`, `ed448`, `x25519` e `x448`, usando zero nova dependência externa (`D-0024`).
- [ ] Emissão automática de `[zone, *.zone]` (com 2 TXTs simultâneos em `_acme-challenge`) e de certificado específico por registro (`mail.zone`) funciona ponta a ponta contra emissor ACME de teste (Pebble/ACME mock com `dns-01`, EAB `HS256`, ARI e `keyChange`), inclusive em zona assinada com DNSSEC e limpeza garantida dos TXTs.
- [ ] A sonda de delegação com **resolvedor interno iterativo** (padrão) e com **resolvedores configuráveis** bloqueia corretamente emissões antes da delegação (`waiting_delegation`, zero chamadas à CA) e libera imediatamente após delegação; `CAA` incompatível entra em `caa_blocked` sem tocar na CA.
- [ ] Em cluster de 3 nós P2P, apenas o nó eleito por *rendezvous hashing* com quórum emite/renova, o bundle e a chave privada cifrada replicam via P2P `v5` para todos os nós, todos os 5 arquivos e `SHA256SUMS` ficam disponíveis imediatamente em qualquer nó com `ETag`/`304`, e o teste de rolling upgrade `v4 ↔ v5` (`v0.19.x ↔ v0.20.0`) passa sem erros.
- [ ] Com `rotate_on_renew: false` (padrão), a renovação reutiliza a mesma chave identificada; com `rotate_on_renew: true` (ou rotação manual / rejeição de reuso pela CA), cria versão `vN+1` atômica mantendo a última como oficial e todos os downloads amarrados entre si pela mesma chave privada.
- [ ] Upload manual de certificado (curto ou 1+ ano) casa com chave existente ou importada e funciona de forma idêntica nos endpoints de download, hashes, P2P e `udns-server cert pull`.
- [ ] Histórico de versões anteriores de chaves e certificados é listável e baixável na API, Web e MCP, e um teste com relógio simulado comprova retenção padrão de 5 anos, limites `90d`–`30y` e proteção absoluta da versão oficial ativa.
- [ ] Um editor restrito por `record_rules` a `mail.example.com` (com `dns01_enabled: true` na zona) consegue solicitar, configurar e baixar o certificado de `mail.example.com` sem acesso à configuração global, e recebe `403`/`404` ao tentar solicitar `*.example.com` ou outro registro; um token `viewer` com `download_zone_certificates: true` baixa apenas o certificado da sua zona sem alterar DNS nem ler chaves DNSSEC/TSIG.
- [ ] Os controles configuráveis (`keys.require_reauth_for_download`, `keys.require_encrypted_export`, `keys.zone_cert_require_special_capability`, `keys.require_special_token_capability`, `mcp.zone_certificates_private_key`) passam nos testes tanto com os padrões simples (download sem senha/reauth) quanto com cada camada extra ativada.
- [ ] `udns-server cert pull` valida `ETag`/`304`, confere `SHA256SUMS`, grava atomicamente `privkey.pem` (`0600`) e públicos (`0644`) e só executa `--reload-cmd` quando o bundle muda.
- [ ] Nenhum segredo ou chave privada aparece nos logs, histórico de zona ou métricas em toda a suíte (`make check-full`).

## Fora de escopo

- Transformar o `udns-server` em servidor DNS recursivo ou resolver aberto a clientes externos (o resolvedor iterativo interno é estritamente de uso interno para checagem ACME).
- Webhooks push para notificar clientes de renovação (mantido fora de escopo por `D-0036` e `009`; clientes usam polling leve `ETag`/`304` ou `udns-server cert pull --watch`).
- Emissão de certificados de cliente mTLS ou S/MIME ou certificados para zonas reversas (`in-addr.arpa`/`ip6.arpa`) e zonas `secondary`.
- HSM físico PKCS#11 ou cofre externo (mantido fora de escopo por `D-0035`).

## Decisões relacionadas

D-0006 (emendada por D-0074), D-0010, D-0024, D-0029 (emendada por D-0074), D-0034, D-0035, D-0036, D-0039 (emendada por D-0074), D-0053, D-0058, D-0059, D-0064, D-0067, D-0070, D-0071 (emendada por D-0074), D-0074
