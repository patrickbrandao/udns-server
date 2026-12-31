# D-0074 — Certificados automáticos por zona/registro, gestão de chaves assimétricas PQC e especificações de provedores ACME

Status: aceita
Data: 2026-12-31
Emenda: D-0006, D-0029, D-0039, D-0071

## Contexto

No MVP, `D-0006` rejeitou que o próprio `udns-server` emitisse certificados TLS para os domínios hospedados e `D-0029` restringiu o ACME embutido ao nome do próprio servidor. Com o amadurecimento do projeto (cliente ACME RFC 8555 próprio, canal P2P cifrado, codec DNS próprio sem biblioteca externa, multi-tenancy `022` e gestão de chaves `020`) e a transição global da WebPKI para validades curtas (Ballot SC-081v3: 200d/100d/47d) e criptografia pós-quântica (PQC — tendência 2027), o usuário solicitou explicitamente reabrir `D-0006` e emendar `D-0029`, `D-0039` e `D-0071` para:

1. Emitir, renovar, revogar e distribuir certificados TLS automaticamente via ACME (`dns-01`, além de extensões `dns-account-01` e `dns-persist-01`) tanto para o conjunto principal da zona (`[zone, *.zone]` por padrão + SANs extras) quanto para registros específicos marcados diretamente pelo editor autorizado (ex.: `mail.example.com`), além de suportar upload manual de certificados já obtidos (curta validade ou comprados de 1+ ano).
2. Implantar gestão unificada de chaves privadas identificadas e versionadas cobrindo toda a suíte assimétrica clássica e pós-quântica (PQC: ML-DSA RFC 9881, SLH-DSA RFC 9909, ML-KEM RFC 9935, Composite ML-DSA RFC 10073, JWS ML-DSA RFC 9964, RSA 2048–16384 com padrão 4096 bits, ECDSA P-224/256/384/521 e curvas OpenSSL, Ed25519, Ed448, X25519/X448 e DNSSEC `D-0059`), usando exclusivamente o Go `1.27.5` (`crypto/mldsa`, `crypto/mlkem`, `crypto/x509`) e `github.com/cloudflare/circl` já presente no `go.mod` (zero nova dependência externa, preservando `D-0024`).
3. Manter todas as opções de segurança e operação configuráveis com padrões simples e seguros — incluindo download da chave privada sem senha por padrão para usuários/tokens autorizados, opção de exigir reautenticação/cifragem/capacidade especial via configuração, reutilização da chave identificada por padrão com versionamento quando a rotação estiver ativa, retenção histórica de chaves e certificados anteriores por 5 anos padrão (configurável de 90 dias a 30 anos) e verificação prévia de delegação por resolvedor interno iterativo próprio (padrão) ou resolvedor público/customizado configurável.
4. Manter especificações individuais em `specs/acme-providers/` para cada provedor ACME DNS-01 e padrões PQC, com links oficiais verificados para auditoria semanal de mudanças.

## Decisão

Reabrir `D-0006` e emendar `D-0029`, `D-0039` e `D-0071` nos seguintes termos, especificando a fase **F23 (`v0.20.0`)** em [025-certificados-automaticos-e-chaves-pqc.md](../025-certificados-automaticos-e-chaves-pqc.md) e [specs/acme-providers/](../acme-providers/README.md):

1. **Ativação por zona e por registro:** novas zonas `primary` diretas herdam `zone_certificates.default_enabled` (padrão `false`, opt-in manual pelo dono do domínio ou administrador; configurável para `true` no YAML). O certificado principal da zona emite `[zone, *.zone]` por padrão (`include_apex: true`, `include_wildcard: true`, ambos personalizáveis + `extra_sans`). Registros individuais podem ser marcados com `auto_certificate: true`: quando a zona tem certificados DNS-01 habilitados, qualquer editor com permissão de edição sobre aquele registro na view padrão `@default` (respeitando `record_rules` de `022` e cotas) ganha poder de solicitar, gerenciar e baixar o certificado específico daquele FQDN sem precisar de acesso à configuração global.
2. **Suíte assimétrica completa + PQC pronta para 2027:** suportar criação e upload de chaves privadas para ML-DSA (`44`/`65`/`87`), SLH-DSA (12 variantes), ML-KEM (`512`/`768`/`1024`), Composite ML-DSA (RFC 10073), RSA (`2048`/`3072`/`4096` padrão/`8192`/até `16384`), ECDSA (`P-224`/`P-256`/`P-384`/`P-521` + curvas OpenSSL no upload), Ed25519, Ed448, X25519/X448 e DNSSEC. Em modo padrão `auto`, o algoritmo de maior resistência compatível com o perfil ACME é escolhido automaticamente (`ml-dsa-65` em CAs privadas PQC como EJBCA 9.9 / `step-ca v0.31+` / DigiCert Private PQC; `ecdsa-p384` em CAs públicas WebPKI até adoção de ML-DSA/MTCs em 2027; `ml-dsa` em contas ACME RFC 9964 onde suportado como GTS e `step-ca`; `rsa-4096` como padrão sempre que a família RSA for escolhida).
3. **Chaves identificadas versionadas, upload manual e histórico de 5 anos:** chaves privadas possuem cadastro identificado e versionamento (`v1`, `v2`, ...), sendo a última versão sempre a oficial e todos os arquivos baixados atomicamente amarrados pela mesma chave privada. Por padrão `rotate_on_renew: false` (reutiliza a chave identificada na renovação, com fallback configurável `auto_rotate_on_ca_reject: true` quando uma CA como a GTS proibir reuso ou após `keyCompromise`). Upload manual de certificados já obtidos (curtos ou comprados de 1+ ano) compartilha a mesma API/hashes/P2P/`cert pull`. Versões anteriores de chaves e certificados são expostas via API, Web e MCP e retidas por **`retention.certificates`** (emenda `D-0039`: padrão `5y`, faixa válida `90d`–`30y`; a versão oficial ativa nunca é expurgada).
4. **Segurança configurável (emenda `D-0071`):** dispensar passphrase obrigatória e reautenticação extra por padrão no download de chaves privadas por usuários/tokens autorizados, tornando todas as camadas adicionais explicitamente configuráveis no YAML (nunca hard-coded): `keys.require_reauth_for_download` (padrão `false`), `keys.require_encrypted_export` (padrão `false`), `keys.zone_cert_require_special_capability` (padrão `false`), `keys.require_special_token_capability` (padrão `true` para `020` preservando `D-0053`, desligável pelo operador) e `mcp.zone_certificates_private_key` (padrão `true`).
5. **Verificação de delegação, perfis ACME e P2P `v5`:** sonda prévia anti-rate-limit usando **resolvedor interno iterativo próprio** como padrão (codec `internal/dns` + root hints, estritamente interno sem abrir recursão externa), com opção configurável de **resolvedores públicos/customizados** (`1.1.1.1`, `8.8.8.8`, `9.9.9.9` ou corporativo) ou `disabled`. Múltiplos perfis ACME nomeados no `config.yaml` (EAB `HS256`, ACME Profiles, ARI RFC 9773 best-effort, `ca_bundle_file`), conta ACME compartilhada cifrada no cluster, eleição determinística (*rendezvous hashing*) com quórum configurável (`require_quorum: true` padrão), protocolo P2P `v5` compatível com `v4` (`D-0034`) e subcomando CLI `udns-server cert pull`.

## Motivo

Transforma o `udns-server` em uma plataforma autoritativa de DNS e emissão/distribuição automatizada de certificados TLS pronta para ciclos curtos (SC-081v3) e transição pós-quântica (2027), aproveitando a base já existente (ACME próprio, P2P cifrado, codec DNS sem dependências externas, Go `1.27.5` `crypto/mldsa`/`crypto/mlkem` e `circl`), sem impor barreiras hard-coded ao operador e mantendo um catálogo vivo de especificações por provedor ACME para auditoria semanal.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter a emissão de certificados de domínios hospedados fora de escopo (`D-0006` original): reaberta explicitamente pelo usuário para integrar DNS-01 nativo e distribuição segura via API/CLI/MCP.
- Fixar reautenticação obrigatória por senha, cifragem obrigatória por passphrase ou flags especiais imutáveis no código: rejeitada em favor de controles configuráveis no `config.yaml` com padrões simples e sem atrito.
- Adiar bibliotecas e formatos PQC (ML-DSA/SLH-DSA/ML-KEM/Composite) até 2027 ou restringir chaves a ECDSA P-256/RSA 2048: rejeitada; Go 1.27.5 e `circl` já viabilizam suporte completo hoje sem novas dependências externas.
- Usar resolvedor externo de terceiros (`1.1.1.1`/`8.8.8.8`) como padrão obrigatório na sonda de delegação: rejeitada em favor do resolvedor iterativo interno próprio como padrão, mantendo resolvedores públicos/customizados como opção configurável.
- Gerar nova chave privada obrigatoriamente em toda renovação sem opção de reutilizar a chave identificada: rejeitada; o padrão reutiliza a chave identificada e cria versões numeradas quando a rotação é habilitada ou exigida pela CA.
- Usar biblioteca DNS externa para o verificador iterativo de delegação: rejeitada por violar `D-0024`.

## Consequências

- Cria [specs/025-certificados-automaticos-e-chaves-pqc.md](../025-certificados-automaticos-e-chaves-pqc.md) e o catálogo [specs/acme-providers/](../acme-providers/README.md) (11 especificações de provedores ACME e padrões PQC).
- Adiciona a fase **F23 (`v0.20.0`)** em [PLAN.md](../PLAN.md) e atualiza `INDEX.md`, `000`, `004`, `007`, `008`, `009`, `010`, `011`, `012`, `013`, `014`, `016`, `020` e `022`.
- Avança o protocolo de sincronização P2P para `v5` mantendo convivência bidirecional com nós `v4` (`v0.19.x`, `D-0034`).
- O resolvedor iterativo interno é restrito exclusivamente à verificação de saída de delegação/propagação ACME e nunca responde consultas recursivas na porta DNS (`000` continua autoritativo puro).
- As suítes de testes da F20 (`020`) passam a validar tanto o comportamento padrão simplificado (`require_reauth_for_download: false`, `pkcs8_pem` padrão) quanto o modo endurecido quando o operador ativa as chaves `keys.require_*`.
