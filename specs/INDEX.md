# Índice de especificações

| Arquivo | Título | Escopo | Depende de | Status |
|---|---|---|---|---|
| [000-visao-geral.md](000-visao-geral.md) | Visão geral | produto, requisitos e limites | — | aprovada |
| [001-arquitetura.md](001-arquitetura.md) | Arquitetura | componentes, stack e falhas | 000 | aprovada |
| [002-organizacao-do-trabalho.md](002-organizacao-do-trabalho.md) | Organização do trabalho | papéis, tarefas, Git e qualidade | 000, 001 | aprovada |
| [003-infraestrutura-e-operacao.md](003-infraestrutura-e-operacao.md) | Infraestrutura e operação | portas, systemd, Docker, certificado, segredos | 001, 016 | aprovada |
| [004-dados-e-retencao.md](004-dados-e-retencao.md) | Dados e retenção | prazos, expurgo e dados pessoais | 001, 003 | aprovada |
| [005-protocolo-dns.md](005-protocolo-dns.md) | Protocolo DNS | RFCs, respostas e proteção contra abuso | 001 | aprovada |
| [006-dnssec.md](006-dnssec.md) | DNSSEC | chaves, assinaturas e negação | 005, 007 | aprovada |
| [007-armazenamento.md](007-armazenamento.md) | Armazenamento | banco, versões, lotes e histórico | 001, 005 | aprovada |
| [008-sincronizacao.md](008-sincronizacao.md) | Sincronização | grupo, conexão, conciliação e conflitos | 007 | aprovada |
| [009-api-http.md](009-api-http.md) | API HTTP | rotas, erros e edição concorrente | 007, 010 | aprovada |
| [010-contas-e-acesso.md](010-contas-e-acesso.md) | Contas e acesso | papéis, senhas, sessões e tokens | 007 | aprovada |
| [011-interface-web.md](011-interface-web.md) | Interface web | telas e regras de uso | 009, 010 | aprovada |
| [012-mcp.md](012-mcp.md) | Servidor MCP | ferramentas para agentes de IA | 009, 010 | aprovada |
| [013-acme-e-dns-update.md](013-acme-e-dns-update.md) | ACME DNS-01 e DNS UPDATE | TSIG, RFC 2136 e tokens restritos | 005, 007, 010 | aprovada |
| [014-logs-e-metricas.md](014-logs-e-metricas.md) | Logs e métricas | filas, destinos, debug e saúde | 001, 016 | aprovada |
| [015-backup.md](015-backup.md) | Backup e restauração | cópia local, S3 e recuperação | 007, 008 | aprovada |
| [016-configuracao-e-cli.md](016-configuracao-e-cli.md) | Configuração e CLI | YAML, variáveis e comandos | 001 | aprovada |
| [017-views-e-geoip.md](017-views-e-geoip.md) | Views por IP e por país | respostas conforme a origem (F6) | 005, 006, 007 | aprovada |
| [018-dot-e-doh.md](018-dot-e-doh.md) | DNS sobre TLS e HTTPS | transportes criptografados (F7 e F14: DoT, DoH H1/H2/H3, DoQ) | 003, 005 | aprovada |
| [019-transferencias-secundarias-e-catalogo.md](019-transferencias-secundarias-e-catalogo.md) | Transferências, secundárias e catálogo | AXFR, IXFR, NOTIFY, EDNS EXPIRE, XoT, XoQ, Update Forwarding e Catalog Zones (F15) | 005, 007, 013, 018 | aprovada |
| [020-gestao-de-chaves-privadas.md](020-gestao-de-chaves-privadas.md) | Gestão completa de chaves privadas | gestão unificada Web/API/MCP de chaves DNSSEC, TSIG, TLS/ACME e sistema (F20) | 003, 006, 007, 009, 010, 011, 012, 013, 018 | aprovada |
| [021-grupos-de-registros.md](021-grupos-de-registros.md) | Grupos de registros reutilizáveis | grupos N:N ordenados (`override` + `merge`), propagação automática e DNSSEC (F18) | 005, 006, 007, 008, 009, 011, 012, 017 | aprovada |
| [022-multi-tenancy-e-views-granulares.md](022-multi-tenancy-e-views-granulares.md) | Multi-tenancy e permissões granulares | permissões por domínio, view específica, grupo de registros e tenants (F19) | 007, 009, 010, 011, 012, 017, 021 | aprovada |
| [023-generate-dinamico-direto-e-reverso.md](023-generate-dinamico-direto-e-reverso.md) | Diretiva `$GENERATE` dinâmica | síntese O(1) direto/reverso, vínculo bidirecional, overrides e DNSSEC RFC 4470 (F21) | 005, 006, 007, 008, 009, 011, 012, 017, 019 | aprovada |
| [024-navegacao-arvore-paginacao-e-busca-global.md](024-navegacao-arvore-paginacao-e-busca-global.md) | Navegação, árvore, paginação e busca global | listagem completa (`All`), paginação configurável, árvore de domínios/grupos e busca FQDN/wildcard/regex (F22) | 009, 010, 011, 012, 017, 021, 022, 023 | aprovada |
| [025-certificados-automaticos-e-chaves-pqc.md](025-certificados-automaticos-e-chaves-pqc.md) | Certificados automáticos e suíte assimétrica PQC | emissão ACME por zona (`[zone, *.zone]`) e por registro, upload manual, cofre de chaves versionadas (PQC ML-DSA/SLH-DSA/ML-KEM/Composite, RSA até 16384, ECDSA, EdDSA), histórico 5 anos (`90d`–`30y`), resolvedor iterativo interno, P2P `v5`, `cert pull` e controles configuráveis (F23) | 000, 003, 004, 005, 006, 007, 008, 009, 010, 011, 012, 013, 014, 016, 020, 022 | aprovada |

Catálogo vivo de referência operacional e monitoramento semanal: [acme-providers/README.md](acme-providers/README.md) (11 especificações de provedores ACME DNS-01 e padrões PQC/X.509/OpenSSL).

Status possíveis: rascunho, aprovada, substituída. Uma spec em rascunho não autoriza implementação.
As specs 000–018 foram aprovadas pelo usuário em 2026-12-11 (D-0047); a spec 019 e as atualizações das fases F12–F17 (D-0059 a D-0064) foram aprovadas pelo usuário em 2026-12-24; as specs 020–024 e as atualizações das fases F18–F22 (D-0069 a D-0073) foram aprovadas pelo usuário em 2026-12-28; a spec 025, o catálogo `acme-providers/` e a fase F23 (`D-0074`) foram aprovados pelo usuário em 2026-12-31.

Complementos: [plano](PLAN.md) e [decisões travadas](decisions/HISTORY.md).
