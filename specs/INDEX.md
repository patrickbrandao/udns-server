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

Status possíveis: rascunho, aprovada, substituída. Uma spec em rascunho não autoriza implementação.
Todas as specs foram aprovadas pelo usuário em 2026-12-11 (D-0047); a spec 019 e as atualizações das fases F12–F17 (D-0059 a D-0064) foram aprovadas pelo usuário em 2026-12-24.

Complementos: [plano](PLAN.md) e [decisões travadas](decisions/HISTORY.md).
