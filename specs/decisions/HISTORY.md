# Decisões travadas

Regra: nenhum agente propõe alterar uma decisão aceita nem reintroduzir uma alternativa rejeitada.
Só o usuário reabre uma decisão, pedindo explicitamente. Diante de um impedimento real,
pare e reporte o fato, a decisão afetada e o impacto, sem propor substituta.

Para uma decisão nova, use [TEMPLATE.md](TEMPLATE.md) e o próximo número livre.
Perguntas em aberto ficam nas specs até haver uma decisão.

| ID | Decisão | Status | Rejeitadas |
|---|---|---|---|
| [D-0000](0000-entrevista-inicial.md) | Registro da entrevista inicial | registro | — |
| [D-0001](0001-registro-de-decisoes.md) | Um arquivo por decisão | aceita | seção no CHANGELOG |
| [D-0002](0002-projeto-independente.md) | Projeto novo, sem herança | aceita | suceder o uDNS atual; DNS interno do RailApp; kvsync v0.4 como está |
| [D-0003](0003-produto-e-escopo.md) | Produto, MVP e limites | aceita | escopo só interno; um único operador; MVP sem DNSSEC; MVP de um servidor; tudo de uma vez |
| [D-0004](0004-rfcs-do-nucleo.md) | Compromisso com o núcleo de RFCs | aceita | todas as RFCs vigentes, na 1.0 ou por matriz |
| [D-0005](0005-metas-numericas.md) | Escala, desempenho e propagação | provisória (revisar se o teste de sincronização mostrar que 1 s em 99% é inviável) | escala média ou grande; 2 mil ou 50 mil consultas/s; propagação em 5 s ou 60 s |
| [D-0006](0006-acme-dns01.md) | ACME DNS-01 por API e por DNS UPDATE | aceita (emissão de certificados de domínios hospedados reaberta por D-0074) | só API; RFC 2136 adiado; emitir certificados dos domínios hospedados (reaberta por D-0074) |
| [D-0007](0007-sucesso-do-mvp.md) | MVP validado por testes automatizados | aceita | domínio real por 30 dias; todos os domínios migrados |
| [D-0008](0008-unidade-de-sincronizacao.md) | Conjunto de registros com lote | aceita | zona inteira; conjunto sem lote |
| [D-0009](0009-relogio-logico-hibrido.md) | Ordem por relógio lógico híbrido | aceita | só o relógio; conflito para o usuário resolver |
| [D-0010](0010-topologia-e-isolamento.md) | Todos com todos, e servidor isolado segue ativo | aceita | topologia livre; servidor central; recusar edições; parar após prazo |
| [D-0011](0011-segredo-do-grupo.md) | Segredo compartilhado entre servidores | aceita | identidade por servidor com convite; certificados de uma CA |
| [D-0012](0012-canal-de-sincronizacao.md) | TLS 1.3 com prova do segredo | provisória (revisar se a análise de segurança da fase F3 apontar falha) | nenhuma alternativa avaliada |
| [D-0013](0013-assinatura-dnssec.md) | Cada servidor assina com a mesma chave | aceita | chave própria por servidor; quem edita assina |
| [D-0014](0014-chave-dnssec-unica.md) | Uma chave por zona, troca manual | aceita | KSK e ZSK com troca automática; KSK e ZSK com troca manual |
| [D-0015](0015-algoritmo-dnssec.md) | ECDSA P-256 com SHA-256 | substituída por D-0059 | nenhuma alternativa avaliada |
| [D-0016](0016-prova-de-inexistencia.md) | NSEC3 por padrão, NSEC opcional | aceita (zonas com `$GENERATE`/`Auto-PTR` dinâmico + DNSSEC usam RFC 4470 NSEC dinâmico por D-0072) | só NSEC; negação gerada na hora (reaberta apenas para síntese dinâmica por D-0072) |
| [D-0017](0017-registros-incompativeis.md) | Vence o mais novo, com aviso | aceita | CNAME sempre perde; manter a última versão válida |
| [D-0018](0018-interfaces.md) | Web, API, CLI e MCP | aceita | só web e API; CLI sem MCP; MCP depois do MVP |
| [D-0019](0019-historico-com-restauracao.md) | Histórico com opção de restaurar | aceita | só auditoria; só o estado atual |
| [D-0020](0020-login-so-com-senha.md) | Login só com senha | aceita | TOTP opcional; TOTP obrigatório; OIDC no MVP |
| [D-0021](0021-papeis-por-zona.md) | Administrador, editor e leitor | aceita (ampliada para multi-tenancy por zona/view/grupo/tenant por D-0070) | um único operador; vários administradores; dono por zona; permissões detalhadas |
| [D-0022](0022-primeiro-administrador.md) | Primeiro administrador por variável de ambiente | aceita | comando na CLI; código no log |
| [D-0023](0023-linguagem-go.md) | Go como linguagem | aceita | Rust; C |
| [D-0024](0024-protocolo-dns-proprio.md) | Protocolo DNS escrito neste projeto | aceita | biblioteca DNS pronta; nenhuma biblioteca externa |
| [D-0025](0025-sqlite-embutido.md) | SQLite embutido, sem CGO | aceita | chave-valor embutido; arquivos em disco; PostgreSQL |
| [D-0026](0026-interface-react.md) | React e TypeScript | aceita | HTML do servidor com htmx; Svelte |
| [D-0027](0027-entrega-e-plataformas.md) | Binário e imagem Docker, em Linux | aceita | só binário; só imagem; pacotes .deb e .rpm; só amd64; FreeBSD |
| [D-0028](0028-rede-portas-e-pastas.md) | Portas diretas, redirecionadas ou atrás de proxy | aceita | obrigar rede do host; obrigar portas publicadas |
| [D-0029](0029-certificado-do-servidor.md) | Certificado por arquivo ou ACME | aceita (complementada para domínios hospedados por D-0074) | só arquivo; ACME depois do MVP |
| [D-0030](0030-configuracao-yaml.md) | YAML e variáveis de ambiente | aceita | TOML; só variáveis |
| [D-0031](0031-licenca-idioma-e-docs.md) | Apache 2.0, inglês e docs no repositório | aceita | MIT; AGPL; GPL; português; site próprio; ajuda embutida |
| [D-0032](0032-testes-e-cobertura.md) | Comparar com outros servidores e cobertura por área | aceita | só exemplos das RFCs; só uma biblioteca DNS; 80% em tudo; sem mínimo |
| [D-0033](0033-verificacao-local.md) | Verificação 100% local | aceita | GitHub Actions em camadas; tudo a cada mudança |
| [D-0034](0034-versoes-e-compatibilidade.md) | SemVer e versões vizinhas | aceita | todos na mesma versão; compatível em toda a major |
| [D-0035](0035-segredos-cifrados.md) | Segredos cifrados com chave mestra local | aceita | só permissão de arquivo; cofre externo |
| [D-0036](0036-monitoramento.md) | Métricas, logs, saúde e painel | aceita | alertas por webhook; sem métricas |
| [D-0037](0037-backup-local-e-s3.md) | Backup local cifrado e envio para S3 | aceita | só local; só por comando; sem backup |
| [D-0038](0038-logs-e-consultas.md) | Registro de consultas sob demanda e fila própria | aceita | sempre ligado; por amostra; esperar espaço na fila |
| [D-0039](0039-retencao.md) | Prazos padrão de retenção | aceita (estendida com retenção de certificados/chaves históricas de 5 anos por D-0074) | histórico por 1 ano ou sem prazo; acessos por 30 dias ou 6 meses |
| [D-0040](0040-agentes-e-papeis.md) | Claude Code e cinco papéis | aceita | cópias para o Codex; sem subagentes; três papéis; agente geral |
| [D-0041](0041-git-direto-no-principal.md) | Mudanças direto no branch principal | aceita | branch com PR aprovado; merge pelo revisor |
| [D-0042](0042-alteracao-de-specs.md) | Agentes ajustam detalhes; o usuário decide o resto | aceita | só o usuário altera; toda mudança por proposta |
| [D-0043](0043-decisoes-iniciais-menores.md) | Decisões iniciais menores | aceita (migrações/rollback emendado por D-0066) | ver o arquivo |
| [D-0044](0044-base-geoip.md) | Base GeoIP fornecida pelo operador | aceita | download automático; embutida no binário |
| [D-0045](0045-tipos-de-registro-do-mvp.md) | Tipos de registro editáveis no MVP | substituída por D-0054 | nenhuma alternativa avaliada |
| [D-0046](0046-prazo-e-equipe.md) | Sem prazo fixo e um mantenedor | provisória (revisar se surgir data ou equipe) | nenhuma alternativa avaliada |
| [D-0047](0047-aprovacao-das-specs-e-sessao-autonoma.md) | Specs aprovadas em bloco e sessão autônoma | aceita | aprovar fase a fase; parar para perguntar durante a sessão |
| [D-0048](0048-coordenacao-modelos-e-revisao.md) | Coordenação, implementação com Opus, GPT-6.2 Astra ou Gemini 4 Neon e revisão com Fable, GPT-6.3 Astra ou Gemini 4 Carbon | aceita | sessão principal escrever código; implementador revisar a própria entrega |
| [D-0049](0049-repositorio-remoto-privado.md) | Repositório remoto privado no GitHub | aceita | só repositório local; repositório já público |
| [D-0050](0050-versoes-por-fase.md) | Uma versão 0.x.x por fase, com release no GitHub | aceita | publicar só a partir da 0.1.0; esperar a chave de assinatura |
| [D-0051](0051-teste-com-dominio-real.md) | Teste com domínio real a cada versão, a partir da 0.1.0 | aceita | outros servidores ou domínios; agente publicar o DS |
| [D-0052](0052-ciclo-de-auditoria.md) | Ciclo de auditoria depois da F7 | aceita | encerrar ao fim da F7; uma única auditoria limpa |
| [D-0053](0053-decisoes-menores-da-sessao-autonoma.md) | Decisões menores da sessão autônoma | provisória (revisar quando o usuário ler a lista, ao fim da sessão autônoma; tokens/MCP para chaves emendado por D-0071) | nenhuma alternativa avaliada |
| [D-0054](0054-todos-tipos-rfc-dname-zonemd-ede.md) | Todos os tipos de registro de RFCs ativas, DNAME, ZONEMD e EDE | aceita | aceitar tipos obsoletos; RRtypes sem semântica ativa de DNAME/ZONEMD |
| [D-0055](0055-importacao-universal-de-zonas.md) | Importação e exportação universal de zonas | aceita | cliente AXFR; reabrir núcleo para recursor/health-check/ECS/KSK+ZSK; só BIND |
| [D-0056](0056-rede-firewall-e-exportacao-logs.md) | PROXY Protocol, Unix Domain Sockets, Firewall DNS e exportação de query logs | aceita | PROXY Protocol no DoT; firewall sincronizado no banco/API |
| [D-0057](0057-produtividade-automacao-e-roteamento.md) | Produtividade de zonas, DNS UPDATE granular, Weighted RR, Auto-PTR e Templates | aceita (DNSSEC on-the-fly para síntese dinâmica reaberta por D-0072) | DNSSEC on-the-fly para Auto-PTR (reaberta por D-0072) |
| [D-0058](0058-publicacao-completa.md) | Publicação completa obrigatória a cada versão | aceita | implantar artefato local sem publicar; omitir `latest` no GitHub ou Docker Hub |
| [D-0059](0059-algoritmos-dnssec-e-rollover-csk.md) | Algoritmos DNSSEC estendidos e formalização de rollover CSK | aceita | manter só P-256; excluir Ed448/RSASHA512; KSK+ZSK automático; RFC 5011; algoritmos RFC 8624 |
| [D-0060](0060-edns-client-subnet.md) | EDNS Client Subnet (RFC 7871) opt-in para Views e GeoIP | aceita | manter ECS fora de escopo; ECS padrão em views privadas; aceitar `/32` e `/128` sem truncamento |
| [D-0061](0061-quic-doq-e-doh-http3.md) | Transportes QUIC nativos: DoH sobre HTTP/3 e DoQ | aceita | manter QUIC fora de escopo; só proxy reverso para H3; apenas um dos dois |
| [D-0062](0062-transferencia-de-zona-primaria-secundaria-e-catalogo.md) | Transferência de zona (Primary e Secondary), Update Forwarding e Catalog Zones | aceita | manter transferências fora de escopo; RRsets de Secondary via P2P; recusar UPDATE em Secondary; extensões `*.ext.*` |
| [D-0063](0063-protocolo-edns-rede-rrl-e-refinamentos-xfr.md) | Protocolo EDNS estendido, plano de dados Linux, RRL semântico e refinamentos de XFR | aceita | `multi-primary-check`; mTLS no XoT; `confine-to-zone`/`report-channel` só global ou só por zona |
| [D-0064](0064-dnstap-observabilidade-cli-e-higiene-de-segredos.md) | DNSTAP em Go puro, métricas otimizadas, CLI operacional e higiene de segredos | aceita | OCSP Stapling; DNSTAP fora de `D-0038`; libs Go externas para DNSTAP |
| [D-0065](0065-tarefas-locais-abertas-concluidas-e-notas.md) | Tarefas locais em pastas de abertas, concluídas e notas | aceita | tarefas versionadas e apagadas ao concluir |
| [D-0066](0066-rollback-de-migracao-e-reingresso-em-grupo.md) | Rollback de migração de esquema e reingresso limpo em grupo multi-nó (emenda `D-0043`) | aceita | restaurar `udns.db.schema-<n>` em nó individual de grupo; rotacionar `ServerID` na cópia; CLI `--rotate-identity`; apenas documentar |
| [D-0067](0067-endurecimento-seguranca-escopo-e-multi-tenancy.md) | Endurecimento de segurança, escopo de credenciais e isolamento multi-tenant (`DEC-P01..P03`, `DEC-P09..P12`) | aceita | `ManageServer` em `alias_of`/`template`; TSIG cross-zone/`POST /zones`; passthrough sem `allow_cidrs`; `bodies` por credencial; catálogo público/SHA-256; bloqueio cross-zone; `404` em `sync_ptr` |
| [D-0068](0068-armazenamento-sync-p2p-ecs-e-dnssec.md) | Armazenamento de metadados por RRset, streaming P2P cifrado, ECS RFC 7871 e DNSSEC (`DEC-P04..P08`) | aceita | ECS `<= effLen`; `RRsetMeta` em `KindZone`; snapshot 128 MiB/texto plano; `RRSIG`/`NSEC3` em `dns.Zone` sem `covered_type`; rollover sem `published` |
| [D-0069](0069-grupos-de-registros.md) | Grupos de registros reutilizáveis (`override` padrão + `merge: true` por RRset, N:N ordenado) | aceita | sobrescrita rígida sem `merge`; mesclagem implícita automática; copiar RRsets para cada zona |
| [D-0070](0070-multi-tenancy-e-views-granulares.md) | Multi-tenancy e permissões granulares por domínio, view, grupo e Tenants (emenda `D-0021`) | aceita | `tenant_admin` criar contas locais; omitir Tenants; vazar herança da view padrão ou manter nós antigos abertos em rolling upgrade |
| [D-0071](0071-gestao-completa-chaves-privadas.md) | Gestão completa de chaves privadas em Web, API e MCP com flags opt-in e `mcp.key_management: lifecycle` padrão (emenda `D-0053`) | aceita (controles configuráveis de download sem senha/reauth e suíte PQC emendados por D-0074) | `mcp.key_management: full` padrão; vedar exportação em texto claro ou toda exportação; HSM/cofre externo |
| [D-0072](0072-generate-dinamico-e-dnssec-on-the-fly.md) | Diretiva `$GENERATE` dinâmica direto ↔ reverso (`suppress_paired_override: true`) e DNSSEC on-the-fly RFC 4470 (emenda `D-0016` e `D-0057`) | aceita | restringir `$GENERATE` a zonas sem DNSSEC; limitar expansão estática a 4.096; `suppress_paired_override: false` padrão |
| [D-0073](0073-navegacao-arvore-paginacao-e-busca-global.md) | Navegação avançada: listagem completa (`All`), paginação configurável, árvore de domínios/grupos e busca global RE2 | aceita | indexador externo; regex PCRE com backtracking; remover paginação por cursor |
| [D-0074](0074-certificados-automaticos-e-chaves-assimetricas-pqc.md) | Certificados automáticos por zona/registro, suíte assimétrica completa PQC, histórico de 5 anos e controles configuráveis (emenda `D-0006`, `D-0029`, `D-0039`, `D-0071`) | aceita | manter certificação de zonas fora de escopo; reauth/passphrase hard-coded; adiar PQC; resolvedor externo obrigatório; rotação forçada sem opção de reuso; lib DNS externa |
