# D-0000 — Entrevista inicial

Data: 2026-12-11
Porte estimado: médio

Registro histórico da entrevista, na ordem em que as respostas foram dadas. Os números desta lista
são da entrevista e não correspondem aos IDs `D-nnnn`. Em caso de diferença, valem as decisões
indexadas em [HISTORY.md](HISTORY.md) e as specs.

## Decisões confirmadas

### Fase 0 (2026-12-11)

1. **Registro de decisões:** um arquivo por decisão em `specs/decisions/nnnn-titulo.md`, com `HISTORY.md` como índice.
   - Motivo: várias decisões em aberto com alternativas a documentar; evita conflito entre agentes; a pasta já existe.
2. **Padrões do projeto:** apresentados em bloco, sem objeção do usuário (fonte da verdade, decisões travadas, retenção, segredos, contêineres, tarefas, conclusão de tarefa).
   - Consequência: `tasks/` passa a ser versionada; remover `/tasks/` do `.gitignore` na Fase 7.

### Fase 1 (2026-12-11)

3. **Projeto novo e independente:** não herda nada de outros projetos. Tudo é decidido do zero e construído sem considerar softwares e projetos externos.
   - Resposta literal do usuário: "Esse é um projeto novo, independente, que não deve herdar nada dos outros projetos, tudo será decidido do zero e construido sem considerar softwares e projetos externos."
   - Consequência: recomendações da entrevista não podem se apoiar em código, specs ou decisões do uDNS ou do RailApp.
4. **kvsync como conceito:** serve de base e inspiração para a sincronização. Cada aspecto é discutido nesta entrevista; nenhuma presunção é herdada de `tmp/kvsync.md` nem do relatório.
5. **Produto:** servidor DNS somente autoritativo, de código aberto, publicado em `github.com/patrickbrandao/udns-server`.
6. **Zonas atendidas:** domínios públicos e DNS reverso.
7. **Forma:** daemon de binário único.
8. **Sincronização:** todos os servidores são independentes e mantêm cópia sincronizada com todos os demais.
9. **Recursos pedidos:** DNSSEC; views por IP de origem (ACL) e por país de origem (GeoIP); DNS sobre HTTPS (DoH); DNS sobre TLS (DoT); interface web de administração; validação ACME DNS-01 (o usuário havia escrito "dns-0").
10. **RFCs:** compromisso só com o núcleo: protocolo base, EDNS(0), DNSSEC, DoT e DoH. As demais entram quando houver necessidade. A lista exata vira uma spec. EDNS(0) entra por ser exigido pelo DNSSEC.
11. **Administração:** várias contas com papéis e permissão por zona, desde o início.
12. **MVP:** DNS por UDP e TCP com EDNS(0), zonas diretas e reversas, DNSSEC, sincronização entre servidores, API e interface web básica. Depois: views por IP e GeoIP, DoT e DoH. ACME DNS-01 também no MVP (decisão 16).
13. **Escala alvo:** até 5 servidores, 500 zonas e 50 mil registros. É meta de projeto e de teste de carga, não limite rígido.
14. **Desempenho por servidor (1 vCPU, 1 GB de RAM):** 10 mil consultas/s, com 99% das respostas em até 5 ms de processamento, sem contar a rede.
15. **Propagação:** até 1 segundo entre salvar em um servidor e todos os conectados responderem o valor novo. O percentil (recomendado: 99%, com rede normal) será confirmado no resumo da fase.
16. **ACME DNS-01:** pela API (token restrito ao registro `_acme-challenge`) e por DNS UPDATE (RFC 2136) com TSIG, os dois no MVP. Com isso, RFC 2136 e TSIG (RFC 8945) entram na lista de RFCs.
17. **Critério de sucesso do MVP:** todos os testes automatizados de protocolo, carga e sincronização passam.
18. **Idiomas:** interface web e documentação de uso só em inglês. As specs seguem em português.
19. **Importação de zonas:** nenhuma no MVP; cadastro pela interface ou pela API.
20. **Fora do projeto:** recursão e cache; transferência de saída (AXFR/IXFR) e NOTIFY para servidores de outro software; DNS sobre QUIC (DoQ).
21. **Não excluídos, sem versão prevista:** autocadastro e cobrança; troca de resposta por monitoramento (failover). O usuário não os marcou como fora.

### Provisórias da Fase 1 (aceitas com o resumo)

- A meta de 1 segundo da propagação vale para 99% das alterações, com rede normal. Revisar se: o teste de sincronização mostrar que é inviável.
- Sem prazo fixo; um mantenedor, com agentes de IA. Revisar se: surgir data ou equipe.

### Fase 2 (2026-12-11)

22. **Unidade de sincronização:** o conjunto de registros de mesmo nome e tipo (RRset), com versão própria. Edições feitas juntas viajam em um lote aplicado por inteiro.
23. **Ordem das versões:** relógio lógico híbrido. A versão nova é sempre maior que a última vista pelo servidor; vence a maior.
24. **Topologia:** todos conectados com todos; um servidor repassa ao outro o que ele perdeu.
25. **Servidor isolado:** continua respondendo e aceitando edições por tempo indeterminado, alerta o administrador e concilia ao reconectar.
26. **Assinatura DNSSEC:** cada servidor assina as próprias respostas, com as mesmas chaves da zona, que são sincronizadas. Um só DS por zona.
27. **Chaves DNSSEC:** uma chave única por zona (CSK), trocada manualmente com processo guiado.
28. **Prova de inexistência:** NSEC3 por padrão, com zero iterações e sem salt (RFC 9276); NSEC opcional por zona.
29. **Autenticação entre servidores:** segredo compartilhado do grupo, sobre conexão criptografada.
   - Consequência: quem obtém o segredo alcança zonas, contas e chaves DNSSEC. Remover um servidor comprometido exige trocar o segredo em todos. A troca precisa aceitar o segredo antigo e o novo por um período, para não interromper a sincronização.
30. **Interfaces:** web, API HTTP, CLI no mesmo binário e servidor MCP para administração por agentes de IA. O MCP entra no MVP e usa a mesma API e as mesmas permissões.
31. **Histórico:** registra quem mudou, quando, o valor anterior e o novo, com opção de restaurar. Prazo de guarda: Fase 4.
32. **Registros incompatíveis após sincronizar** (ex.: CNAME e A no mesmo nome): vence o mais novo em todos os servidores; o preterido fica guardado como inativo, com aviso ao administrador.
33. **GeoIP:** base em arquivo MMDB fornecida pelo operador, recarregada quando muda.
34. **Login:** conta local só com senha, sem segundo fator.
   - Risco aceito: uma senha vazada dá acesso às zonas da conta; no caso de um administrador, a todas.
35. **Papéis:** administrador (contas, zonas e servidores), editor e leitor, estes dois atribuídos por zona.
36. **Primeiro administrador:** usuário e senha iniciais por variável de ambiente.

### Propostas da Fase 2 (aceitas com o resumo)

- Monólito modular: um processo com DNS, sincronização, API, web e MCP. Sem mensageria nem cache externo.
- O que é sincronizado: zonas, histórico, contas, permissões, tokens, chaves TSIG e DNSSEC. O que é local: endereços de escuta, segredo do grupo e credencial inicial.
- Servidor novo só responde consultas depois da primeira cópia completa.
- Edição pela web ou API informa a versão lida; se o valor mudou desde então, é recusada com aviso.
- Serial do SOA calculado a partir da versão mais nova da zona, igual em todos os servidores sincronizados, e nunca diminui.
- O modelo de dados reserva o campo "view" desde o MVP, para evitar migração depois.
- Proteções do login só com senha: limite de tentativas, senha mínima de 12 caracteres e aviso na documentação.
- A variável do primeiro administrador só vale enquanto não existir nenhum administrador; a senha é trocada no primeiro acesso. Recuperação de acesso pela CLI, no servidor.
- Contrato formal: OpenAPI 3.1 para a API. Sem AsyncAPI, porque não há barramento de eventos; o protocolo de sincronização vira uma spec própria.

### Fase 3 (2026-12-11)

37. **Linguagem:** Go.
38. **Protocolo DNS próprio:** mensagens, tipos de registro, DNSSEC e TSIG são escritos neste projeto, usando a criptografia da biblioteca padrão. Para o resto, bibliotecas externas são permitidas, poucas e registradas.
   - Consequência: o plano precisa de uma fase só para o protocolo, com testes contra implementações conhecidas e testes com entradas malformadas (fuzzing).
39. **Armazenamento:** SQLite embutido, com driver sem CGO (`modernc.org/sqlite`). As respostas DNS saem da memória, não do banco.
40. **Interface web:** React e TypeScript, consumindo a API e embutida no binário.
41. **Entrega:** binário com unidade systemd e imagem Docker oficial, feita do mesmo binário.
42. **Plataformas de produção:** Linux amd64 e arm64. macOS só para desenvolvimento.
43. **Rede e portas:** as duas formas são suportadas, direto no host ou com portas redirecionadas pelo Docker.
   - HTTP e HTTPS (web, API, MCP, DoH): direto nas portas 80 e 443; em portas alternativas redirecionadas (2080 e 2443); ou atrás de proxy reverso Traefik, que termina o HTTPS e entrega HTTP ao udns-server.
   - DNS: 53 UDP e TCP, e DNS sobre TLS, sempre diretos (sem proxy), abertos no host ou redirecionados pelo Docker.
   - Consequência: o IP real do cliente HTTP vem de cabeçalho só quando o proxy é confiável. Para DNS, a documentação precisa avisar que o redirecionamento do Docker pode esconder o IP de origem e afetar as views.
44. **Pastas:** no host, configuração em `/etc/udns/server` e dados em `/var/lib/udns/server/`. No contêiner, `/data/` para configuração e dados, montada como volume. Incluir exemplo de configuração com systemd.
45. **Desenvolvimento:** um servidor local na máquina e um Docker Compose com três servidores para testar sincronização, queda e reconexão.
46. **Certificado do servidor:** arquivos indicados pelo operador (recarregados quando mudam) ou emissão automática por ACME para o nome do próprio servidor, no MVP. Não vale para os domínios hospedados. Será reaproveitado por DoT e DoH.
47. **Configuração local:** arquivo YAML comentado e variáveis de ambiente, que prevalecem sobre ele.
48. **Licença:** Apache 2.0.
49. **Documentação de uso:** Markdown em `docs/`, lido no GitHub.

### Propostas da Fase 3 (aceitas com o resumo)

- Um repositório só, com o módulo Go `github.com/patrickbrandao/udns-server` e a interface em `web/`. Node.js é usado só para compilar a interface.
- Versões estáveis mais recentes de Go e Node.js LTS no início da implementação, fixadas no repositório.
- No host: processo sem root, com a capacidade de abrir as portas 53, 80, 443 e 853.
- No contêiner: o processo escuta em 2053 (DNS), 2853 (DoT), 2080 (HTTP), 2443 (HTTPS) e 2054 (sincronização). O operador redireciona as portas 53, 853, 80 e 443 do host, ou usa 2080 e 2443 diretamente.
- Exceção ao padrão de contêineres: publicar no host as portas 53, 80, 443 e 853, abaixo de 1024.
- Contêiner com 1 CPU, 256 MB, raiz somente leitura, sem root e escrita só em `/data/`. Em desenvolvimento, portas publicadas só em 127.0.0.1.
- Imagem em `ghcr.io/patrickbrandao/udns-server`, para amd64 e arm64.
- IP do cliente por cabeçalho só vindo de proxies listados na configuração; por padrão, nenhum.
- Login recusado em HTTP sem criptografia, exceto vindo de proxy confiável ou da própria máquina.
- Com Docker em uso, o `.env` da raiz é versionado, sem segredos; ajustar o `.gitignore` na Fase 7.

### Fase 4 (2026-12-11)

50. **Testes do protocolo DNS:** comparar respostas com as de outros servidores autoritativos e conferir o DNSSEC com ferramentas conhecidas, usadas só nos testes. Mais testes de unidade e fuzzing.
51. **Cobertura mínima:** 90% em protocolo DNS, DNSSEC, sincronização e permissões; 70% no resto.
52. **Integração contínua:** só local no início; CI na plataforma vem depois.
   - Consequência: um único comando local reúne lint, testes e compilação, e um gancho de Git o executa antes do envio. As versões são geradas na máquina do mantenedor.
53. **Versões:** SemVer. Uma versão sincroniza com a imediatamente anterior, o que permite atualizar um servidor por vez. Publicação por tag, com binários e imagem assinados.
54. **Segredos em disco:** cifrados no banco com uma chave mestra local, em arquivo separado com permissão restrita.
   - Consequência: sem a chave mestra, um backup não recupera as chaves DNSSEC. A documentação manda guardá-la fora do servidor, separada do backup.
55. **Monitoramento:** métricas em formato Prometheus, logs em JSON, verificação de saúde e tela com o estado da sincronização. Sem envio de alertas.
56. **Backup:** cópia local cifrada e envio para armazenamento compatível com S3, com comandos para gerar e restaurar.
57. **Registro de consultas DNS:** desligado por padrão (só contagens). Ativável por prazo, ou por zona, com prazo ou por tempo indefinido. O modo debug registra todas as requisições e respostas.
58. **Escrita de logs:** fila circular (ring) em memória, descarregada por uma thread própria, para não afetar o desempenho do DNS.
59. **Histórico das zonas:** 90 dias por padrão, configurável por variável de ambiente.
60. **Destinos dos logs:** arquivo, syslog local, syslog remoto e saída padrão. O operador pode escolher mais de um ao mesmo tempo.
61. **Fila de logs cheia:** descarta o excedente e conta em uma métrica; o DNS nunca espera. Logs de segurança e auditoria usam outra fila.
62. **Registros de acesso (login, IP, hora):** 1 ano por padrão, configurável por variável de ambiente. Cobre os 6 meses do Marco Civil, art. 15, quando aplicável ao operador.

### Propostas da Fase 4 (aceitas com o resumo)

Retenção, com todos os prazos configuráveis:

| Dado | Prazo padrão | O que apaga |
|---|---|---|
| Histórico das zonas | 90 dias | rotina diária no servidor |
| Alterações do ACME (`_acme-challenge`) | 7 dias | rotina diária no servidor |
| Registros de acesso e auditoria | 1 ano | rotina diária no servidor |
| Logs em arquivo, inclusive consultas e debug | 7 dias ou 1 GB, o que vier antes | rotação do próprio servidor |
| Logs em syslog ou saída padrão | conforme o destino | syslog, journald ou Docker |
| Registro de consultas por prazo | até 72 h ligado | desligamento automático |
| Marcas de exclusão da sincronização | até todos os servidores do grupo confirmarem, e no mínimo 7 dias | rotina diária no servidor |
| Sessão web | 30 min sem uso, 24 h no máximo | expiração no servidor |
| Tokens de API e chaves TSIG | sem prazo, com data de expiração opcional | expiração ou revogação |
| Backups locais | 7 cópias diárias | rotação do próprio servidor |
| Backups no S3 | 30 dias | rotação do próprio servidor |
| Perfis de diagnóstico (pprof) | 7 dias | rotina diária no servidor |

- Backup diário em cada servidor, com cópia separada por servidor no S3. Teste automatizado de restauração antes de cada versão.
- Proteção contra abuso no MVP: limite de respostas por origem, resposta mínima a consultas ANY e UDP limitado a 1232 bytes, com TCP para o resto.
- Qualidade: golangci-lint e gofmt em Go; ESLint, Prettier e tsc na interface; govulncheck, npm audit e busca de segredos no comando local de verificação.
- Migrações de banco numeradas e aplicadas no início, com cópia automática do banco antes. Voltar de versão é restaurar essa cópia.
- Ambientes: desenvolvimento local, grupo em Docker para testes e produção. Sem homologação separada.
- Gatilho para a integração contínua na plataforma: primeira contribuição externa ou primeira versão pública, o que vier antes.

### Fase 5 (2026-12-11)

63. **Ferramentas de agente:** Claude Code, aberto a outras. Regras em `AGENTS.md`; `CLAUDE.md` só aponta para ele; papéis em `.claude/agents/`.
64. **Papéis:** cinco, por área: protocolo DNS e DNSSEC; sincronização e dados; API, acesso e MCP; interface web; revisor, que testa e não altera o produto.
65. **Git:** mudanças vão direto ao branch principal, sem PR.
66. **Specs:** agentes podem corrigir detalhes técnicos junto com o código. Requisitos e decisões dependem do usuário.

### Propostas da Fase 5 (aceitas com o resumo)

- Cada tarefa é feita em worktree própria. O agente atualiza a partir do principal, roda a verificação local completa e só então envia. Sem verificação aprovada, não envia.
- O revisor analisa cada entrega depois do envio. Um problema vira tarefa nova; se o principal quebrar, a entrega é revertida primeiro e corrigida depois.
- Detalhe técnico liberado: nome de campo interno, mensagem, exemplo, esclarecimento, correção de erro de texto. Não liberado: requisito, meta numérica, contrato público (API, configuração, protocolo de sincronização), segurança, retenção e escopo.
- Pastas: `internal/dns` e `internal/dnssec` (protocolo); `internal/store` e `internal/sync` (dados); `internal/api`, `internal/auth`, `internal/mcp` e `cmd/` (API); `web/` (interface); `test/` (revisor).
- Arquivos comuns (`go.mod`, migrações, `openapi.yaml`, Docker) são alterados por um agente de cada vez, quando a tarefa os lista.
- Commits em inglês, no padrão Conventional Commits, com o número da tarefa.
- O agente para e pergunta em: conflito com spec, impedimento em decisão travada, ação irreversível, mudança de contrato público, dependência externa nova e falha de segurança.
- Definition of Done: a padrão, com a cobertura da decisão 51.

### Ajustes da revisão final (Fase 6) (aceitos com a revisão)

1. **Primeiro servidor do grupo:** é marcado na configuração como início de um grupo novo. Só ele cria o primeiro administrador e responde sem esperar cópia. Os demais recebem contas e zonas do grupo. Sem isso, as propostas "servidor novo espera a primeira cópia" e "administrador por variável" se contradizem.
2. **Segredo do grupo:** fica na configuração local (arquivo com permissão restrita ou variável), não no banco cifrado. Corrige a pergunta que originou a decisão 54.
3. **Chave do backup:** própria, definida pelo operador e diferente da chave mestra. Com ela, o backup restaura tudo, inclusive as chaves DNSSEC. Substitui a consequência da decisão 54.
4. **Alerta de servidor isolado:** aparece na tela, nas métricas e nos logs; não é enviado (coerente com a decisão 55).
5. **Registros de acesso:** ficam só no servidor que os gerou. A auditoria de alterações nas zonas faz parte do histórico e é sincronizada.

Provisórias (aceitas com a revisão):

6. **Algoritmo DNSSEC:** ECDSA P-256 com SHA-256 (algoritmo 13). Revisar se: algum registrador usado não o aceitar.
7. **Canal de sincronização:** TLS 1.3 na porta 2054, com prova mútua do segredo do grupo ligada à sessão; o segredo nunca trafega. Revisar se: a análise de segurança da fase de sincronização apontar falha.
8. **Tipos de registro editáveis no MVP:** SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, DS, TLSA, SSHFP, SVCB e HTTPS. Revisar se: um domínio real precisar de outro tipo.

## Alternativas rejeitadas

- Ser o sucessor do Technitium no uDNS, ou um DNS interno ligado ao RailApp: o projeto é independente dos dois.
- Ser só um experimento técnico: opção oferecida e não escolhida.
- Adotar a especificação do kvsync v0.4 como está, ou descartá-la por completo: fica só o conceito.
- Atender apenas nomes internos: o foco são domínios públicos e reversos.
- Cobrir todas as RFCs vigentes, na 1.0 ou por uma matriz progressiva: o compromisso é só com o núcleo.
- Um único operador, ou vários administradores sem permissão por zona.
- MVP sem DNSSEC, MVP de um só servidor, ou todos os recursos no primeiro lançamento.
- Escala média (16 servidores, 10 mil zonas) ou grande (100 servidores, 100 mil zonas) como meta da primeira versão.
- Metas de 2 mil ou 50 mil consultas/s; propagação em até 5 ou 60 segundos.
- ACME só pela API, RFC 2136 adiado, ou o próprio servidor emitindo certificados dos domínios hospedados.
- Sucesso do MVP medido por domínio real em uso por 30 dias, ou por todos os domínios migrados.
- Interface e documentação em português, ou nos dois idiomas.
- Importação por arquivo de zona ou AXFR no MVP.
- Sincronizar a zona inteira (descarta edições simultâneas) ou conjuntos sem lote (zona pela metade por instantes).
- Ordenar só pelo relógio (edição ignorada sem aviso) ou guardar conflitos para o usuário resolver.
- Topologia livre com repasse (erro de configuração isola um grupo) ou servidor central (contraria a independência).
- Servidor isolado que recusa edições, ou que para de responder após um prazo.
- DNSSEC com uma chave por servidor (mudança no registrador ao incluir ou retirar servidor) ou assinado por quem edita (coordenação de renovação).
- KSK e ZSK separadas, com troca automática ou manual.
- Só NSEC (zona listável) ou negação gerada na hora (CPU por consulta).
- Identidade por servidor com convite, ou certificados de uma CA própria.
- Operar só por web e API, ou CLI sem MCP.
- Só auditoria sem restaurar, ou só o estado atual.
- CNAME sempre perder o conflito, ou manter a zona na última versão válida.
- Base GeoIP baixada automaticamente ou embutida no binário.
- Segundo fator (TOTP) opcional ou obrigatório; login OIDC no MVP.
- Papel de dono por zona, ou permissões detalhadas por registro e ação.
- Primeiro administrador criado pela CLI ou por código no log.
- MCP depois do MVP.
- Rust (desenvolvimento mais lento, ganho além da meta) e C (risco de falhas de memória).
- Biblioteca DNS pronta (miekg/dns), ou nenhuma biblioteca externa.
- Banco chave-valor embutido, arquivos em disco, ou PostgreSQL.
- HTML do servidor com htmx, ou Svelte.
- Entrega só em binário, só em imagem, ou com pacotes .deb e .rpm.
- Só Linux amd64, ou suporte a FreeBSD.
- Obrigar rede do host, ou obrigar portas publicadas, no Docker.
- Desenvolvimento só local ou em servidores remotos.
- Certificado só por arquivo, ou ACME do servidor adiado para depois do MVP.
- Configuração em TOML, ou só por variáveis de ambiente.
- Licenças MIT, AGPL 3.0 e GPL 3.0.
- Documentação em site próprio (GitHub Pages) ou embutida na interface.
- Testar só com exemplos das RFCs, ou só com uma biblioteca DNS.
- Cobertura única de 80%, ou sem mínimo.
- GitHub Actions desde o início, em camadas ou com tudo a cada mudança.
- Todos os servidores na mesma versão para sincronizar, ou compatibilidade em toda a versão major.
- Segredos protegidos só por permissão de arquivo, ou em cofre externo.
- Alertas por webhook, ou monitoramento sem métricas.
- Backup só local, só por comando, ou nenhum.
- Registro de consultas sempre ligado, por amostra ou completo.
- Histórico das zonas por 1 ano ou sem prazo.
- Esperar espaço na fila de logs.
- Registros de acesso por 30 dias ou 6 meses.
- Definições de papéis duplicadas para o Codex, ou só `AGENTS.md` sem subagentes.
- Três papéis, ou um agente geral.
- Branch com PR aprovado pelo usuário, ou merge pelo revisor.
- Specs alteradas só pelo usuário, ou sempre por proposta com aprovação.
- Decisões em uma seção do `CHANGELOG.md`: mistura decisões com histórico de versões; combina melhor com projetos pequenos.

## Tópicos pulados

- Mensageria e cache externos: um processo só por servidor, sem necessidade de barramento.
- Integrações externas do produto: o DNS não depende de serviço de terceiros; S3 e ACME são opcionais.
- Homologação separada: o grupo em Docker cumpre esse papel.
