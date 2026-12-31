# 011 — Interface web

Status: aprovada
Depende de: 009, 010

## Contexto

É o meio principal de administração para pessoas. Vai embutida no binário e só usa a API pública.

## Requisitos

- RF-01: cobrir as telas abaixo.
- RF-02: funcionar em telas a partir de 360 px de largura.
- RF-03: mostrar só o que a conta pode ver e fazer.
- RNF-01: carregar em até 2 segundos em conexão de 10 Mbit/s, com até 500 KB comprimidos no primeiro acesso.
- RNF-02: acessível por teclado e leitor de tela, no nível AA da WCAG 2.2.

## Comportamento

| Tela | Conteúdo | Fase |
|---|---|---|
| Login e troca de senha | entrada, troca obrigatória no primeiro acesso | F2 |
| Zonas | lista com busca, estado do DNSSEC; criar e excluir | F2 |
| Zona | registros com filtro, edição de várias linhas em um lote, formulários estruturados para os tipos principais e modo texto de arquivo de zona para os demais tipos RFC ativos e `TYPEnnn` (`D-0054`), metadados por registro (`disabled`, comentário, `expires_at`, `auto_hints`, `sync_ptr`, pesos de Weighted Round Robin), estado/roteamento de zona (`disabled`, `alias_of`, `template`, `auto_ptr`) e importação/exportação/clonagem de zonas (`D-0055`, `D-0057`) | F2, F8, F10 e F11 |
| Zona reversa | criação a partir de um bloco de IPs | F2 |
| DNSSEC | estado, DS para copiar, processo de troca | F2 |
| Histórico | linha do tempo, comparação e restauração | F3 |
| Contas e permissões | contas, papéis por zona, tokens e chaves TSIG | F2 e F3 |
| Servidores | estado de cada um, atraso, conexões, avisos | F3 |
| Logs e auditoria | registro de consultas por zona, modo debug, auditoria, acessos | F4 |
| Grupos de registros | criação, edição, histórico, vínculo/desvínculo em massa e preview de impacto ([021](021-grupos-de-registros.md)) | F18 |
| Multi-tenancy e views granulares | matriz de permissões por zona, view e grupo em `UserPage`, e tela de Tenants ([022](022-multi-tenancy-e-views-granulares.md)) | F19 |
| Chaves privadas | painel unificado **Keys** (DNSSEC, TSIG, TLS/ACME com CSR/upload e System Keys, [020](020-gestao-de-chaves-privadas.md)) | F20 |
| `$GENERATE` | aba **Generate** na zona (sintaxe BIND/CIDR, vínculo direto ↔ reverso, live preview e simulador de override, [023](023-generate-dinamico-direto-e-reverso.md)) | F21 |
| Navegação, árvore e busca global | modo `All` virtualizado, paginação configurável, visão **Tree** (domínios + grupos) e busca global `/search` + atalho `/` ou `Ctrl+K` ([024](024-navegacao-arvore-paginacao-e-busca-global.md)) | F22 |
| Certificados de zona/registro e suíte assimétrica PQC | opção de certificado na criação de zona, toggle dedicado no registro (self-service por editor), aba **Certificate** na zona (status, hashes, downloads sem senha por padrão, histórico de 5 anos, upload manual, snippets `curl`/`cert pull`) e abas **Zone Certificates** e **Managed Keys** no painel **Keys** ([025](025-certificados-automaticos-e-chaves-pqc.md)) | F23 |

Regras:

- Edição recusada por versão antiga mostra o valor atual ao lado do digitado, sem perder o texto.
- Excluir uma zona exige digitar o nome dela.
- Registros inativos por incompatibilidade aparecem marcados, com o motivo.
- Um aviso fixo indica quando o servidor está isolado ou atrasado. Em telas em que os avisos e a barra de pendências
  deixariam pouco espaço útil, eles rolam com a página; nesse caso, a barra de pendências e a revisão antes de gravar
  repetem o estado do servidor. A revisão também o repete quando ocupa a tela inteira e cobre os avisos.
- Textos em inglês; horas no fuso do navegador, com UTC ao lado.
- Tema claro e escuro, conforme o sistema.

## Interfaces e contratos

Consome só `/api/v1`. Os tipos em TypeScript são gerados do `openapi.yaml`. Nenhum recurso é carregado de terceiros,
e a política de segurança de conteúdo do navegador bloqueia origens externas.

## Dados

Guarda no navegador só preferências de exibição. Nenhum token ou dado de zona.

## Critérios de aceite

- [ ] Cada tela tem teste automatizado em navegador para o fluxo principal e um de erro.
- [ ] Verificação automática de acessibilidade sem falha grave.
- [ ] Um editor e um leitor não veem ações que a API recusaria.

## Fora de escopo

- Outros idiomas e gráficos históricos. (Importação/exportação universal de zonas entra na F10, conforme D-0055.)

## Decisões relacionadas

D-0018, D-0026, D-0031, D-0054, D-0055, D-0057, D-0069, D-0070, D-0071, D-0072, D-0073, D-0074
