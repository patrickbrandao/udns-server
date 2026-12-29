# D-0070 — Multi-tenancy e permissões granulares por domínio, view e grupo

Status: aceita
Data: 2026-12-28
Emenda: D-0021

## Contexto

A decisão `D-0021` definiu papéis apenas no par `(conta, zona)` para o MVP. Para operar o `udns-server` como plataforma DNS autoritativa multi-tenant real, é necessário delegar permissões por domínio específico com capacidades granulares, controlar acesso por **view específica** dentro de um mesmo domínio (impedindo um editor de uma view de ver ou alterar outras views), conceder acesso específico a **grupos de registros** (`021`) e organizar recursos em **Tenants** com cotas.

## Decisão

Emendar `D-0021` para adotar o modelo multi-tenant em quatro dimensões — zona (com capacidades granulares e `zone_admin`), view específica (`views_mode: "explicit"` cobrindo `@default` e cada view nomeada), grupo de registros (`KindGroupPermission`) e entidade **Tenants** com cotas (`KindTenant` e `KindTenantMember`). Um `tenant_admin` gerencia exclusivamente recursos e permissões de contas já criadas pelo Administrador Global e associadas ao seu tenant (preservando RF-01 de `010`). O isolamento de views é estritamente *fail-closed*: contas sem permissão na view padrão não visualizam registros herdados dela na UI/API/MCP/busca, e contas com `views_mode: "explicit"` usam armazenamento segregado (`KindScopedPermission`) para que nós de versão minor anterior em rolling upgrade (`D-0034`) recusem o acesso até serem atualizados.

## Motivo

Entrega isolamento multi-tenant hermético (sem oráculos `404` nem vazamento cross-view/cross-tenant), preserva a criação centralizada de contas pelo Administrador Global e garante segurança *fail-closed* durante atualizações graduais do cluster P2P.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Permitir que `tenant_admin` crie ou desative contas locais diretamente: rejeitada para preservar RF-01 de `010` e o controle central de contas pelo Administrador Global.
- Abrir mão de Tenants deixando apenas atribuições manuais conta-a-conta: rejeitada por dificultar operação com centenas de domínios multi-tenant.
- Exibir registros herdados da view padrão em modo leitura para usuários sem acesso a `@default`, ou manter acesso aberto em nós antigos durante rolling upgrade: rejeitadas por quebrarem o isolamento estrito entre views.

## Consequências

- Cria a spec `022-multi-tenancy-e-views-granulares.md` (fase F19, versão `0.16.0`).
- Emenda `D-0021` e atualiza `000`, `004`, `007`, `009`, `010`, `011`, `012`, `017` e `PLAN.md`.
- Mantém `views_mode: "all"` retrocompatível para permissões legadas pré-F19.
