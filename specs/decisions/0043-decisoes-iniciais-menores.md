# D-0043 — Decisões iniciais menores

Status: aceita
Data: 2026-12-11

## Contexto

Propostas apresentadas nos resumos das fases e aceitas pelo usuário.

## Decisão

As seguintes escolhas valem em conjunto:

- **Estrutura:** monólito modular em um processo, sem mensageria nem cache externo. Um repositório só, com o módulo Go `github.com/patrickbrandao/udns-server` e a interface em `web/`.
- **Dados sincronizados:** zonas, histórico, contas, permissões, tokens, chaves TSIG e DNSSEC. São locais: configuração, segredo do grupo, credencial inicial, sessões e registros de acesso.
- **Edição simultânea:** a edição informa a versão lida; se o valor mudou desde então, é recusada com aviso.
- **Serial do SOA:** calculado a partir da versão mais nova da zona, igual em todos os servidores sincronizados, e nunca diminui.
- **Views:** o modelo de dados reserva o campo desde o MVP.
- **Contratos:** OpenAPI 3.1 para a API. O protocolo de sincronização tem spec própria. Sem AsyncAPI.
- **Contra abuso:** limite de respostas por origem, resposta mínima a consultas ANY e UDP de até 1232 bytes.
- **Contêiner:** 1 CPU, 256 MB, raiz somente leitura, sem root e escrita só em `/data/`.
- **Qualidade:** golangci-lint e gofmt; ESLint, Prettier e tsc; govulncheck, npm audit e busca de segredos.
- **Migrações de banco:** numeradas, aplicadas no início, com cópia automática antes. *(Emendado por [D-0066](0066-rollback-de-migracao-e-reingresso-em-grupo.md) em 2026-12-26: voltar de versão em grupo multi-nó usa reingresso limpo; restaurar `udns.db.schema-<n>` aplica-se apenas a nó único ou rollback total simultâneo do grupo.)*
- **Ambientes:** desenvolvimento local, grupo em Docker para testes e produção, sem homologação separada.

## Motivo

São padrões coerentes com as decisões maiores, sem alternativa que o usuário tenha preferido.

## Alternativas rejeitadas

Nenhuma alternativa foi avaliada na entrevista.

## Consequências

- Nenhuma alternativa foi avaliada para estes itens; um agente que veja problema em algum deles reporta, sem mudar.
