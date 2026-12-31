# 010 — Contas e acesso

Status: aprovada
Depende de: 007

## Contexto

Várias pessoas usam a mesma instalação, e cada uma vê só as próprias zonas. O login é só com senha (D-0020), o que
torna as demais proteções obrigatórias.

## Requisitos

- RF-01: contas locais com senha, criadas só por administradores.
- RF-02: papéis de administrador, editor e leitor; os dois últimos por zona.
- RF-03: tokens de API com permissão igual ou menor que a da conta.
- RF-04: criar o primeiro administrador a partir da configuração.
- RF-05: recuperar o acesso pela CLI, no servidor.

## Comportamento

### Papéis

| Ação | Administrador | Editor da zona | Leitor da zona |
|---|---|---|---|
| Ver registros e histórico | sim | sim | sim |
| Alterar registros e restaurar | sim | sim | não |
| Criar chave TSIG da zona | sim | sim | não |
| Criar token próprio | sim | sim, até o próprio alcance | sim, só leitura |
| Criar e excluir zonas | sim | não | não |
| DNSSEC e registro de consultas | sim | não | não |
| Contas, permissões, servidores, auditoria | sim | não | não |

O último administrador ativo não pode ser excluído, desativado nem rebaixado. A partir da F19 ([022](022-multi-tenancy-e-views-granulares.md), `D-0070`), este modelo base é estendido para multi-tenancy granular com capacidades por zona (`zone_admin`), permissões independentes por **view** dentro do mesmo domínio (`views_mode: "explicit"` com isolamento *fail-closed* inclusive em rolling upgrade `D-0034`), permissões por **grupo de registros** e entidade **Tenants** com cotas (mantendo a criação de contas locais exclusiva do Administrador Global).

### Senhas

- De 12 a 128 caracteres, sem regra de composição; recusadas as que contêm o nome do usuário e as de uma lista de
  senhas comuns embutida.
- Guardadas com Argon2id.
- Criada ou redefinida por administrador: troca obrigatória no primeiro acesso.
- Trocar a senha encerra as demais sessões da conta no servidor e, nos outros, assim que a mudança chegar.

### Login

- 5 falhas em 15 minutos para a mesma conta e o mesmo IP: espera de 15 minutos.
- 50 falhas em 1 hora do mesmo IP: espera de 1 hora.
- A mensagem de erro é a mesma para conta inexistente e senha errada, e o tempo de resposta também.
- Recusado em HTTP sem criptografia, com as exceções de [003](003-infraestrutura-e-operacao.md).

### Sessão

- Cookie `HttpOnly`, `Secure` e `SameSite=Strict`, e proteção contra requisição forjada de outro site.
- 30 minutos sem uso, 24 horas no máximo.
- Vale só no servidor em que foi criada; não é sincronizada.

### Tokens

- Pertencem a uma conta, com nome, zonas, papel e expiração opcional.
- Podem ser restritos a registros TXT em `_acme-challenge` ([013](013-acme-e-dns-update.md)) ou a regras granulares (`rules`, F11) por padrão de nome e tipos de registro; em ambos os casos operam exclusivamente na view padrão da zona (rotas `/views` e consultas/edições com parâmetro `view` na API HTTP ou no MCP são recusadas com `403` antes de consultar a existência da view, sem revelar views nomeadas ou privadas).
- O valor aparece uma única vez; o banco guarda só o resumo criptográfico.
- Perder a permissão na zona reduz o token na mesma hora.
- Um token não cria, altera nem exclui contas, permissões, tokens nem muda senhas: só uma sessão faz isso (D-0053). A partir da F20 ([020](020-gestao-de-chaves-privadas.md), `D-0071`), tokens suportam as capacidades opt-in `manage_keys` e `export_private_keys` (exigidas para chaves DNSSEC/TSIG/TLS-servidor/sistema quando `keys.require_special_token_capability: true`, padrão configurável na F23). A partir da F19 ([022](022-multi-tenancy-e-views-granulares.md), `D-0070`), o escopo do token também pode restringir views específicas e grupos de registros específicos. A partir da F23 ([025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`), tokens suportam adicionalmente a capacidade opt-in dedicada **`download_zone_certificates`** (combinável com `role: viewer`, lista de `zones` e lista opcional `certificates`, separada de `export_private_keys` para permitir a servidores web baixar apenas o certificado e a chave privada do próprio domínio sem acesso a DNSSEC/TSIG); o download de chaves privadas ocorre sem senha por padrão, com camadas extras configuráveis via `keys.*` em [016](016-configuracao-e-cli.md).

### Permissão na gravação

A permissão é conferida quando o pedido chega e, de novo, na vez de gravar. Quem a perdeu no intervalo tem o pedido recusado. Ao definir `alias_of` ou `template` em `PUT /zones/{zone}/options`, a permissão de leitura (`ReadRecords`) é conferida em toda a cadeia de zonas referenciadas (`alias_of`/`template` direta e transitiva) antes de validar a existência, o estado ou ciclos de cada salto, respondendo `404` quando qualquer zona da cadeia está fora do alcance da credencial.

### Primeiro administrador

- Criado a partir de `admin.username` e `admin.password`, só no servidor com `sync.new_group` e só se não houver
  nenhum administrador.
- A senha precisa ser trocada no primeiro acesso.
- Enquanto a variável existir depois disso, o servidor avisa no log a cada início.

### Recuperação

`udns-server admin reset-password <conta>` define uma senha temporária. Exige acesso ao servidor e à pasta de dados,
e fica na auditoria.

## Interfaces e contratos

Rotas em [009](009-api-http.md).

## Dados

Contas, permissões e tokens são sincronizados. Sessões, contagem de falhas e registros de acesso são locais.

## Critérios de aceite

- [ ] A tabela de papéis é testada por completo na API, no MCP e no DNS UPDATE.
- [ ] Nenhuma combinação de token e permissão alcança uma zona fora do alcance da conta.
- [ ] Os limites de tentativa são testados com relógio simulado.

## Fora de escopo

- Segundo fator, OIDC, autocadastro e recuperação por e-mail.

## Decisões relacionadas

D-0020, D-0021 (emendada por D-0070), D-0022, D-0053 (emendada por D-0071), D-0067, D-0070, D-0071 (emendada por D-0074), D-0074
