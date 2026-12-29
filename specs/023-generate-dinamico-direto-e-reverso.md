# 023 — Diretiva `$GENERATE` dinâmica e vinculação direto ↔ reverso

Status: aprovada (fase F21, versão `0.18.0`, aprovada pelo usuário em 2026-12-28 — D-0072)
Depende de: 005, 006, 007, 008, 009, 011, 012, 017, 019

## Contexto

Na fase F11 (`D-0057`), foi implementado o recurso `Auto-PTR` apenas para síntese de registros `PTR` em zonas reversas com um único padrão simples (`prefix + ip + suffix`). Em operações reais de provedores, redes corporativas e datacenters, esse recurso é insuficiente porque:

- Não suporta a sintaxe padrão **`$GENERATE`** amplamente adotada no ecossistema DNS (BIND), com faixas numéricas, passos (`step`), modificadores de formatação (`${offset,width,base}`) e geração de registros diretos (`A`, `AAAA`, `CNAME`, `DNAME`, `TXT`, etc.) além de reversos (`PTR`).
- Não cria **vinculação automática bidirecional** entre DNS reverso (`PTR`) e DNS direto (`A`/`AAAA`) para garantir FCrDNS (*Forward-Confirmed reverse DNS*) a partir de uma única regra, sem popular milhares ou milhões de registros nas zonas.
- Não há tratamento formal de importação/exportação da diretiva `$GENERATE` em arquivos BIND (`internal/dns/zoneimport.go`).

Esta especificação define o motor de **regras `$GENERATE` dinâmicas pré-compiladas** (sem materializar/popular a zona em banco ou RAM), com **vinculação automática direto ↔ reverso** e **precedência estrita de registros explícitos sem duplicação**.

## Requisitos

- RF-01: suportar regras `$GENERATE` dinâmicas por zona `primary` (e opcionalmente por view nomeada) capazes de sintetizar registros reversos (`PTR`) e diretos (`A`, `AAAA`, `CNAME`, `DNAME`, `TXT`, `NS`, entre outros tipos editáveis) **sem popular o banco nem a árvore de registros da zona** com todos os itens da faixa.
- RF-02: suportar a sintaxe completa do `$GENERATE` do BIND (`start-stop[/step] lhs [ttl] [class] type rhs`, incluindo `${offset,width,base}` e `$$`) e um modo estruturado por **bloco CIDR IPv4/IPv6** para redes amplas (ex.: `/22` IPv4 ou `/48`/`/64` IPv6) com síntese em tempo constante $O(1)$.
- RF-03: oferecer **vinculação automática bidirecional direto ↔ reverso** (`link_pair`): uma regra `$GENERATE` de `PTR` (na zona reversa) sintetiza automaticamente os registros `A`/`AAAA` correspondentes na zona direta vinculada — e vice-versa, uma regra `$GENERATE` de `A`/`AAAA` (na zona direta) sintetiza automaticamente os `PTR` correspondentes na zona reversa vinculada — sem duplicar regras nem popular nenhuma das duas zonas.
- RF-04: garantir **precedência absoluta de registros explícitos sem duplicação**: sempre que o usuário criar um registro específico (na zona reversa ou direta, inclusive via `sync_ptr: true` ou Grupo de registros) para um nome coberto por `$GENERATE`, o registro explícito prevalece integralmente e o registro sintético do `$GENERATE` perde preferência (nunca retornando registros duplicados).
- RF-05: suportar importação e exportação de diretivas `$GENERATE` no formato BIND, gestão completa na **API HTTP**, na **Interface Web**, no **MCP** e na **CLI**, e integração com a busca global ([024](024-navegacao-arvore-paginacao-e-busca-global.md)).
- RF-06: suportar **DNSSEC completo em zonas com `$GENERATE` dinâmico (e `Auto-PTR`)** de faixas ilimitadas via **assinatura *on-the-fly* na consulta** e **Minimally Covering NSEC (RFC 4470 — White Lies)** (`D-0072`), protegida por cache LRU limitado em memória e limitador de taxa de CPU/assinaturas contra ataques *water torture*, preservando a pré-assinatura total de [006](006-dnssec.md) em todas as zonas estáticas.
- RNF-01: a síntese de uma regra `$GENERATE` durante uma consulta DNS opera em tempo $O(1)$ por regra, mantendo as metas de 10 mil consultas/s e ≤ 5 ms de [000](000-visao-geral.md) (em zonas sem DNSSEC ou com cache LRU quente em zonas assinadas) e o teto de 256 MB de RAM de [003](003-infraestrutura-e-operacao.md), mesmo para faixas com milhões de IPs.

## Comportamento

### 1. Dois modos de definição de regras `$GENERATE`

Cada zona `primary` (e opcionalmente cada view nomeada) suporta até **128 regras `$GENERATE`** ordenadas por `priority` crescente (desempate por `id`):

#### A. Modo BIND padrão (`range`)

Sintaxe idêntica à diretiva BIND:

```text
$GENERATE start-stop[/step] lhs [ttl] [class] type rhs
```

- `start`, `stop`: inteiros não negativos (`uint64`, `0 <= start <= stop`), com `step >= 1` (padrão `1`).
- **`$` e modificadores `${offset,width,base}`:**
  - `$` é substituído pelo valor atual da iteração em base decimal (`${0,0,d}`).
  - `${offset,width,base}` aplica `val = iterador + offset` (com `offset` inteiro assinado; iteradores cujo `val < 0` são inválidos na validação de fronteira), formata com largura mínima `width` preenchida com zeros à esquerda (`0..32`), na base:
    - `d`: decimal;
    - `o`: octal;
    - `x` / `X`: hexadecimal minúsculo / maiúsculo;
    - `n` / `N`: nibbles IPv6 reversos separados por ponto (minúsculo / maiúsculo, ex.: valor `0x12ab` com largura `4` → `b.a.2.1`).
  - `$$` representa um caractere `$` literal.
- **Exemplos:**
  - Reverso IPv4 (em `0.2.192.in-addr.arpa.`): `$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.`
  - Direto IPv4 (em `clients.example.com.`): `$GENERATE 1-254 host-$ 3600 IN A 192.0.2.$`
  - Reverso IPv4 com passo e padding: `$GENERATE 0-255/1 $ 3600 IN PTR ip-${0,3,d}.isp.example.net.`
  - Direto IPv6: `$GENERATE 1-65535 v6-${0,4,x} 3600 IN AAAA 2001:db8:1::${0,4,x}`
  - CNAME em massa: `$GENERATE 1-500 app-$ 300 IN CNAME lb.example.com.`

#### B. Modo Bloco CIDR (`cidr`)

Para blocos IPv4 maiores que `/24` (ex.: `198.51.100.0/22` abrangendo múltiplos octetos) ou prefixos IPv6 arbitrários (ex.: `2001:db8:abcd::/48` ou `/64`), onde um único iterador `$` não descreve ergonomicamente vários octetos/nibbles:

- Especifica `cidr` (ex.: `198.51.100.0/22` ou `2001:db8:1::/64`), `ttl`, `template` de hostname (ex.: `host-{ip-dash}.clients.example.com.` ou `dyn-{oct3}-{oct4}.example.com.` ou `v6-{ip-hex}.example.com.`) e `separator` (padrão `-`).
- Substitui e generaliza o `Auto-PTR` da F11 (que permanece 100% compatível como uma regra implícita de modo `cidr` cobrindo o prefixo inteiro da zona reversa).

### 2. Vinculação automática bidirecional Direto ↔ Reverso

Qualquer regra `$GENERATE` cujo tipo seja `PTR` (em zona reversa `in-addr.arpa.`/`ip6.arpa.`) ou `A`/`AAAA` (em zona direta) pode habilitar **`linked_pair: true`** apontando para a zona complementar (`linked_zone`, ou inferida automaticamente se não informada):

- **Criada na zona reversa (`PTR` + `linked_pair: true`):**
  - Regra na zona `0.2.192.in-addr.arpa.`: `$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.`
  - O compilador valida que o `rhs` (`host-$.clients.example.com.`) pertence à zona direta `clients.example.com.` (ou `example.com.`) hospedada como `primary` ativa no servidor e que o mapeamento `índice ↔ hostname` é **injetivo e unicamente reversível em $O(1)$**.
  - Automaticamente, sem gravar nenhum registro na zona direta, o snapshot em memória da zona `clients.example.com.` recebe um sintetizador pareado que responde `host-10.clients.example.com. IN A 192.0.2.10`!
- **Criada na zona direta (`A`/`AAAA` + `linked_pair: true`):**
  - Regra na zona `clients.example.com.`: `$GENERATE 1-254 host-$ 3600 IN A 192.0.2.$`
  - O compilador valida que o `rhs` (`192.0.2.$`) cai dentro da zona reversa `0.2.192.in-addr.arpa.` hospedada como `primary` ativa no servidor e que o mapeamento `índice ↔ IP` é reversível em $O(1)$.
  - Automaticamente, sem gravar nenhum registro na zona reversa, o snapshot em memória da zona `0.2.192.in-addr.arpa.` recebe um sintetizador pareado que responde `10.0.2.192.in-addr.arpa. IN PTR host-10.clients.example.com.`!
- **Validação de reversibilidade na criação:**
  - Para garantir $O(1)$ sem tabelas nem varredura linear, o template do lado inverso deve permitir extrair exatamente o valor do iterador `$` (ou os bytes do IP no modo `cidr`) a partir do QNAME consultado (por exemplo, prefixo fixo + representação canônica do iterador/IP + sufixo fixo). Templates ambíguos (ex.: dois `$` adjacentes sem delimitador como `host-$$.example.com.`) são aceitos para geração unidirecional, mas recusados com `422 invalid_request` quando `linked_pair: true`.
- **Autorização multi-tenant e ciclo de vida da zona pareada (`D-0067`):**
  - Habilitar `linked_pair: true` exige permissão de edição (`Editor` + `manage_generate`, [022](022-multi-tenancy-e-views-granulares.md)) em **ambas** as zonas envolvidas (se a zona alvo não existir ou estiver fora do alcance do chamador, retorna `404 not_found` sem oráculo).
  - Se a zona pareada for posteriormente excluída, marcada como `disabled: true` ou mudar de `kind`, o sintetizador pareado é suspenso silenciosamente com aviso operacional na regra, sem derrubar a zona de origem. Se a zona pareada tiver DNSSEC ativo, ela assina os registros sintetizados pareados automaticamente com sua própria chave CSK pelo motor *on-the-fly* da seção 4.

### 3. Precedência absoluta de registros explícitos (sem duplicação)

A ordem de resolução de qualquer consulta DNS numa zona com regras `$GENERATE` é estritamente:

1. **Árvore explícita da zona/view** (registros criados diretamente pelo usuário + registros herdados de Grupos de Registros de [021](021-grupos-de-registros.md)):
   - Se o `QNAME` **existe** na árvore explícita da zona/view (seja com o mesmo tipo, seja com `CNAME`, seja com outro tipo explícito, ou sob delegação `NS`):
     - **A árvore explícita vence integralmente.** Nenhuma regra `$GENERATE` (direta ou pareada) é consultada para aquele `QNAME`.
     - Consequência imediata: quando o usuário cria `10.0.2.192.in-addr.arpa. IN PTR mail.empresa.com.`, a consulta `PTR` devolve **apenas** `mail.empresa.com.` — o `host-10.clients.example.com.` do `$GENERATE` perde preferência e **nunca duplica**.
     - O mesmo vale no lado direto: criar `host-10.clients.example.com. IN A 203.0.113.50` (ou `CNAME`) faz o `$GENERATE` perder preferência e não retornar `192.0.2.10`.
   - **Nota sobre registros explícitos de outro tipo no mesmo nome:** por padrão (`override_mode: "owner"`), a presença de `PTR` explícito (ou `CNAME`) suprime `PTR` sintético; se um nome tiver apenas um `TXT` explícito (ex.: `_info` ou anotação), configuravelmente (`override_mode: "rrtype"` | `"owner"`, padrão `"rrtype"` para tipos compatíveis e sempre suprimido se houver `CNAME` ou mesmo `rrtype`):
     - No modo `"rrtype"` *(padrão)*: um `PTR` explícito suprime o `PTR` sintético (sem duplicar); um `A` explícito suprime o `A` sintético (sem duplicar); um `CNAME` explícito suprime **todos** os tipos sintéticos (RFC 1034 §3.6.2); um `TXT` explícito no mesmo nome continua convivendo com o `A`/`PTR` sintético.
     - No modo `"owner"`: qualquer registro explícito no nome suprime completamente o `$GENERATE` para aquele nome.
2. **Supressão cruzada de FCrDNS em regras vinculadas (`suppress_paired_override`, padrão `true`):**
   - Considere uma regra vinculada gerando `10.0.2.192.in-addr.arpa. PTR host-10.clients.example.com.` ↔ `host-10.clients.example.com. A 192.0.2.10`.
   - Quando o usuário cria um `PTR` explícito em `10.0.2.192.in-addr.arpa.` apontando para **outro** hostname (`mail.empresa.com.`), o índice de overrides da zona reversa registra que o IP `192.0.2.10` tem `PTR` explícito.
   - Com `suppress_paired_override: true` *(padrão)*, o sintetizador pareado na zona direta `clients.example.com.` deixa automaticamente de sintetizar `host-10.clients.example.com. A 192.0.2.10` (evitando um registro `A` órfão apontando para um IP que agora pertence a `mail.empresa.com.`).
   - Se o usuário excluir o `PTR` explícito, tanto o `PTR` quanto o `A` sintéticos do `$GENERATE` voltam automaticamente a responder!
   - Quando o usuário cria `mail.empresa.com. A 192.0.2.10` com `sync_ptr: true` (F10), o `sync_ptr` cria o `PTR` explícito `10.0.2.192.in-addr.arpa. PTR mail.empresa.com.`, que automaticamente sobrepõe o `$GENERATE` sem duplicar e aciona a supressão cruzada acima.
3. **Regras `$GENERATE` da própria zona/view** (em ordem crescente de `priority`, depois regras pareadas vindas de outra zona):
   - A primeira regra ativa cujo intervalo/CIDR e template casam com o `QNAME` sintetiza a resposta; regras seguintes não são acumuladas (sem duplicação entre regras sobrepostas).
   - Se o `QNAME` casa com uma regra `$GENERATE`, mas o `QTYPE` consultado não é o tipo gerado pela regra (e não é `ANY`), responde `NOERROR/NODATA` com `SOA` na autoridade.
   - **Empty Non-Terminals (RFC 8020):** qualquer nome ancestral intermediário válido entre o ápice da zona e nomes geráveis pela regra (ex.: `0.2.192.in-addr.arpa.` ou nibbles intermediários em `ip6.arpa.`) responde `NOERROR/NODATA`, nunca `NXDOMAIN`.
4. **Curingas explícitos (`*`) da zona:** um registro explícito curinga (`*.clients.example.com.`) tem precedência **menor** que um nome concreto gerado por `$GENERATE` (`host-10.clients.example.com.`), exatamente como na semântica do BIND (onde `$GENERATE` equivale a nomes concretos da zona).

### 4. DNSSEC *on-the-fly* com RFC 4470 (White Lies), Transferências (`019`) e Importação/Exportação BIND

Conforme a decisão **`D-0072`** (que reabre `D-0057` e emenda `D-0016` especificamente para zonas com síntese dinâmica):

#### A. Motor DNSSEC *on-the-fly* para zonas com `$GENERATE` ou `Auto-PTR` dinâmico

- **Separação estático vs dinâmico:** zonas **sem** regras `$GENERATE`/`Auto-PTR` ativas continuam 100% no modelo de pré-assinatura total de [006](006-dnssec.md) (sem manter chave privada em memória no caminho de consulta). Apenas zonas que tenham simultaneamente **DNSSEC ativo** e ao menos uma regra `$GENERATE` (direta ou pareada) ou `Auto-PTR` ativa entram em modo de assinatura híbrida:
  1. **Registros explícitos da zona** (`SOA`, `NS`, `DNSKEY`, overrides explícitos e registros herdados de grupos) continuam **pré-assinados** normalmente na carga/edição/renovação.
  2. **Respostas positivas sintetizadas** (`PTR`, `A`, `AAAA`, etc. com `DO=1`) são assinadas *on-the-fly* com todas as chaves CSK assinantes ativas da zona (suportando integralmente rollover CSK e *Algorithm Rollover* RFC 6781 §4.1.4!). As assinaturas têm `inception = now - 1h` e `expiration = now + dynamic_sig_ttl` (padrão `6h`, configurável entre `1h` e `24h`).
  3. **Negação autenticada via Minimally Covering NSEC (RFC 4470 / RFC 4471 — White Lies):**
     - Como faixas não materializadas (ex.: IPv6 `/64`) não podem ser enumeradas em cadeia fechada `NSEC3`, zonas em modo híbrido usam automaticamente **RFC 4470 NSEC dinâmico** (emitindo aviso claro na API/UI se a zona estava configurada com `NSEC3`, e mantendo `NSEC` tradicional/NSEC3 intacto assim que a última regra dinâmica for removida):
       - **`NXDOMAIN` de `qname`:** sintetiza e assina um registro `NSEC` cobrindo estritamente o intervalo mínimo ao redor de `qname` (`owner = prev_canonical(qname)`, `next = next_canonical(qname)` — RFC 4470 §3.1) com bitmap `RRSIG NSEC`, provando que `qname` não existe sem enumerar a zona; quando necessário (quando `qname` não é coberto por curinga), inclui o `NSEC` mínimo cobrindo `*.closest_encloser` (RFC 4035 §3.1.3.2 / RFC 4470 §3.2).
       - **`NODATA` (nome existente via `$GENERATE` ou ENT RFC 8020, mas `QTYPE` ausente):** sintetiza e assina `NSEC` com `owner = qname`, `next = \000.<qname>`, bitmap contendo exatamente os tipos existentes naquele nome + `RRSIG NSEC` (ou apenas `RRSIG NSEC` para Empty Non-Terminals).
       - **Curinga explícito (`*`) em zona híbrida:** inclui o `NSEC` mínimo provando inexistência do `qname` exato junto com a assinatura do conjunto expandido.
  4. **Cache LRU limitado em memória (`dnssec.dynamic_cache_size`):**
     - Assinaturas e provas RFC 4470 recém-geradas ficam em um cache LRU lock-striped/sharded de tamanho limitado (padrão `16.384` entradas, ~4–8 MB no teto, contabilizado em `udns_zone_memory_bytes`), reutilizando entradas enquanto restar mais da metade de `dynamic_sig_ttl`, e invalidado imediatamente em edições de regras, overrides explícitos ou rollover de chave.
  5. **Proteção contra ataque de CPU (*signing DoS* / *water torture*):**
     - Além do RRL semântico de [005](005-protocolo-dns.md) (que agrega `nxdomain`/`nodata` por zona), o assinador *on-the-fly* impõe um limitador dedicado de assinaturas criptográficas por segundo: `dnssec.dynamic_sign_rate` global (padrão `2000/s`) e `dnssec.dynamic_sign_rate_per_net` por origem `/24` IPv4 ou `/56` IPv6 (padrão `50/s`).
     - Consultas que acertam o cache LRU ou registros pré-assinados **não** consomem cota do limitador. Acima da cota de novas assinaturas, o servidor responde `SERVFAIL` + EDE `Other` (ou aplica drop/TC conforme RRL) contabilizado em métrica própria, garantindo que um ataque de subdomínios aleatórios nunca degrade consultas em cache nem derrube o servidor.
  6. **Algoritmos e higiene de memória (`D-0059`, `D-0064`):**
     - Funciona com todos os algoritmos ativos (`8`, `10`, `13`, `14`, `15`, `16`), mas emite aviso operacional na API/UI recomendando **`ECDSAP256SHA256` (`13`)** ou **`ED25519` (`15`)** quando o operador combina `$GENERATE` dinâmico + DNSSEC com chaves RSA (pelo custo de CPU ~10x–40x maior de RSA por assinatura sob demanda).
     - As chaves privadas em memória do assinador *on-the-fly* são zeradas imediatamente com `PrivateKey.Clear()` (`clear()`) ao desativar DNSSEC, concluir rollover, remover a última regra dinâmica ou encerrar o processo.

#### B. Importação/Exportação BIND e Transferências AXFR/IXFR (`019`)

- **Importação BIND (`internal/dns/zoneimport.go`):**
  - Passa a reconhecer a diretiva `$GENERATE`.
  - Por padrão (`generate_mode: "dynamic"`), importa cada diretiva `$GENERATE` como regra `KindGenerateRule` dinâmica (sem popular a zona, compatível tanto com zonas sem DNSSEC quanto com zonas assinadas graças a `D-0072`).
  - Opcionalmente (`generate_mode: "expand"`), permite expandir faixas pequenas (teto de 4.096 registros) em registros estáticos normais.
- **Exportação BIND:**
  - Exporta todas as regras `$GENERATE` ativas da zona como diretivas `$GENERATE` nativas (para modo `range`) ou comentário estruturado + diretiva equivalente, junto com os registros explícitos (overrides) normalmente, sem explodir a faixa em milhões de linhas.
- **Transferências AXFR / IXFR (`019`):**
  - Em zonas `primary` exportadas via `AXFR`/`IXFR`, regras `$GENERATE` possuem flag `expand_in_xfr` (`false` por padrão para faixas > 4.096; opcionalmente `true` para faixas ≤ `max_xfr_expand` configurável, padrão `4096` registros). Quando expandida em `AXFR`, registros que possuem override explícito na zona são **automaticamente omitidos** da expansão para não duplicar no secundário (e, em zonas assinadas, os registros expandidos saem com seus `RRSIG`s e cadeia `NSEC` coerente). Regras com faixa maior que o limite geram aviso operacional caso `allow_transfer` esteja habilitado na zona.

### 5. Compatibilidade com `Auto-PTR` (F11)

- Zonas existentes com `auto_ptr` configurado na F11 continuam funcionando sem quebra (`D-0034`). Na API/UI, `auto_ptr` permanece acessível e pode ser convertido para (ou gerenciado junto com) regras `$GENERATE` com opção de `linked_pair: true`.

## Interfaces e contratos

### Armazenamento e sincronização (`007`, `008`)

- Novo tipo de item versionado `KindGenerateRule` (`generate-rule`, identificado por `Zone`, `View`, `ID`), sincronizado via P2P em um único item compacto (~200–500 bytes por regra, independentemente do tamanho da faixa!).
- Campos principais de `GenerateRule`:
  - `id`, `zone`, `view` (`""` para padrão), `priority` (`int`), `disabled` (`bool`), `comment` (`string`);
  - `mode`: `"range"` | `"cidr"`;
  - Para `mode: "range"`: `start` (`uint64`), `stop` (`uint64`), `step` (`uint64`), `lhs` (`string`), `ttl` (`uint32`), `type` (`string`), `rhs` (`string`);
  - Para `mode: "cidr"`: `cidr` (`string`), `ttl` (`uint32`), `type` (`"PTR"` | `"A"` | `"AAAA"`), `template` (`string`), `separator` (`string`);
  - Vinculação: `linked_pair` (`bool`), `linked_zone` (`string`, opcional), `linked_view` (`string`, opcional), `suppress_paired_override` (`bool`, padrão `true`);
  - Sobrescrita e transferência: `override_mode` (`"rrtype"` | `"owner"`, padrão `"rrtype"`), `expand_in_xfr` (`bool`).

### API HTTP (`/api/v1`)

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET /zones/{zone}/generate` | listar regras `$GENERATE` da zona/view (incluindo regras pareadas vindas de outra zona, marcadas como `inherited_pair: true`) | leitor da zona/view |
| `POST /zones/{zone}/generate` | criar regra `$GENERATE` (aceita formato estruturado ou linha BIND raw `$GENERATE ...`, com `dry_run: true` para pré-visualizar amostras de registros gerados nos dois lados) | editor da zona/view + `manage_generate` (+ na zona pareada se `linked_pair: true`) |
| `PUT /zones/{zone}/generate/{id}` | editar regra `$GENERATE` (`If-Match`) | editor + `manage_generate` |
| `DELETE /zones/{zone}/generate/{id}` | excluir regra `$GENERATE` | editor + `manage_generate` |
| `POST /zones/{zone}/generate/preview` | testar/simular consulta para um FQDN ou IP específico, mostrando o que seria sintetizado e se há override explícito ativo | leitor da zona/view |

### Interface Web (`011`)

- Nova aba **Generate ($GENERATE)** dentro da tela da Zona (respeitando view selecionada):
  - Formulário estruturado (com alternador **BIND syntax** ↔ **CIDR block**), checkbox **Auto-link forward/reverse zone**, seletor da zona complementar e **Live Preview** mostrando os 5 primeiros e 5 últimos registros que serão sintetizados (tanto reverso quanto direto), sem popular a tabela de registros!
  - Simulador rápido *"Test IP or FQDN"*: digita um IP ou nome e vê imediatamente se responde pelo `$GENERATE` ou por um override explícito (com botão **Create explicit override** em 1 clique!).
- Na aba **Records**, banner compacto indicando quantas regras `$GENERATE` (e regras pareadas) estão ativas na zona, sem poluir a lista de RRsets com milhares de linhas.

### Servidor MCP (`012`) e CLI (`016`)

- **MCP:** `list_generate_rules`, `create_generate_rule`, `update_generate_rule`, `delete_generate_rule`, `preview_generate_rule`.
- **CLI:** `udns-server zone generate list|add|delete|preview <zona>`.

## Dados

Ver [004-dados-e-retencao.md](004-dados-e-retencao.md):

- Regras `$GENERATE` (`KindGenerateRule`): dados vitais, sincronizados via P2P.
- Índice em memória de regras pré-compiladas, overrides reversos pareados e cache LRU de assinaturas DNSSEC *on-the-fly* / RFC 4470 (`dnssec.dynamic_cache_size`, padrão `16.384` entradas): memória do processo, refeito/invalidado em edições, rollovers e reinícios.
- Histórico de alterações em regras `$GENERATE`: 90 dias (mesma retenção do histórico de zonas).

## Critérios de aceite

- [ ] Uma regra `$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.` com `linked_pair: true` na zona `0.2.192.in-addr.arpa.` responde `PTR host-42.clients.example.com.` para `42.0.2.192.in-addr.arpa.` **e** `A 192.0.2.42` para `host-42.clients.example.com.` na zona `clients.example.com.`, armazenando apenas **1** regra no SQLite (sem popular as zonas).
- [ ] Criar o registro explícito `42.0.2.192.in-addr.arpa. IN PTR srv-especial.example.com.` faz a consulta `PTR` retornar **somente** `srv-especial.example.com.` (sem duplicar `host-42.clients.example.com.`) e, com `suppress_paired_override: true` (padrão), faz `host-42.clients.example.com.` responder `NXDOMAIN`; ao remover o `PTR` explícito, ambos os registros sintéticos voltam automaticamente.
- [ ] Uma regra CIDR IPv6 `/48` ou `/64` vinculada sintetiza `PTR` e `AAAA` em $O(1)$ sem impacto mensurável na RAM do contêiner de 256 MB e mantendo ≥ 10.000 QPS dentro de 5 ms.
- [ ] Em zonas com `$GENERATE` (inclusive IPv6 `/64`) e **DNSSEC ativo**, validadores independentes (Unbound / BIND `delv`) aprovam respostas positivas sintetizadas (`PTR`, `A`, `AAAA`), overrides explícitos, `NXDOMAIN`, `NODATA`, ENT (RFC 8020) e curingas via **RFC 4470 Minimally Covering NSEC**, inclusive durante rollover de chave CSK e *Algorithm Rollover*.
- [ ] Sob enxurrada simulada de subdomínios aleatórios (*water torture*) contra zona `$GENERATE` + DNSSEC, o limitador de taxa *on-the-fly* protege a CPU e respostas em cache/pré-assinadas permanecem servidas sem degradação.
- [ ] Modificadores BIND `${offset,width,base}` (`d`, `o`, `x`, `X`, `n`, `N`) e `$$` produzem saídas idênticas às do BIND em testes de comparação.
- [ ] Importar um arquivo BIND com `$GENERATE` cria a regra dinâmica sem popular a zona; exportar devolve a diretiva `$GENERATE`.

## Fora de escopo

- Expansão de faixas ilimitadas em `AXFR` sem respeito a `transfer.max_zone_size` e `max_xfr_expand`.
- Cadeia `NSEC3` estática pré-computada sobre faixas dinâmicas não materializadas (substituída por RFC 4470 NSEC dinâmico quando há `$GENERATE`/`Auto-PTR` ativo).

## Decisões relacionadas

D-0005, D-0016 (emendada por D-0072), D-0024, D-0032, D-0034, D-0054, D-0055, D-0057 (reaberta por D-0072), D-0059, D-0062, D-0064, D-0067, D-0072
