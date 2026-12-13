# 008 — Sincronização

Status: aprovada
Depende de: 007

## Contexto

Os servidores são independentes e mantêm cópia completa entre si. Todos se conectam com todos, e qualquer um pode
entregar a outro o que ele perdeu.

## Requisitos

- RF-01: levar cada lote a todos os servidores conectados.
- RF-02: conciliar sozinho após qualquer período de separação.
- RF-03: chegar ao mesmo estado em todos os servidores que receberam os mesmos lotes.
- RF-04: autenticar os dois lados pelo segredo do grupo, sem enviá-lo.
- RF-05: trocar o segredo sem parar a sincronização.
- RF-06: um servidor lento ou travado não atrasa edições nem os demais.
- RNF-01: 99% das alterações visíveis em todos os conectados em até 1 segundo, com rede normal.

## Comportamento

### Formação do grupo

1. O primeiro servidor é configurado com `sync.new_group: true`. Ele sorteia a identidade do grupo e começa vazio.
2. Os demais recebem o segredo do grupo e o endereço de ao menos um servidor. Ficam em espera até concluir a
   primeira cópia e respondem SERVFAIL enquanto isso.
3. Cada servidor se registra na lista do grupo, que é sincronizada, com os endereços em que pode ser alcançado. Com
   ela, todos se conectam com todos.

Um servidor com dados de outro grupo é recusado. Se `sync.new_group` continuar ligado depois de criado o grupo, não
tem efeito.

### Conexão

- TCP com TLS 1.3, porta 2054. Cada servidor usa um certificado próprio, gerado por ele; a confiança vem do segredo,
  não do certificado.
- Depois do handshake, cada lado envia um HMAC-SHA-256 calculado com o segredo sobre o material exportado daquela
  sessão TLS e o seu papel (quem conecta ou quem aceita). Nenhum dado é aceito antes disso.
- Se dois servidores se conectarem um ao outro ao mesmo tempo, fica a conexão aberta pelo de menor identidade.
- Sinal de vida a cada 5 segundos; a conexão cai após 15 segundos sem resposta.
- Nova tentativa após 1 segundo, dobrando até 30 segundos, com variação aleatória.

### Troca do segredo

1. O operador gera o novo segredo pela CLI.
2. Em cada servidor, define o novo como atual e o antigo como anterior (`sync.group_secret_previous`).
3. Quando todos estiverem com o novo, remove o anterior de cada um.

Durante a troca, uma conexão é aceita com qualquer um dos dois.

### Troca de dados

- Cada lote tem a identidade e a sequência do servidor de origem. Cada servidor guarda, por origem, até qual
  sequência recebeu sem falhas: é o seu **resumo**.
- Ao conectar, os dois lados trocam resumos, e cada um envia os lotes que faltam ao outro, inclusive de terceiros,
  na ordem de cada origem.
- Um lote novo é enviado na hora a todos os conectados. Lote já recebido é ignorado.
- Após gravar, o servidor confirma enviando o resumo atualizado.
- Se os lotes necessários já foram apagados, o servidor envia uma cópia completa: itens vigentes, marcas de
  exclusão, histórico disponível e resumo.

### Quem vence

1. Para cada item, vale a maior versão.
2. Conferido isso, aplica-se a regra de incompatibilidade por nome: se existirem CNAME e outros tipos ativos no
   mesmo nome, comparam-se a versão do CNAME e a maior versão entre os outros. Se a do CNAME for maior, ele fica
   ativo e os outros, inativos; senão, o CNAME fica inativo.
3. A regra é recalculada a cada mudança no nome. Excluir o vencedor reativa o que estava inativo; a interface avisa
   antes da exclusão.

Um servidor pode receber um item que a versão dele não aceita, porque a validação mudou entre versões vizinhas. O lote
não é recusado: o item é guardado e repassado como chegou, conta para as duas regras acima, fica inativo naquele
servidor e gera aviso. Ele é conferido de novo quando o software é atualizado.

Um lote recebido só é recusado por: estrutura ilegível, tamanho acima do limite, item repetido, identidade, sequência ou
versão inválida, e tipo de item ou operação desconhecidos. O conteúdo da zona ou da conta nunca é motivo. Um lote com a
identidade do próprio servidor e sequência que ele não criou indica identidade duplicada ou cópia antiga restaurada, e
gera erro próprio.

O resumo conta todo lote gravado, mesmo aquele cuja parte sigilosa falta. Os lotes com parte sigilosa ausente vão em uma
lista à parte, o pedido de reenvio, junto com o resumo. Quem tem a parte sigilosa envia o lote inteiro de novo, uma vez por
conexão; quem não a tem ignora o pedido. Um pedido sem resposta não atrasa os outros lotes nem muda o estado do servidor,
mas fica visível: a interface e as métricas mostram quantos itens esperam a parte sigilosa, e um administrador resolve
informando uma nova.

A cópia completa leva as versões de criação, a marca de segredo ausente e a reserva ([007](007-armazenamento.md)). A marca
das alterações que não couberam na reserva não é enviada: quem recebe marca todas as alterações dos itens com a reserva
cheia, e marcar a mais não muda o resultado.

Um lote pode precisar esperar por ter versão muito à frente do relógio local, seja qual for a origem: o relógio lógico
leva a versão adiantada de um servidor para os lotes dos outros. A espera de uma origem não atrasa as demais.

Um lote é aplicado em uma transação, mas um item dele pode perder para uma versão mais nova do mesmo item. Isso
aparece no histórico.

### Estados do servidor

| Estado | Significado |
|---|---|
| Em espera | primeira cópia incompleta |
| Sincronizado | resumo igual ao de todos os servidores da lista |
| Atrasado | conectado, com lotes a receber ou a enviar |
| Parcial | sem conexão com parte dos servidores |
| Isolado | sem conexão com nenhum outro, em grupo com mais de um |

O estado aparece na interface, nas métricas e nos logs. Nenhum estado, além de "em espera", impede respostas ou
edições.

### Servidor lento

Cada conexão tem uma fila de saída limitada. Se ela encher, a conexão é encerrada e o outro lado recupera o que
faltou ao reconectar. A gravação local nunca espera por outro servidor.

### Retirada de um servidor

1. O administrador o remove da lista; os demais deixam de aceitá-lo.
2. Como ele ainda conhece o segredo, a interface orienta a trocá-lo em todos, se houver suspeita de
   comprometimento.

### Compatibilidade

O início da conversa informa a versão do protocolo. Cada versão do software fala a atual e a da minor anterior. Sem
versão em comum, a conexão é recusada com mensagem clara nos dois lados.

## Interfaces e contratos

Mensagens em JSON UTF-8, cada uma precedida do tamanho em 4 bytes, com limite de 4 MB:

| Mensagem | Conteúdo |
|---|---|
| `hello` | versões do protocolo, identidade do grupo e do servidor, versão do software, hora |
| `auth` | HMAC da sessão |
| `have` | resumo (maior sequência por origem) e lotes com parte sigilosa ausente |
| `batch` | um lote |
| `snapshot` | parte de uma cópia completa, com marca de início e de fim |
| `ping` | hora local |
| `error` | código e texto; a conexão é encerrada em seguida |

As chaves DNSSEC e TSIG trafegam decifradas dentro do canal TLS, e cada servidor as cifra com a própria chave
mestra. Os endereços dos outros servidores devem ser IPs, para não depender do DNS hospedado no próprio grupo.

## Dados

Lotes e marcas de exclusão ficam até todos os servidores da lista confirmarem ([004](004-dados-e-retencao.md)).

## Critérios de aceite

- [ ] Com 5 servidores e edições em todos, 99% ficam visíveis em até 1 segundo, com 100 ms de latência simulada.
- [ ] Após separações, quedas e reinícios aleatórios, todos os servidores chegam ao mesmo estado.
- [ ] Um servidor travado, que não lê a conexão, não altera o tempo de gravação dos demais.
- [ ] Segredo errado, HMAC repetido de outra sessão e intermediário com certificado próprio são recusados.
- [ ] A troca do segredo em 3 servidores ocorre sem perda de conexão por mais de 5 segundos.
- [ ] A versão atual e a anterior sincronizam nos dois sentidos.

## Fora de escopo

- Compatibilidade com o kvsync.
- Topologias parciais e mais de 5 servidores como meta de teste.

## Decisões relacionadas

D-0005, D-0008, D-0009, D-0010, D-0011, D-0012, D-0017, D-0034
