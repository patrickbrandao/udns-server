# Plano do projeto

Status: aprovada. O usuário aprovou todas as specs em 2026-12-11 (D-0047).

As fases terminam por critério de saída, não por data (D-0046). As tarefas de cada fase são criadas em `tasks/` quando
a anterior termina.

| Fase | Entrega | Depende de | Versão (D-0050) |
|---|---|---|---|
| F0 | Fundação | — | 0.0.1 |
| F1 | Base: protocolo, banco e protótipo da interface | F0 | 0.0.2 |
| F2 | Servidor autoritativo com DNSSEC, API e telas | F1 | 0.0.3 |
| F3 | Sincronização, histórico e ACME | F2 | 0.0.4 |
| F4 | Operação: MCP, CLI, certificado, métricas e backup | F3 | 0.0.5 |
| F5 | MVP | F4 | 0.1.0 |
| F6 | Views por IP e por país | F5 | 0.2.0 |
| F7 | DNS sobre TLS e HTTPS | F5 | 0.3.0 |

Ao fim de cada fase: `make check-full`, conferência do critério de saída, tag e release. A partir da 0.1.0, cada
versão passa pelo teste com domínio real (D-0051). Depois da F7 vem o ciclo de auditoria (D-0052).

## F0 — Fundação

- **Objetivo:** repositório com verificação local, configuração, logs e processo que inicia e encerra.
- **Specs:** 001, 002, 003, 014, 016.
- **Frentes:** a tarefa 001 vem primeiro. Depois, em paralelo: `revisor` (verificação local), `api` (configuração e
  depois processo e CLI), `dados` (logs) e `web` (esqueleto da interface). O grupo em Docker fecha a fase.
- **Critério de saída:** `make check` passa; três servidores sobem em Docker, leem a configuração, escrevem logs em
  dois destinos e encerram em até 10 segundos.

## F1 — Base

- **Objetivo:** as partes mais arriscadas provadas isoladamente.
- **Specs:** 005, 007, 011.
- **Frentes:**
  - `dns`: mensagens, tipos de registro, EDNS(0), TSIG, escuta UDP e TCP;
  - `dados`: banco, versões, lotes, exclusões e zonas em memória;
  - `web`: protótipo navegável das telas, com dados simulados;
  - `revisor`: ambiente de comparação com outros servidores DNS e fuzzing.
- **Critério de saída:** respostas equivalentes às dos servidores de comparação nas zonas de teste; lote gravado por
  inteiro ou nada, com o processo interrompido em pontos aleatórios.

## F2 — Servidor autoritativo

- **Objetivo:** um servidor completo, sozinho.
- **Specs:** 005, 006, 009, 010, 011.
- **Frentes:**
  - `dns`: respostas a partir do banco, DNSSEC, limite de respostas;
  - `dados`: validação de zonas, restauração e cifra dos segredos;
  - `api`: `openapi.yaml`, contas, permissões, tokens e rotas;
  - `web`: telas de zonas, registros, DNSSEC e contas, depois do contrato da API.
- **Critério de saída:** validadores independentes aprovam as zonas assinadas; a matriz de papéis passa inteira; metas
  de desempenho atingidas em um servidor.

## F3 — Sincronização

- **Objetivo:** grupo de servidores independentes.
- **Specs:** 008, 011, 013.
- **Frentes:**
  - `dados`: conexão, conciliação, conflitos, troca do segredo e cópia completa;
  - `dns`: DNS UPDATE;
  - `api`: tokens restritos, rotas de histórico e servidores;
  - `web`: histórico, servidores e avisos;
  - `revisor`: falhas de rede simuladas e análise de segurança do canal (gatilho de D-0012).
- **Critério de saída:** servidores convergem após separações e quedas aleatórias; propagação em até 1 segundo em 99%
  das alterações; dois clientes ACME obtêm certificado em emissor de teste.

## F4 — Operação

- **Objetivo:** instalar, acompanhar e recuperar.
- **Specs:** 003, 004, 012, 014, 015, 016.
- **Frentes:**
  - `api`: MCP, CLI completa, certificado por ACME e métricas;
  - `dados`: backup local e S3, restauração e limpeza por prazo;
  - `web`: logs, auditoria e modo debug.
- **Critério de saída:** restauração completa testada; matriz de papéis passa no MCP; cada prazo de retenção tem teste.

## F5 — MVP 0.1.0

- **Objetivo:** provar as metas e publicar.
- **Specs:** todas, exceto 017 e 018.
- **Frentes:**
  - `revisor`: carga, fuzzing longo e falhas de rede;
  - `api`: unidade systemd, imagem final e exemplos de instalação;
  - todos: correções e documentação de uso da própria área.
- **Critério de saída:** todos os testes automatizados passam com 5 servidores, 500 zonas, 50 mil registros e 10 mil
  consultas/s por servidor (D-0007).
- **Antes de publicar:** avaliar o gatilho de D-0033, integração contínua na plataforma. Na sessão autônoma, o
  gatilho fica registrado em `tasks/PENDENCIAS.md`, para o usuário.

## F6 — Views

- **Objetivo:** respostas conforme IP e país de origem.
- **Specs:** 017.
- **Frentes:** `dns` e `dados`; `api` e `web` depois do contrato.
- **Critério de saída:** cada view responde e valida com DNSSEC dentro das metas.

## F7 — DNS criptografado

- **Objetivo:** DoT e DoH.
- **Specs:** 018.
- **Frentes:** `dns` (DoT) e `api` (DoH). Pode correr em paralelo com a F6.
- **Critério de saída:** clientes independentes consultam pelos dois transportes.
