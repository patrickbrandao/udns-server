# D-0010 — Todos com todos, e servidor isolado segue ativo

Status: aceita
Data: 2026-12-11

## Contexto

Os servidores são independentes e cada um mantém cópia completa.

## Decisão

Todos se conectam com todos, e um repassa ao outro o que ele perdeu. Um servidor isolado continua respondendo e aceitando edições por tempo indeterminado, sinaliza o estado e concilia ao reconectar. O primeiro servidor é marcado na configuração como início do grupo; os demais só respondem depois da primeira cópia completa.

## Motivo

Com até 5 servidores são no máximo 10 conexões, e a perda de um não afeta os outros.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Topologia livre com repasse: um erro de configuração poderia isolar um grupo.
- Servidor central: contraria a independência entre servidores.
- Servidor isolado que recusa edições: uma rede dividida bloquearia a administração.
- Servidor isolado que para após um prazo: poderia derrubar o DNS se todos se isolassem.

## Consequências

- Um servidor isolado pode responder dados antigos.
- O sinal de isolamento aparece na tela, nas métricas e nos logs, e não é enviado (D-0036).
