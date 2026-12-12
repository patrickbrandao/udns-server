# D-0012 — TLS 1.3 com prova do segredo

Status: provisória (revisar se a análise de segurança da fase F3 apontar falha)
Data: 2026-12-11

## Contexto

O segredo do grupo (D-0011) precisa autenticar os dois lados sem trafegar pela rede.

## Decisão

A sincronização usa TLS 1.3 na porta 2054. Depois do handshake, cada lado prova que conhece o segredo com um HMAC ligado àquela sessão TLS.

## Motivo

Criptografa o tráfego, dispensa uma CA e impede que um intermediário reaproveite a prova.

## Alternativas rejeitadas

Nenhuma alternativa foi avaliada na entrevista.

## Consequências

- O segredo precisa ter pelo menos 32 bytes aleatórios; a CLI o gera.
