# D-0023 — Go como linguagem

Status: aceita
Data: 2026-12-11

## Contexto

O produto é um binário único, com rede, TLS e HTTP.

## Decisão

O servidor é escrito em Go, com `CGO_ENABLED=0`. Versão estável mais recente no início da F0, fixada em `go.mod`.

## Motivo

Binário sem dependências, boa biblioteca padrão e folga para a meta de desempenho.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Rust: desenvolvimento mais lento, com ganho além da meta.
- C: risco alto de falhas de memória em serviço exposto.

## Consequências

- Compilação cruzada simples para amd64 e arm64.
