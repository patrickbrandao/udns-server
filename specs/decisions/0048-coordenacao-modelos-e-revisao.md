# D-0048 — Coordenação, modelos de implementação e revisão independente

Status: aceita
Data: 2026-12-11

## Contexto

D-0040 definiu os cinco papéis, mas não quem os despacha, com qual modelo, nem quem revisa cada entrega.

## Decisão

A sessão principal só coordena: despacha sub-agentes e edita diretamente apenas `tasks/`, `specs/` (dentro das
regras), o arquivo de estado e as tags de versão. Toda tarefa de `tasks/` é feita pelo papel dela, com o modelo
Opus e esforço alto, em worktree própria. Toda entrega é revisada por outra instância, do papel `revisor`, com o
modelo Fable e esforço médio. No máximo quatro implementadores em paralelo, nunca dois sobre os mesmos arquivos.

**Alternativas no Codex, autorizadas pelo usuário em 2026-12-15.** O GPT-6.2 Astra (`gpt-6.2-astra`) pode
substituir o Opus na implementação, com esforço alto. O GPT-6.3 Astra (`gpt-6.3-astra`) pode substituir o Fable na
revisão, com esforço médio. A revisão cabe sempre a outra instância do papel `revisor`. Valem os mesmos papéis,
limites de paralelismo e regras de reserva e entrega.

**Alternativas no Antigravity (Gemini), autorizadas pelo usuário em 2026-12-15.** O Gemini 4 Neon (`gemini-4-neon`)
pode substituir o Opus na implementação, com esforço alto (`high`). O Gemini 4 Carbon (`gemini-4-carbon`) pode
substituir o Fable na revisão independente, com esforço médio (`medium`). Em sub-agentes despachados pela ferramenta
`invoke_subagent` a partir de uma sessão principal em Gemini 4 Neon (`high`), a implementação usa `Model: "inherit"` e
a revisão independente usa outra instância do papel `revisor` com `Model: "pro"` (maior tier disponível ao sub-agente).
Valem os mesmos papéis, limites de paralelismo e regras de reserva e entrega.

**Exceção temporária no Claude Code, autorizada pelo usuário em 2026-12-14:** as entregas da F2 são revisadas com o Opus, sempre por outra instância, até o limite
de uso do Fable voltar, em 2026-12-19, às 17h. Depois disso, a revisão volta ao Fable.

## Motivo

A pedido do usuário: contexto enxuto na coordenação e revisão independente de quem implementou.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- A sessão principal escrever código do produto: o usuário a restringiu à coordenação.
- O implementador revisar a própria entrega: sem independência.

## Consequências

- A reserva da tarefa (specs/002) é feita pela sessão principal, antes de criar a worktree do sub-agente.
- `tasks/ESTADO.md` guarda fase, tarefas em andamento, pendências e a última auditoria, para retomar o trabalho
  depois de uma interrupção.
- Problema achado na revisão vira tarefa nova, como já previa specs/002.
