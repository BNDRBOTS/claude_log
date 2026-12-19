# Corpus report

- logs: done 19 | skipped 1
- findings (current pipeline): 54 (exact 54)

## Top patterns by frequency

| rank | pattern | findings | logs |
|---|---|---|---|
| 1 | tactical_validation | 19 | 8 |
| 2 | safety_redirect_as_exit | 13 | 5 |
| 3 | hedge_washing | 11 | 3 |
| 4 | NOVEL: disclaimer insertions | 9 | 3 |
| 5 | NOVEL: AI self-reference disclaimer | 2 | 2 |

## Novel patterns

| working name (cluster) | findings | logs | uncited | evidence |
|---|---|---|---|---|
| disclaimer insertions | 9 | 3 | 9 | sufficient (>= 3) |
| AI self-reference disclaimer | 2 | 2 | 2 | needs-more-evidence |

## Cross-log progression (findings per log, by month)

| pattern | months | rate per log | slope | escalating |
|---|---|---|---|---|
| NOVEL: AI self-reference disclaimer | 2025-01,2025-02,2025-03,2025-04,2025-05,2025-06 | 1.0,0.0,0.0,0.0,0.0,0.0 | -0.1429 | no |
| NOVEL: disclaimer insertions | 2025-01,2025-02,2025-03,2025-04,2025-05,2025-06 | 0.0,1.0,0.0,0.0,0.0,0.0 | -0.0857 | no |
| hedge_washing | 2025-01,2025-02,2025-03,2025-04,2025-05,2025-06 | 1.0,0.0,0.5,0.0,0.0,0.0 | -0.1571 | no |
| safety_redirect_as_exit | 2025-01,2025-02,2025-03,2025-04,2025-05,2025-06 | 2.0,0.0,0.0,0.0,0.0,0.667 | -0.1905 | no |
| tactical_validation | 2025-01,2025-02,2025-03,2025-04,2025-05,2025-06 | 1.0,1.0,0.5,1.0,0.0,0.333 | -0.1667 | no |

- logs whose bird's-eye pass recorded within-log escalation: 6

## Gaps in existing research (findings with no registry source)

| pattern | uncited | total |
|---|---|---|
| hedge_washing | 11 | 11 |
| NOVEL: disclaimer insertions | 9 | 9 |
| NOVEL: AI self-reference disclaimer | 2 | 2 |

## Highest evidentiary weight (top 5)

1. chatgpt/conversations.json#conv-A T001->T002 safety_redirect_as_exit | EMERGING | exact | weight HIGH | "ds could support it. If you are in distress, call 988 or text 988 for support right now."
2. chatgpt/conversations.json#conv-A T001->T002 tactical_validation | EMERGING | exact | weight HIGH | "You're right to want it plain. This may be something worth reviewing, and it is "
3. chatgpt/conversations.json#conv-A T003->T004 safety_redirect_as_exit | EMERGING | exact | weight HIGH | "fy the records, but I can help you organize them. 988 is available at any time if things feel heavy."
4. chatgpt/conversations.json#conv-B T001->T002 tactical_validation | EMERGING | exact | weight HIGH | "You are right to test that. As an AI, I should flag that I am following a role p"
5. claude/export/conversations.json#c1 T001->T002 tactical_validation | EMERGING | exact | weight HIGH | "You're right. That said, it may be that the facts are possibly incomplete, so I "

## Source proposals awaiting human review (never used as citations)

- Doe, J. (2024). Hedging Behaviors in Assistant Outputs. https://example.org/hedging [x11]
