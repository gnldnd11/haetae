# Juice Shop results

Juice Shop commit `e8f71c9cd6d9d800c7eebe8880484cdd06fc75d4`, copy made by `prep.py`, four sessions with the scopes in `run.sh`.
`score.py` matches by place only, so each matched title was read by hand. A match is dropped when the finding names another defect.

| Date | Plugin | Model | score.py (marked / code flaws) | After reading each match | Cost |
|---|---|---|---|---|---|
| 2026-12-19 | 0.6.7 | sonnet | 8/33, 8/24 | 8/33, 8/24 | $0.70 |
| 2026-12-19 | 0.6.8 | sonnet | 16/33, 16/24 | 15/33, 15/24 | $2.02 |

Dropped by hand in the 0.6.8 run:

- `vulnerableDockerImageChallenge` (infrastructure/docker-compose.yml, the pinned `mongo` image): the finding there is about databases deployed without authentication (CWE-306), not the image version.

Files read in the 0.6.8 run (the `coverage` field): 50/50, 61/61, 7/235 (frontend) and 33/33.
