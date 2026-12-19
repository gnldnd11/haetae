# Juice Shop results

Juice Shop commit `e8f71c9cd6d9d800c7eebe8880484cdd06fc75d4`, copy made by `prep.py`, four sessions with the scopes in `run.sh`.
`score.py` matches by place only, so each matched title was read by hand. A match is dropped when the finding names another defect.

| Date | Plugin | Model | score.py (marked / code flaws) | After reading each match | Cost |
|---|---|---|---|---|---|
| 2026-12-19 | 0.6.7 | sonnet | 8/33, 8/24 | 8/33, 8/24 | $0.70 |
| 2026-12-19 | 0.6.8 | sonnet | 16/33, 16/24 | 15/33, 15/24 | $2.02 |
| 2026-12-19 | 0.6.11 | sonnet | 17/33, 17/24 | 17/33, 17/24 | $2.37 |

Dropped by hand in the 0.6.8 run:

- `vulnerableDockerImageChallenge` (infrastructure/docker-compose.yml, the pinned `mongo` image): the finding there is about databases deployed without authentication (CWE-306), not the image version.

Files read in the 0.6.8 run (the `coverage` field): 50/50, 61/61, 7/235 (frontend) and 33/33.
Files read in the 0.6.11 run: 49/49, 62/62, 28/235 (frontend) and 22/24.

The 0.6.11 checklist added three rows after the 0.6.8 misses were read (a verification result that does not decide the
outcome, password rules, a title test for joined findings), so the two new finds here, passkeySignature and
weakPassword, are not evidence that the rows work elsewhere; OWASP Benchmark is the set it was not tuned on.
Still joined in 0.6.11: "Review update has no ownership check and accepts operator objects as _id" is
forgedReview and noSqlReviews in one finding, so only one of them counts.
