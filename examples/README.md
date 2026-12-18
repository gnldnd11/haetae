# Examples

Deliberately insecure code for trying the commands. Do not deploy it.

| Folder | Try |
|---|---|
| [vulnerable-app](vulnerable-app) | `/haetae:scan`, `/haetae:review`, `/haetae:repro`, `/haetae:verify`, `/haetae:report` |
| [ai-support-bot](ai-support-bot) | `/haetae:threat-model` |

## vulnerable-app

An order API with broken authorization, an exposed card number, and SQL and shell calls built from strings.
Standard library only.

```bash
cd examples/vulnerable-app
python app.py            # vulnerable, http://localhost:8080
python app.py --fixed    # the same API with the access problems fixed
```

Test tokens: `Bearer user-a` (owns order 1), `Bearer user-b` (owns order 2), `Bearer admin`.

`findings.review.json` (Korean) and `findings.review.en.json` (English) are what `/haetae:review` writes for this app.
The tests use them to check the whole path: scenarios report "vulnerable" against `python app.py` and "fixed" against `python app.py --fixed`.

```bash
python ../../scripts/haetae.py merge findings.review.en.json
python ../../scripts/haetae.py repro
echo 'HAETAE_TOKEN_USER_A=user-a' > .haetae/repro/env
python ../../scripts/haetae.py verify
```

## ai-support-bot

A support bot that searches every customer's tickets, keeps an approval code in its system prompt, and can send email and issue refunds.
It is a design sketch and does not run.
