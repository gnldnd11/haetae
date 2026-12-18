## What

<!-- New pattern, new rule, false-positive fix, mapping correction, docs ... -->

## Why

<!-- Link the advisory, CVE, OWASP item, KISA item or issue -->

## Checklist

- [ ] `python -m unittest discover tests` passes
- [ ] New patterns have a case that must match and a case that must not
- [ ] No real secrets, hosts or personal data (use `secret-scan:allow` or build fake values at runtime)
- [ ] Standards IDs (KISA / OWASP / CWE) checked against the source
