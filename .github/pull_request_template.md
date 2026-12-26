## Summary

- Finding(s): VULN-01 / VULN-02 / ALT-01 / other
- Layer(s): A Cloudflare / B GCP / C GitLab CI / D Loki / Docs
- Change type: preventive / detective / docs / refactor

## Security checklist

- [ ] No secrets, tokens, keys, or real credentials added
- [ ] Change is scoped to the stated finding/control (no scope creep)
- [ ] Terraform/ YAML validated locally (`make validate`)
- [ ] Detection logic tested (staging log/event or rule test)
- [ ] Rollback plan noted
- [ ] Control matrix updated (`docs/control-matrix.md`) if control changed
- [ ] CI required security tests still block merge

## Evidence

- Plan/output:
- Test/alert evidence:
- Rollback:
