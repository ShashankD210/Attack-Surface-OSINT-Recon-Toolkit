# Safe pipeline execution

The pipeline defaults to passive collection. It does not contact target
infrastructure with the active-check modules unless explicitly requested.

## Default (passive) run

```bash
make setup
ast run-pipeline example.com
```

The default stages collect certificate-transparency, WHOIS/DNS, Wayback and
ASN information. Third-party service terms and rate limits still apply.

## Authorized active checks

Only after confirming written authorization and scope:

```bash
ast run-pipeline example.com --include-active
# or
make run-active DOMAIN=example.com
```

The opt-in adds DNS AXFR, HTTP technology/header/robots checks, TLS inspection,
cloud-bucket name checks and dangling-CNAME checks. These are read-only checks,
but they contact target or provider infrastructure and may generate logs.
Keep targets within the approved scope and respect rate limits.

## Reliability and output

- A failed stage is reported and causes a non-zero exit status after report
  generation, so partial results are not mistaken for a complete run.
- Reports are written under `OUTDIR/reports/`; raw stage output is under
  `OUTDIR/data/`.
- The pipeline no longer fabricates an employee identity for email-pattern
  generation or derives a username from the target domain.
- Use `--skip` to omit individual stage filenames and `--no-pdf` to skip PDF
  rendering.
