# Dependency audit exception

## Temporary exception: CVE-2026-137940 (Pillow)

**Reviewed:** 2026-12-29  
**Scope:** the single vulnerability identifier `CVE-2026-137940` in the transitive `Pillow` dependency.

The current dependency resolution selects Pillow 13.0.0. The advisory describes a process crash when an application evaluates ImageMath integer division or modulo against a crafted mode-I TIFF image. The upstream/PyPI advisory sources reviewed on 2026-12-29 did not identify an available fixed PyPI release; do not install a development build or claim this issue is fixed.

A repository code search found no `PIL` imports or `ImageMath` calls. The toolkit does not expose Pillow's ImageMath evaluation path. The CI audit therefore ignores only this one CVE while the upstream fix is unavailable. All other advisories remain blocking.

### Required follow-up

- Recheck the upstream Pillow security advisory and PyPI release status at least monthly.
- Remove the `--ignore-vuln CVE-2026-137940` exception as soon as a fixed stable release is available, then update the transitive dependency resolution and rerun the full audit.
- Do not add broader package or vulnerability ignores.
- If the toolkit adds direct image ingestion or Pillow/ImageMath usage, reassess this exception before enabling that functionality.

This is a temporary, documented risk acceptance for an unused code path, not a claim that the affected Pillow version is patched.
