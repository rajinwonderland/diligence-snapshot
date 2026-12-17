# Examples

- `deal-context.json` fills the engagement header and deal questions. Supplying this file also enables remediation cost bands.
- `demo-target/` is generated locally by `scripts/generate_demo_target.py`. It is gitignored on purpose so fake secrets never land in history and so GitHub clones are not blocked by a broken submodule pointer.
- `sample-output/` is an optional regenerated report from scanning the generated demo target.

## Generate the demo target and scan it

```bash
python scripts/generate_demo_target.py --force

diligence-snapshot examples/demo-target \
  --config examples/deal-context.json \
  --format both \
  --skip-aws \
  --skip-gh \
  --output-dir examples/sample-output
```

The generated repo contains intentional fake secrets and insecure IaC. Do not treat values there as real credentials.
