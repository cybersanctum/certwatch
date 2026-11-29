# Contributing to certwatch

Thanks for helping. Contributions of any size are welcome: new checks, data sources, look-alike techniques, docs and bug reports.

## Set up

```bash
git clone https://github.com/cybersanctum/certwatch.git
cd certwatch
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
```

The tests run fully offline: certificate logs and DNS are replaced with sample data, and the TLS tests start a local server with generated certificates.

## Where things live

- `certwatch/ct.py`: Certificate Transparency sources. A new source is one function that returns a list of `Cert`, added to `SOURCES`.
- `certwatch/live.py`: live TLS checks.
- `certwatch/lookalike.py`: look-alike generation and DNS lookups. A new technique is a few lines in `_label_variants`.
- `certwatch/checks.py`: turns results into findings. A new check is one function that returns a list of `Finding`.

## Pull requests

- Keep each pull request to one change, with a test.
- Make sure `python -m pytest -q` passes.
- Don't include real hostnames or scan output from organizations you don't own.

## Reporting bugs

Open an issue with the command you ran, what you expected and what happened. Remove internal hostnames first. Security problems in the tool itself go through private reporting, as described in [SECURITY.md](SECURITY.md).
