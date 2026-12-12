Check one saved CERT line for certificate type, key tag, algorithm, and base64.

![Checks](https://github.com/bde-labs/cert-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-blue)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## 30-second quickstart

From a checkout containing the samples:

```sh
uvx --from git+https://github.com/bde-labs/cert-rr-check cert-rr-check samples/clean.txt
pipx install git+https://github.com/bde-labs/cert-rr-check
python3 -B -m cert_rr_check samples/clean.txt
```

Try both bundled samples:

```sh
python3 -B -m cert_rr_check samples/clean.txt
```

The clean sample prints nothing and exits 0.

```sh
python3 -B -m cert_rr_check samples/failing.txt
```

```text
error bad-cert
```

The failing sample exits 1. Usage and unreadable paths exit 2. Pass `-` to read standard input.

## What it checks

The tool checks the record shape, certificate type, key tag, algorithm, and base64 text and size. Unassigned and experimental types produce an informational line when the rest is valid. It reports the first error only.

## Scope and non-goals

This offline tool reads one saved CERT line. It does not query DNS, compute key tags, decode or parse certificates or CRLs, or handle owner names, TTL, class, or parenthesized multiline records. It does not enforce registry MUST NOT cells.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` from the project directory.
