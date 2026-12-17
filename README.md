# Keyhawk

![Python](https://img.shields.io/badge/Python-3.8+-blue)
![Category](https://img.shields.io/badge/Category-Secret%20Scanning-orange)
![Type](https://img.shields.io/badge/Type-CLI%20Tool-lightgrey)

**Keyhawk** is a Python command-line tool that scans files for leaked API keys and tokens using configurable regex patterns, and can optionally check whether a found token is still live. It is aimed at developers and security engineers auditing code, logs and config dumps for exposed credentials.

![Keyhawk example run](https://github.com/user-attachments/assets/be815b34-1212-4713-9754-ea8244d69c6b)

## Features

- **Pattern-based detection**: ten token types out of the box, all defined in `regex.json`
- **Optional live validation**: calls the provider's API to see if a token is active, in parallel using `multiprocessing.Pool`
- **Manual verification mode**: prints ready-to-run `curl` commands instead of making requests
- **Config-driven and extensible**: add a pattern to `regex.json` and a check to `verification_methods.yaml`, with no code changes
- **Readable terminal output** with colour (`termcolor`)

### Supported token types

GitHub Personal Access Token (classic), Stripe API key, OpenAI API key, Facebook access token, Google API key, Slack bot token, Heroku API key, Mailgun API key, Mailchimp API key, PayPal client secret.

## Installation

```bash
git clone https://github.com/saraelbarourdy/keyhawk.git
cd keyhawk
pip install -r requirements.txt
```

## Usage

```bash
python3 keyHawk.py -f <file> [--validate] [--manual]
```

| Option | Description |
|---|---|
| `-f`, `--file` | File to scan (required) |
| `--validate` | Check each finding against the provider's API |
| `--manual` | Print `curl` commands so you can verify findings yourself |

## Project structure

```
keyHawk.py                  # CLI, scanning and validation logic
regex.json                  # token name and regex patterns
verification_methods.yaml   # per-provider validation commands
requirements.txt            # termcolor, pyyaml
```

## How it works

1. `APIFinder` loads the patterns from `regex.json` and reads the target file.
2. Every pattern is matched against the file content and the findings are grouped by token type.
3. With `--validate`, each finding is substituted into the matching command from `verification_methods.yaml` and run in a worker pool. The response decides whether the token is reported as active.

## Responsible use

Only scan files you own or are authorised to audit, and only validate tokens you are permitted to test. Validation sends the token to the provider's API. Some patterns (for example Heroku's UUID format) are generic and can produce false positives, so treat results as leads to review.

## Roadmap

- [ ] Recursive directory scanning and `.gitignore` awareness
- [ ] JSON / SARIF output for CI pipelines
- [ ] Entropy-based detection and a false-positive allow-list
- [ ] Unit tests for each pattern
- [ ] Replace `subprocess.run(..., shell=True)` with argument lists and direct HTTP requests (hardening)
