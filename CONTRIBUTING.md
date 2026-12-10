# Contributing to Shark_IP

Thanks for your interest in contributing! Shark_IP is a passive IP
reconnaissance tool: it only reads public, third-party data about an IP
address and never scans or probes the target host. Please keep it that way —
contributions that add active scanning or probing will not be accepted.

## Setup

```bash
git clone https://github.com/CyberTrappeur/Shark_IP.git
cd Shark_IP
pip install -r requirements.txt
cp .env.example .env   # then fill in whatever keys you have
```

Every API key is optional: a module whose key is missing is skipped, never
fatal. The IKWYD (P2P history) module is off by default and runs only when
you explicitly provide its key.

## Smoke test

```bash
python shark_ip.py --help                # show all options
python shark_ip.py 8.8.8.8               # scan an IP
python shark_ip.py 1.1.1.1 --json        # machine-readable output
python shark_ip.py 9.9.9.9 --timeout 15  # slower networks
```

## Design notes

- One function per source, each returning a normalized `ModuleResult`.
- Strict error handling: a network error, bad JSON, or unexpected exception
  in one module is caught and reported, never fatal.
- `--json` emits the raw structured result for piping into other tools.

## Rules

- **Never commit API keys or `.env` files.** Keys stay local in the
  git-ignored `.env`. If you paste real output in an issue or PR, redact
  keys and any sensitive data first.
- **Authorized use only.** Shark_IP is for education, research, and
  authorized security assessment. Only investigate IPs you own or have
  explicit, documented authorization to investigate.
- Keep changes focused: one fix or feature per pull request.

## Pull requests

1. Fork the repository and create a branch.
2. Make your change, following the design notes above.
3. Run the smoke tests above and confirm `--help` and `--json` still work.
4. Open a pull request describing what you changed and how you tested it.

Thank you for helping keep Shark_IP passive, legal, and useful.
