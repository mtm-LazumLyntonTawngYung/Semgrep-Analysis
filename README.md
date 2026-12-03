# Semgrep Vulnerability Scanner

A customizable vulnerability scanner built on top of [Semgrep](https://semgrep.dev/) for detecting security issues in codebases.

## Features

- **Custom Rules**: Pre-built rules for common vulnerability classes
- **Supply Chain Security**: Detects GitHub Actions pinning, Docker image pinning, dependency confusion, and more
- **Multiple Languages**: Python, JavaScript, TypeScript, Java, Go, PHP, Ruby, C#
- **Flexible Output**: Text, JSON, and SARIF (for CI/CD integration)
- **CI/CD Ready**: GitHub Actions, GitLab CI, and other pipeline support
- **Severity Filtering**: Focus on critical issues first
- **GitHub Repository Scanning**: Scan public repos directly via URL

## Vulnerability Coverage

| Category | CWE | OWASP | Rules File |
|----------|-----|-------|------------|
| SQL Injection | CWE-89 | A03:2021 | `rules/sql-injection.yaml` |
| Cross-Site Scripting (XSS) | CWE-79 | A03:2021 | `rules/xss.yaml` |
| Path Traversal | CWE-22 | A01:2021 | `rules/path-traversal.yaml` |
| Command Injection | CWE-78 | A03:2021 | `rules/command-injection.yaml` |
| Hardcoded Secrets | CWE-798 | A07:2021 | `rules/secrets.yaml` |
| Insecure Deserialization | CWE-502 | A08:2021 | `rules/deserialization.yaml` |
| Supply Chain | CWE-829, CWE-1104 | A06:2021 | `rules/supply-chain.yaml` |

## Supply Chain Rules Detail

| Rule ID | Severity | Description |
|---------|----------|-------------|
| `supply-chain-github-actions-mutable-ref` | WARNING | GitHub Actions pinned to branches (main, master, develop), tags (latest), or version tags (v1, v1.2.3) instead of immutable commit SHAs |
| `supply-chain-pip-index-url` | WARNING | Custom PyPI index URLs (`--index-url`, `--extra-index-url`, `-i`) that could enable dependency confusion attacks |
| `supply-chain-npm-registry` | WARNING | Custom npm registries (`registry = ...`) that could serve malicious packages |
| `supply-chain-docker-base-image` | INFO | Docker base images not pinned by digest (`image@sha256:...`) - mutable tags can change |
| `supply-chain-docker-latest-tag` | WARNING | Docker images using `:latest` tag - unpredictable and mutable |
| `supply-chain-curl-pipe-bash` | ERROR | Piping `curl`/`wget` directly to shell - classic supply chain attack vector |
| `supply-chain-npm-install-scoped` | INFO | Installing scoped npm packages (`@org/pkg`) - verify publisher to prevent typo-squatting |
| `supply-chain-python-setuptools-setup` | INFO | Using `setup.py` with `install_requires` - prefer `pyproject.toml` for better supply chain metadata |
| `supply-chain-missing-lockfile` | INFO | `package.json` without committed `package-lock.json`/`yarn.lock` - non-reproducible builds |
| `supply-chain-github-dependabot` | INFO | Dependabot configuration detected - ensure it's enabled for automated security updates |

## Quick Start

### Installation

```bash
# Install semgrep
pip install semgrep

# Or with Homebrew
brew install semgrep

# Clone and install scanner dependencies
git clone <this-repo>
cd Semgrep-Analysis
pip install -r requirements.txt
```

### Basic Usage

```bash
# Scan current directory with local rules
python scanner/scanner.py .

# Scan a GitHub repository directly
python scanner/scanner.py https://github.com/owner/repo

# Scan with minimum severity ERROR
python scanner/scanner.py . --severity ERROR

# Scan specific languages
python scanner/scanner.py . --lang python --lang javascript

# Output as JSON
python scanner/scanner.py . --format json --output results.json

# Output as SARIF for GitHub Code Scanning
python scanner/scanner.py . --format sarif --output results.sarif

# Use Semgrep Registry rules (no local rules needed)
python scanner/scanner.py . --config auto

# Use security-audit rule set from registry
python scanner/scanner.py . --config p/security-audit

# Scan only supply chain rules
python scanner/scanner.py . --config rules/supply-chain.yaml

# Scan GitHub repo for supply chain issues
python scanner/scanner.py https://github.com/owner/repo --config rules/supply-chain.yaml
```

### Advanced Options

```bash
# Exclude patterns
python scanner/scanner.py . --exclude "*.min.js" --exclude "node_modules"

# Fail CI on WARNING or higher
python scanner/scanner.py . --fail-on WARNING

# Increase parallel jobs
python scanner/scanner.py . --jobs 8

# Scan GitHub repo with authentication (for private repos, clone manually first)
git clone https://github.com/owner/repo
python scanner/scanner.py repo/

# Scan specific rule categories
python scanner/scanner.py . --config rules/sql-injection.yaml
python scanner/scanner.py . --config rules/supply-chain.yaml
```

## Project Structure

```
Semgrep-Analysis/
├── rules/                 # Custom Semgrep rules
│   ├── sql-injection.yaml
│   ├── xss.yaml
│   ├── path-traversal.yaml
│   ├── command-injection.yaml
│   ├── secrets.yaml
│   ├── deserialization.yaml
│   └── supply-chain.yaml
├── scanner/               # Scanner wrapper
│   └── scanner.py
├── test-code/             # Vulnerable test files
│   ├── vulnerable.py
│   └── vulnerable.js
├── requirements.txt
└── README.md
```

## Creating Custom Rules

Rules are YAML files following [Semgrep rule syntax](https://semgrep.dev/docs/writing-rules/):

```yaml
rules:
  - id: my-custom-rule
    pattern: $X = "... $Y ..."
    message: "Description of the issue"
    languages: [python, javascript]
    severity: ERROR
    metadata:
      category: security
      cwe: "CWE-XXX"
      owasp: "A0X:2021"
```

### Rule Patterns

- **Pattern matching**: `$X = "... $Y ..."` matches string interpolation
- **Metavariables**: `$X`, `$Y` capture code fragments
- **Pattern operators**: `pattern-either`, `pattern-not`, `pattern-inside`
- **Regex filters**: `metavariable-regex` for metavariable constraints

## CI/CD Integration

### GitHub Actions

```yaml
# .github/workflows/semgrep.yml
name: Semgrep Scan
on: [push, pull_request]
jobs:
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Semgrep
        uses: returntocorp/semgrep-action@v1
        with:
          config: p/security-audit
```

### GitLab CI

```yaml
# .gitlab-ci.yml
semgrep:
  image: returntocorp/semgrep
  script:
    - semgrep scan --config=auto --json=gl-sast-report.json
  artifacts:
    reports:
      sast: gl-sast-report.json
```

### Custom Scanner in CI

```yaml
# Using the custom scanner
- name: Run vulnerability scanner
  run: |
    pip install semgrep
    python scanner/scanner.py . --format sarif --output results.sarif
    # Upload SARIF to GitHub Code Scanning
```

## Rule Development

### Testing Rules Locally

```bash
# Test a single rule file
semgrep scan --config=rules/sql-injection.yaml test-code/

# Test with debug output
semgrep scan --config=rules/sql-injection.yaml --debug test-code/

# Validate rule syntax
semgrep validate --config=rules/sql-injection.yaml
```

### Rule Best Practices

1. **Use `pattern-either`** for multiple similar patterns
2. **Add metadata** for CWE/OWASP mapping
3. **Test on real code** before committing
4. **Use `metavariable-regex`** to reduce false positives
5. **Set appropriate severity**: ERROR for exploitable, WARNING for risky patterns

## Extending the Scanner

### Adding New Rules

1. Create `rules/new-vuln.yaml`
2. Follow existing rule patterns
3. Add test cases in `test-code/`
4. Run scanner to verify

### Custom Output Formats

Extend `scanner.py` with new formatters:

```python
def print_results(self, result: ScanResult, format: str = "text") -> None:
    if format == "custom":
        # Your custom format
        pass
```

## Troubleshooting

### Semgrep Not Found
```bash
pip install semgrep
# Or add to PATH
export PATH="$HOME/.local/bin:$PATH"
```

### Performance Issues
- Use `--jobs` to increase parallelism
- Use `--exclude` to skip vendor/minified files
- Use `--lang` to limit languages

### False Positives
- Refine patterns with `metavariable-regex`
- Add `pattern-not` to exclude safe patterns
- Adjust severity levels

## Resources

- [Semgrep Documentation](https://semgrep.dev/docs/)
- [Semgrep Rules Registry](https://semgrep.dev/explore)
- [Writing Rules Guide](https://semgrep.dev/docs/writing-rules/)
- [OWASP Top 10](https://owasp.org/Top10/)
- [CWE Database](https://cwe.mitre.org/)

## License

MIT License - Feel free to use and modify for your projects.