#!/usr/bin/env python3
"""
Vulnerability Scanner using Semgrep
A wrapper around Semgrep to scan codebases for security vulnerabilities.
"""

import argparse
import json
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict
from datetime import datetime


@dataclass
class Finding:
    """Represents a single vulnerability finding."""
    rule_id: str
    message: str
    path: str
    line: int
    column: int
    severity: str
    category: str
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    code_snippet: Optional[str] = None


@dataclass
class ScanResult:
    """Container for scan results."""
    target: str
    timestamp: str
    total_findings: int
    findings_by_severity: Dict[str, int]
    findings: List[Finding]


class VulnerabilityScanner:
    """Main scanner class wrapping Semgrep."""
    
    SEVERITY_ORDER = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    
    def __init__(self, rules_dir: str = "rules", config: Optional[str] = None):
        self.rules_dir = Path(rules_dir)
        self.config = config
        self.findings: List[Finding] = []
        
    def scan(self, target: str, severity: Optional[str] = None, 
             languages: Optional[List[str]] = None,
             exclude: Optional[List[str]] = None,
             jobs: int = 4) -> ScanResult:
        """Run Semgrep scan on target (local path or GitHub URL)."""
        
        temp_dir = None
        scan_target = target
        
        # Check if target is a GitHub URL
        if target.startswith("https://github.com/") or target.startswith("git@github.com:"):
            temp_dir = self._clone_github_repo(target)
            scan_target = temp_dir
            print(f"Scanning cloned repository at {scan_target}")
        
        cmd = ["semgrep", "scan", "--json"]
        
        # Add rules config
        if self.config:
            cmd.extend(["--config", self.config])
        elif self.rules_dir.exists():
            cmd.extend(["--config", str(self.rules_dir)])
        else:
            cmd.extend(["--config", "auto"])
            
        # Severity filter
        if severity:
            cmd.extend(["--severity", severity])
            
        # Language filter
        if languages:
            for lang in languages:
                cmd.extend(["--lang", lang])
                
        # Exclude patterns
        if exclude:
            for pattern in exclude:
                cmd.extend(["--exclude", pattern])
                
        # Performance
        cmd.extend(["--jobs", str(jobs)])
        
        # Target
        cmd.append(scan_target)
        
        print(f"Running: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, encoding='utf-8', errors='replace')
        
        # Cleanup temp directory if we cloned a repo
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)
            print(f"Cleaned up temporary directory")
        
        # Semgrep returns: 0 = no findings, 1 = findings found, 2 = errors but may have findings
        if result.returncode not in (0, 1, 2):
            print(f"Semgrep error: {result.stderr}", file=sys.stderr)
            raise RuntimeError(f"Semgrep failed with code {result.returncode}")
            
        return self._parse_results(result.stdout, target)

    def _clone_github_repo(self, url: str) -> str:
        """Clone a GitHub repository to a temporary directory."""
        if not (url.startswith("https://github.com/") or url.startswith("git@github.com:")):
            raise ValueError("Only GitHub URLs are supported")
        
        # Convert SSH to HTTPS
        if url.startswith("git@github.com:"):
            url = url.replace("git@github.com:", "https://github.com/")
        
        # Remove .git suffix
        url = url.rstrip(".git")
        
        temp_dir = tempfile.mkdtemp(prefix="semgrep-scan-")
        print(f"Cloning {url} to {temp_dir}...")
        
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, temp_dir],
            capture_output=True, text=True, timeout=120
        )
        
        if result.returncode != 0:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise RuntimeError(f"Failed to clone repository: {result.stderr}")
        
        return temp_dir

    def _extract_code_snippet(self, file_path: str, line: int, context: int = 2) -> str:
        """Extract code snippet from source file."""
        try:
            path = Path(file_path)
            if not path.exists():
                return ""
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                lines = f.readlines()
            start = max(0, line - 1 - context)
            end = min(len(lines), line + context)
            snippet = ''.join(lines[start:end]).strip()
            return snippet[:200]
        except Exception:
            return ""

    def _parse_results(self, json_output: str, target: str) -> ScanResult:
        """Parse Semgrep JSON output into ScanResult."""
        data = json.loads(json_output)
        
        findings = []
        severity_counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
        
        for result in data.get("results", []):
            extra = result.get("extra", {})
            metadata = extra.get("metadata", {})
            
            file_path = result.get("path", "")
            line = result.get("start", {}).get("line", 0)
            
            # Extract code snippet from source file (OSS JSON doesn't include lines)
            code_snippet = self._extract_code_snippet(file_path, line)
            
            finding = Finding(
                rule_id=result.get("check_id", ""),
                message=extra.get("message", ""),
                path=file_path,
                line=line,
                column=result.get("start", {}).get("col", 0),
                severity=extra.get("severity", "INFO"),
                category=metadata.get("category", "security"),
                cwe=metadata.get("cwe"),
                owasp=metadata.get("owasp"),
                code_snippet=code_snippet
            )
            findings.append(finding)
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
            
        # Sort by severity
        findings.sort(key=lambda f: self.SEVERITY_ORDER.get(f.severity, 99))
        
        return ScanResult(
            target=target,
            timestamp=datetime.now().isoformat(),
            total_findings=len(findings),
            findings_by_severity=severity_counts,
            findings=findings
        )
    
    def print_results(self, result: ScanResult, format: str = "text") -> None:
        """Print scan results in specified format."""
        if format == "json":
            print(json.dumps(asdict(result), indent=2))
            return
            
        if format == "sarif":
            print(json.dumps(self._to_sarif(result), indent=2))
            return
            
        # Text format
        print(f"\n{'='*60}")
        print(f"Vulnerability Scan Results")
        print(f"{'='*60}")
        print(f"Target: {result.target}")
        print(f"Time: {result.timestamp}")
        print(f"Total Findings: {result.total_findings}")
        print(f"  ERROR:   {result.findings_by_severity.get('ERROR', 0)}")
        print(f"  WARNING: {result.findings_by_severity.get('WARNING', 0)}")
        print(f"  INFO:    {result.findings_by_severity.get('INFO', 0)}")
        print(f"{'='*60}\n")
        
        if not result.findings:
            print("No vulnerabilities found!")
            return
            
        for finding in result.findings:
            severity_marker = {
                "ERROR": "[ERROR]",
                "WARNING": "[WARN]",
                "INFO": "[INFO]"
            }.get(finding.severity, "[UNK]")
            
            print(f"{severity_marker} [{finding.severity}] {finding.rule_id}")
            print(f"   File: {finding.path}:{finding.line}:{finding.column}")
            print(f"   Message: {finding.message}")
            if finding.cwe:
                print(f"   CWE: {finding.cwe}")
            if finding.owasp:
                print(f"   OWASP: {finding.owasp}")
            if finding.code_snippet:
                print(f"   Code: {finding.code_snippet[:100]}...")
            print()
    
    def _to_sarif(self, result: ScanResult) -> Dict:
        """Convert results to SARIF format for CI/CD integration."""
        rules = {}
        results = []
        
        for finding in result.findings:
            rule_id = finding.rule_id
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": finding.rule_id,
                    "shortDescription": {"text": finding.message},
                    "defaultConfiguration": {"level": finding.severity.lower()},
                    "properties": {
                        "category": finding.category,
                        "cwe": finding.cwe,
                        "owasp": finding.owasp
                    }
                }
                
            results.append({
                "ruleId": rule_id,
                "level": finding.severity.lower(),
                "message": {"text": finding.message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path},
                        "region": {
                            "startLine": finding.line,
                            "startColumn": finding.column
                        }
                    }
                }],
                "properties": {
                    "cwe": finding.cwe,
                    "owasp": finding.owasp
                }
            })
            
        return {
            "version": "2.1.0",
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Semgrep Vulnerability Scanner",
                        "version": "1.0.0",
                        "rules": list(rules.values())
                    }
                },
                "results": results
            }]
        }
    
    def save_results(self, result: ScanResult, output_file: str, format: str = "json") -> None:
        """Save results to file."""
        if format == "sarif":
            data = self._to_sarif(result)
        else:
            data = asdict(result)
            
        with open(output_file, "w") as f:
            json.dump(data, f, indent=2)
        print(f"Results saved to {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Vulnerability Scanner using Semgrep",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan current directory with local rules
  python scanner.py .
  
  # Scan a GitHub repository
  python scanner.py https://github.com/owner/repo
  
  # Scan with specific severity
  python scanner.py . --severity ERROR
  
  # Scan specific languages
  python scanner.py . --lang python --lang javascript
  
  # Output as SARIF for GitHub Code Scanning
  python scanner.py . --format sarif --output results.sarif
  
  # Use Semgrep Registry rules
  python scanner.py . --config auto
        """
    )
    
    parser.add_argument("target", nargs="?", default=".", 
                       help="Target directory, file, or GitHub URL (https://github.com/owner/repo) to scan")
    parser.add_argument("--rules", "-r", default="rules",
                       help="Path to custom rules directory")
    parser.add_argument("--config", "-c",
                       help="Semgrep config (e.g., 'auto', 'p/security-audit')")
    parser.add_argument("--severity", "-s", choices=["ERROR", "WARNING", "INFO"],
                       help="Minimum severity to report")
    parser.add_argument("--lang", "--language", action="append",
                       help="Languages to scan (can specify multiple)")
    parser.add_argument("--exclude", action="append",
                       help="Patterns to exclude (e.g., '*.min.js', 'node_modules')")
    parser.add_argument("--jobs", "-j", type=int, default=4,
                       help="Number of parallel jobs")
    parser.add_argument("--format", "-f", choices=["text", "json", "sarif"],
                       default="text", help="Output format")
    parser.add_argument("--output", "-o",
                       help="Output file path")
    parser.add_argument("--fail-on", choices=["ERROR", "WARNING", "INFO"],
                       help="Exit with non-zero code if findings at or above this severity")
    
    args = parser.parse_args()
    
    scanner = VulnerabilityScanner(rules_dir=args.rules, config=args.config)
    
    try:
        result = scanner.scan(
            target=args.target,
            severity=args.severity,
            languages=args.lang,
            exclude=args.exclude,
            jobs=args.jobs
        )
        
        scanner.print_results(result, format=args.format)
        
        if args.output:
            scanner.save_results(result, args.output, format=args.format)
            
        # Exit code logic
        if args.fail_on:
            fail_level = VulnerabilityScanner.SEVERITY_ORDER[args.fail_on]
            max_found = max(
                (VulnerabilityScanner.SEVERITY_ORDER.get(f.severity, 99) for f in result.findings),
                default=99
            )
            if max_found <= fail_level:
                sys.exit(1)
                
    except FileNotFoundError:
        print("Error: 'semgrep' not found. Install with: pip install semgrep", 
              file=sys.stderr)
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print("Error: Scan timed out", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()