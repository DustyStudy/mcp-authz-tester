# Security policy

## Reporting a vulnerability

Report it privately through [GitHub's private vulnerability reporting](https://github.com/DustyStudy/mcp-authz-tester/security/advisories/new). Please don't open a public issue.

Include the version or commit, the steps to reproduce it, and what an attacker gains. The most serious bugs here are a check that reports `PASS` when the denied call got through, and a token that ends up in the output, the log or the SARIF file.

Only the latest version gets fixes. The [demo server](examples/notes_server.py) is flawed on purpose, and the [lab](lab) uses throwaway passwords, so neither needs a report.

If the tool finds a flaw in someone else's server, report it to that server's owner.
