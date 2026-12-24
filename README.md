# vuln-watch

A daily check of which vulnerabilities attackers are **actively exploiting** affect a given list of systems, and which to patch first.

**[See today's report](reports/latest.md)**

## How it works

1. Downloads CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
2. Matches recent entries against `inventory.csv` by vendor and product. The included inventory is a made-up small office, not a real network.
3. Adds the [EPSS](https://www.first.org/epss/) score, which estimates how likely each CVE is to be exploited in the next 30 days.
4. Ranks the results and writes a report. GitHub Actions does this every day.

| Priority | Meaning |
|---|---|
| P1 | Internet-facing, and either used in ransomware or EPSS of 50% or more |
| P2 | One of those two |
| P3 | Neither, but still known to be exploited |

## Run it

Needs Python 3.12 or later, with nothing to install.

```
python vuln_watch.py --days 90
python -m unittest discover -s tests -t . -v
```

## Limits

- It matches product names, not versions, so a match means "check this system", not "this system is vulnerable".
- CISA files some entries under names such as "Multiple Products". Those are not matched.

Built with [Claude Code](https://claude.com/claude-code).
