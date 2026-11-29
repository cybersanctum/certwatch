# certwatch

[![tests](https://github.com/cybersanctum/certwatch/actions/workflows/tests.yml/badge.svg)](https://github.com/cybersanctum/certwatch/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Know about every certificate issued for your domains, catch expiring ones before they cause an outage, and spot look-alike phishing domains early.**

## Why this exists

Three problems that hit almost every organization:

1. **Certificates you didn't know about.** A team or vendor gets a certificate for `something.yourcompany.com` from a CA you don't use. That's shadow IT at best and a mis-issued certificate at worst.
2. **Expired certificates.** One forgotten certificate can take down a website, an API or a VPN. It's one of the most common causes of avoidable outages.
3. **Look-alike domains.** Attackers register `yourcornpany.com` or `yourcompany-login.com`, get a certificate, and start phishing your staff and customers.

certwatch checks all three for free, from public data, in one command.

## How it works

```
 1. CERTIFICATE LOGS            2. LIVE CHECK                  3. LOOK-ALIKES
 Every public certificate   →   Connect to each hostname   →   Build typo and brand
 must be logged in public       and check the certificate      variations of your domain
 Certificate Transparency       it serves right now:           and see which ones exist
 logs. certwatch reads them     expiry, trust, key strength    in DNS or just got a
 for your domains.                                             certificate
```

It remembers what it saw last time, so when you run it on a schedule it tells you **what's new**.

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `unexpected-issuer` | High | A certificate for your domain came from a CA that isn't on your approved list |
| `expired` | High | A host is serving an expired certificate |
| `expiring-soon` | High / Medium | Expires within 7 days (high) or within your warning window (medium) |
| `untrusted-certificate` | High | Browsers won't trust it: self-signed, wrong hostname, incomplete chain |
| `lookalike-certificate` | High | A domain containing your brand name just got a certificate |
| `lookalike-domain` | High / Medium | A look-alike of your domain is registered (high if it can receive email) |
| `weak-key` / `weak-signature` | Medium | Key too short (RSA under 2048) or SHA-1/MD5 signature |
| `new-certificate` | Low | A certificate appeared since the last run |

You also get `inventory.csv`, a list of every hostname found in the certificate logs. It's often the most complete list of your subdomains you'll find anywhere.

## Quick start

You need Python 3.10 or newer. No API key is needed.

```bash
# 1. Install
git clone https://github.com/cybersanctum/certwatch.git
cd certwatch
python3 -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -e .

# 2. Scan a domain
certwatch run -d example.com
```

Then open `certwatch_out/report.html`.

**Want to see every kind of problem it catches?** Point the live check at [badssl.com](https://badssl.com), a site with deliberately broken certificates for testing:

```bash
certwatch check expired.badssl.com self-signed.badssl.com wrong.host.badssl.com sha256.badssl.com
```

You'll see an expired certificate, a self-signed one, a hostname mismatch, and one healthy certificate for comparison.

## Set it up for your organization

Five steps, about 15 minutes:

1. **Create a config file.** It has a comment explaining every setting.
   ```bash
   certwatch init
   ```
2. **Add your domains** under `domains:` in `certwatch.yml`, then run it once:
   ```bash
   certwatch run -c certwatch.yml
   ```
3. **Pick your approved CAs.** Open `certwatch_out/inventory.csv` and look at the `issuers` column. Add the CAs you recognize and actually use under `expected_issuers`, for example `["Let's Encrypt", "DigiCert"]`. From now on, any certificate from another CA is flagged. Investigate any issuer you don't recognize.
4. **Watch your brand.** Add your brand word under `lookalikes.keywords`, and any domains you own that contain it under `lookalikes.allow`.
5. **Schedule it and add alerts.** See [Scaling it up](#scaling-it-up).

The first run saves a baseline. From the second run on, the report marks what's **NEW**.

## Other commands

```bash
certwatch check example.com mail.example.com:8443    # check live certificates on specific hosts
certwatch lookalikes -d example.com                  # list look-alike domains (no network)
certwatch lookalikes -d example.com --resolve        # ...and check which ones exist
certwatch run -c certwatch.yml --fail-on high        # exit code 3 on high findings, for CI
certwatch run -d example.com --no-lookalikes         # skip parts you don't need (also --no-live)
certwatch run -d example.com --source certspotter    # use Cert Spotter instead of crt.sh
```

Run `certwatch <command> --help` to see every option.

## Reading the results

Everything is saved in `certwatch_out/`:

| File | What it is |
|---|---|
| `report.html` | The report. Most serious first, with new findings marked **NEW**. |
| `findings.csv` / `findings.json` | The same findings for a spreadsheet, SIEM or script |
| `inventory.csv` | Every hostname seen in certificate logs, with issuers and latest expiry |
| `state.json` | What was seen last time. Keep it between runs so "new" works. |

The first run saves a baseline, so `new-certificate` alerts start from the second run.

## Scaling it up

- **More domains:** list them all under `domains:` in `certwatch.yml`. Use your registered domains (`example.com`, `example.co.uk`); subdomains are covered automatically.
- **Approved CAs:** add the CAs you actually use under `expected_issuers` (for example `Let's Encrypt`, `DigiCert`, `Amazon`). Everything else gets flagged. This is the most valuable setting.
- **Brand watch:** add your brand words under `lookalikes.keywords`, so any new certificate containing them on a domain you don't own is flagged. Add domains you own that contain the word to `allow`.
- **Hosts not in the logs:** add internal or non-standard hosts under `live.extra_hosts`, for example `vpn.example.com` or `app.example.com:8443`.
- **Run it daily:** schedule it and keep the same output folder, so each run compares against the last:
  ```bash
  # Linux/macOS: crontab -e   (every day at 07:15)
  15 7 * * * cd /opt/certwatch && .venv/bin/certwatch run -c certwatch.yml >> certwatch.log 2>&1
  ```
  On Windows, create a daily Task Scheduler task that runs `.venv\Scripts\certwatch.exe run -c certwatch.yml`, with "Start in" set to the certwatch folder.
- **Separate teams or business units:** give each one its own config file and output folder, e.g. `certwatch run -c retail.yml -o out/retail`.
- **Get alerts in chat:** set `notify.webhook` (or the `CERTWATCH_WEBHOOK` environment variable) to a Slack, Mattermost or Discord webhook. With `only_new: true` you only hear about changes.
- **Feed your SIEM:** point your SIEM at `findings.csv` or `findings.json` in the output folder.
- **Big estates:** raise `live.max_hosts`. If crt.sh is slow for very large domains, switch to `source: certspotter` and set a free `CERTSPOTTER_API_KEY` for higher limits.

## Good to know

- **crt.sh is a free community service** and is sometimes slow or busy. certwatch retries automatically; if a domain still fails, the run continues with the rest.
- **Look-alike checks only find registered domains.** A typo domain that exists might be parked, owned by you, or harmless. Check before acting. Domains you already own belong in `lookalikes.allow`.
- **Many hostnames in the logs are internal** and can't be reached from the internet. They're skipped in the live check without being reported.
- The live check is an ordinary TLS connection, the same one any browser makes.

## Troubleshooting

| Problem | Fix |
|---|---|
| `command not found: certwatch` | Activate the virtual environment: `source .venv/bin/activate` (Windows: `.venv\Scripts\activate`) |
| `[ct] failed: ... 502/503` or timeout | crt.sh is busy. Wait a few minutes, or use `--source certspotter`. |
| `0 current certificates` | Use the registered domain (`example.com`), not a subdomain (`www.example.com`), and check the spelling. |
| `0 reachable` in the live check | Outbound port 443 is blocked by a firewall or proxy. Test with `certwatch check google.com`. |
| Every finding is marked NEW again | Use the same `-o` output folder each run; `state.json` in it is what certwatch compares against. |
| Too many look-alike findings | Add domains you own to `lookalikes.allow`, and review the rest: many will be parked domains. |

## Responsible use

certwatch reads public logs and public DNS, and connects only to hostnames that belong to the domains you configure. Use it on domains you own or manage. See [SECURITY.md](SECURITY.md).

## Contributing

New checks, data sources and bug reports are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. Free to use, change and share.

