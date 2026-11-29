# Security policy

## Responsible use

certwatch reads public Certificate Transparency logs and public DNS, and makes ordinary TLS connections to hostnames under the domains you configure. Use it on domains you own or manage.

Look-alike results are leads, not proof. A registered look-alike domain may be parked, owned by your organization, or unrelated. Confirm before taking action such as a takedown request, and report confirmed phishing through your registrar's or hosting provider's abuse process.

## Handling output

The reports contain hostnames from your certificate logs, including internal names. Treat `certwatch_out/` as internal information. It's excluded from Git by the included `.gitignore`, along with your `certwatch.yml`.

## Reporting a vulnerability in certwatch

Please don't open a public issue. Use GitHub's private vulnerability reporting on this repository (Security tab, then "Report a vulnerability"). You should get a reply within 7 days.
