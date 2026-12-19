# Security policy

## Reporting a vulnerability
Please report security problems **privately**: use GitHub's "Report a vulnerability" (private security advisory) on
this repository, or contact the maintainer directly. Do not open a public issue for a vulnerability.

Include what you found, how to reproduce it, and the version (`mtpanel version`). You will get an answer as soon as
the maintainer can read the report; please allow reasonable time for a fix before you disclose anything.

## What never belongs in an issue, a pull request or a log excerpt
This panel manages proxy servers that people use to get around network blocking. Published addresses are a ready block
list and published secrets give access to people's traffic. So **never publish**:
- real host names, IP addresses, domains or tunnel addresses of a deployment (use `203.0.113.0/24`,
  `198.51.100.0/24`, `2001:db8::/32`, `example.com`, `node-a` in examples);
- user secrets or `ee<secret>` links, node API keys (`auth_header`), Telegram bot tokens, SMTP passwords, master keys,
  age or SSH private keys, dead-man URLs;
- backups, the SQLite database, or the output of commands that print them.

If you already posted such a value, treat it as compromised: rotate it first, then ask the maintainer to remove the
post.

## Supported versions
Only the latest release receives fixes.
