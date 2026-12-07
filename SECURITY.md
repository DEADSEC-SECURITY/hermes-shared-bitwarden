# Security

Use [GitHub private vulnerability reporting](https://github.com/DEADSEC-SECURITY/hermes-shared-bitwarden/security/advisories/new) for suspected vulnerabilities. Include reproduction steps with a test account and fake credentials. Keep vault contents, tokens, and real credentials out of reports.

Run one enrollment per gateway trust boundary. Every enrolled profile, code running as the Hermes service user, and gateway administrators share the account's access. Use Bitwarden collection permissions to control which items are shared. Keep the service user's private data directory out of unencrypted backups and protect it with host access controls and disk encryption.

Bitwarden enrollment is an administrative action. Restrict dashboard access to trusted operators, use HTTPS for remote Web access or an authenticated local tunnel, and keep request-body capture disabled on proxies and monitoring tools.
