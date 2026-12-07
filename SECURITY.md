# Security

Report security bugs using [GitHub private vulnerability reporting](https://github.com/DEADSEC-SECURITY/hermes-shared-bitwarden/security/advisories/new). Include steps using a test account and synthetic values. Keep vault contents, tokens, and real credentials out of reports.

Use a dedicated Bitwarden Password Manager account with access to the intended collections. Keep Hermes credential settings and the gateway’s service user within the same trust boundary. Profile and collection choices govern the plugin’s operations. Bitwarden permissions govern access to the account and collections.

The plugin obtains credentials through Hermes’s scoped secret API. It passes them only to the official Bitwarden Password Manager CLI in the child environment needed for the operation. The unlock key remains in memory. Protect Hermes settings and the isolated CLI state with host access controls and disk encryption. Use HTTPS for remote management.
