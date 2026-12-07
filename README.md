# Hermes Shared Bitwarden

Connect one dedicated **Bitwarden Password Manager** account to a Hermes gateway. In Web or Desktop, choose which Hermes profiles can use it and which organization collections they can access.

The `shared_bitwarden` tool finds login metadata for an exact HTTPS site, generates and stores new logins in the configured destination, and renames permitted logins. It returns login metadata for the agent. Organization invitations, confirmations, and collection permissions live in Bitwarden.

## Install

The plugin requires Hermes **v0.23.6 or later** and the official [Bitwarden Password Manager CLI](https://bitwarden.com/help/cli/) on the **Linux or macOS gateway**. Install `bw` from Bitwarden and put it on the gateway’s `PATH`.

- **Desktop** — Open **Capabilities → Plugins → Install from Git** and enter `DEADSEC-SECURITY/hermes-shared-bitwarden`. Install the Agent and Desktop components. With a remote gateway, install the Agent component on that gateway.
- **Web or headless gateway** — Install the plugin from the default Hermes profile, then reopen the dashboard and open the **Hermes Bitwarden** tab.

```sh
hermes plugins install DEADSEC-SECURITY/hermes-shared-bitwarden --enable
```

Enable the plugin in each profile that should use the tool with `hermes -p PROFILE plugins enable hermes-shared-bitwarden`. Keep the plugin under the default Hermes root’s `plugins/` directory for shared discovery.

## Set credentials in Hermes

Use the dedicated account’s [personal API key](https://bitwarden.com/help/personal-api-key/) and master password. Set them in the plugin’s native credential fields on Desktop, in the Web dashboard’s **Keys → Custom Keys**, or with `hermes plugins config hermes-shared-bitwarden` in a terminal.

| Hermes key | Value |
| --- | --- |
| `HERMES_SHARED_BITWARDEN_CLIENT_ID` | Dedicated account’s personal API client ID |
| `HERMES_SHARED_BITWARDEN_CLIENT_SECRET` | Dedicated account’s personal API client secret |
| `HERMES_SHARED_BITWARDEN_MASTER_PASSWORD` | Dedicated account’s master password |

These credentials are profile-scoped in Hermes. To let multiple allowed profiles use the same account, an administrator can supply the credentials once through [Hermes managed scope](https://hermes-agent.nousresearch.com/docs/user-guide/managed-scope). Each permitted profile needs to resolve the dedicated account’s master password through Hermes. The personal API key is used when connecting or changing the account.

## Connect and share

1. Open **Hermes Bitwarden** in Web or Desktop, enter the Bitwarden HTTPS server URL, and select **Connect account**.
2. In Bitwarden, [invite and confirm the dedicated account](https://bitwarden.com/help/managing-users/) in the organization. Grant access to the [collections](https://bitwarden.com/help/about-collections/) it should use.
3. Back in Hermes, select **Sync organizations**. Under **Vault access**, choose the permitted profiles and collections. Choose a destination for new logins or leave creation disabled.

New connections begin with the dedicated account’s own vault and all enabled profiles. Reconnecting the same account preserves its access settings. Switching to a different account pauses vault access until you save the new account’s scope.

Editing a login assigned to multiple collections requires every collection to be permitted. Bitwarden’s permissions still apply. **Disconnect** removes the plugin connection and the isolated Bitwarden CLI cache. Remove the credential values in Hermes settings if you no longer need them.

## Upgrading from v0.2.0

Add the credentials through Hermes and reconnect the same dedicated account to retain the existing scope. A successful reconnect removes the previous connection’s local session and CLI cache. The Marketplace build uses public Hermes extension APIs for login metadata and vault management. The optional native Browser Vault integration remains available to self-managed installations using the [v0.2.0 release](https://github.com/DEADSEC-SECURITY/hermes-shared-bitwarden/releases/tag/v0.2.0).

## Credential and network behavior

- Hermes stores the three configured credential values. The plugin resolves them with Hermes’s profile-scoped secret API and never sends them to the agent or through its Web and Desktop plugin endpoints.
- The plugin runs the official `bw` CLI directly, without a shell, to sign in to the configured HTTPS server, unlock, sync, list, create, and edit. Credentials enter the appropriate CLI child’s environment only. It holds the `BW_SESSION` unlock key in memory during each operation. The CLI maintains its own isolated cache under the gateway’s Hermes root.
- The plugin sends no telemetry and starts no background process. Treat the gateway service user and the application’s credential settings as a shared trust boundary. See [SECURITY.md](SECURITY.md).

## Develop

```sh
python ui/build.py --check
python -m pip install -r tests/requirements.txt
python -B -m unittest discover -s tests -v
hermes plugins validate . --install-deps
```

The tests use a synthetic Bitwarden CLI. MIT licensed.
