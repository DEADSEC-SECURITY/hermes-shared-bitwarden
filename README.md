# Hermes Shared Bitwarden

Connect a dedicated **Bitwarden Password Manager** account once, then choose which Hermes profiles and Bitwarden collections can use it. Web and Desktop share the same access controls and connection. Organization invitations, confirmations, and collection permissions live in Bitwarden.

The Hermes tool searches the dedicated account for an exact HTTPS site, including logins shared through collections. It can generate and store a login in the configured destination and rename logins that fall within the selected scope. It returns item metadata. The optional native Browser Vault adapter below supports using those credentials in browser sessions without a master password prompt on every run.

## Install

Requires Hermes Agent and Hermes Desktop SDK support from Hermes **v0.23.6**, plus the official [Bitwarden Password Manager CLI](https://bitwarden.com/help/cli/) on the **Linux or macOS gateway**. The `bw` executable must be on the gateway process's `PATH`.

- **Desktop** — Open **Capabilities → Plugins → Install from Git** and enter `DEADSEC-SECURITY/hermes-shared-bitwarden`. Install both the Agent and Desktop components. With a remote gateway, confirm the Agent component is installed on the gateway you intend to configure. Open **Settings → Plugins → Hermes Bitwarden**.
- **Web or headless gateway** — Install from the gateway's default Hermes profile, then open the **Hermes Bitwarden** dashboard tab. Reopen or restart the Dashboard if it was already running.

```sh
hermes plugins install DEADSEC-SECURITY/hermes-shared-bitwarden --ref v0.2.0 --enable
```

The enrollment is shared by profiles under the same Hermes root. Enable the Agent plugin in each profile that should use the tool, including new profiles, with `hermes -p PROFILE plugins enable hermes-shared-bitwarden`. On managed deployments, administrators can make this the default across current and future profiles using the [managed config layer](https://hermes-agent.nousresearch.com/docs/user-guide/managed-scope) and including the plugin alongside the other approved entries in `plugins.enabled`. Keep plugin code in the default Hermes root's `plugins/` directory for shared discovery.

## Connect and share

1. Make a dedicated Bitwarden Password Manager account for Hermes, or use the dedicated account you created already. Sign in to its Bitwarden Web Vault. Open the account's security settings and retrieve its [personal API key](https://bitwarden.com/help/personal-api-key/).
2. In **Hermes Bitwarden**, enter the server URL, personal API client ID, personal API client secret, and the dedicated account's master password. Select **Connect account**. Use HTTPS for remote Web setup. A local loopback dashboard carried through an authenticated tunnel also works.
3. In Bitwarden, [invite and confirm the dedicated account](https://bitwarden.com/help/managing-users/) in the organization. Grant it only the [collections](https://bitwarden.com/help/about-collections/) Hermes should access. Use edit permissions for collections that Hermes should be able to update.
4. Back in Hermes, select **Sync organizations**. Verify the organization and collections appear under **Vault access**.
5. Under **Hermes profiles**, choose all current and future profiles or select the individual profiles to allow.
6. In **Bitwarden vault scope**, choose the organization and check the collections Hermes should access. You can also include the dedicated account's own vault. Choose a destination for new logins or leave creation disabled, then select **Save access**.

New connections start with the dedicated account's own vault and all enabled profiles. Connections upgraded from v0.1.0 retain their existing access until you save a selection. Reconnecting the same account keeps its selection. Switching to a different account pauses vault access until you save its scope.

Profiles outside the selection cannot use the plugin's agent tools or native Browser Vault adapter. Sharing an item in any selected collection permits lookup and autofill. Editing an item shared in multiple collections requires all of its collections to be selected. Bitwarden's permissions also apply.

Bitwarden remains the source of truth for account and collection permissions. The plugin uses a single gateway-side connection. If you enrolled the account manually before using this plugin, reconnect once in the plugin with the same account. Items and sharing stay in Bitwarden.

To change the account or renew access, choose **Reconnect or change account**. A failed replacement preserves the current connection. **Disconnect** removes the plugin's local connection for every profile on that gateway and leaves the server-side vault intact.

## Use from agents

Enable the `shared_bitwarden` toolset in any Hermes tool profile that uses an explicit toolset allowlist. A profile can tell the agent how to use the shared account:

> Before asking for a personal login or proposing a new account, use `shared_bitwarden` with `action: find` for the exact HTTPS site. Reuse a matching login through Browser Vault when available. For a new login, `action: create` generates and saves the password. `action: rename` updates a login label when Bitwarden permits it.

An approved personal-credential fallback can use the separate credential mechanism configured by an operator. The plugin connects only the dedicated account you enter. A `create` call stores a vault entry and does not register an account on a website.

## Native Browser Vault autofill

Stock Hermes permits Browser Vault providers from its bundled or verified catalog sources. The settings pages and redacted agent tools work on stock Hermes. For a **self-managed v0.23.6** installation, this repo includes a small [opt-in core patch](integrations/hermes-v0.23.6-managed-cli.patch) that teaches the **built-in Bitwarden provider** to use the enrolled CLI session. It keeps native origin checks and browser secret handling in place. This changes the built-in Bitwarden account selected by that profile.

Apply the patch from the v0.23.6 Hermes **source checkout** your services run. Replace the path with the absolute path to the installed plugin and review the diff before restarting Hermes. If you installed the v0.1.0 patch, reverse that patch before applying this one so the provider can pass the active profile to the adapter.

```sh
git apply --check /absolute/path/to/hermes-shared-bitwarden/integrations/hermes-v0.23.6-managed-cli.patch
git apply /absolute/path/to/hermes-shared-bitwarden/integrations/hermes-v0.23.6-managed-cli.patch
```

For each profile that should use native autofill, add the following to its Hermes config, or set it centrally in the managed layer for all profiles. Use the plugin checkout under the default Hermes root's `plugins/` directory.

```yaml
vault:
  bitwarden:
    enabled: true
    managed_cli_session: true
    binary_path: /absolute/hermes/root/plugins/hermes-shared-bitwarden/bin/hermes-bitwarden-bw
```

Restart the applicable gateway and Dashboard processes and start a fresh chat. Check that Browser Vault lists a test login, then fill it on its registered origin. To disconnect the persistent connection, use **Hermes Bitwarden → Disconnect**. When updating Hermes, check for a compatible patch or the equivalent upstream feature before reapplying it.

## Credential handling

The personal API key and master password are used for the native CLI sign-in and unlock during enrollment. The plugin persists the resulting `BW_SESSION` decryption material and isolated native CLI data under a private directory in the gateway's Hermes root. This is what permits unattended use across process restarts. Keep that directory private like an unlocked vault. Anyone operating as the gateway user has the same trust scope as the enrolled profiles.

A Bitwarden-side session revocation or a change to the account's cryptographic keys can require reconnecting. See [SECURITY.md](SECURITY.md) for the deployment trust boundary.

## Develop

```sh
python ui/build.py --check
python -m pip install -r tests/requirements.txt
python -B -m unittest discover -s tests -v
```

Runtime UI bundles use the host's React. The tests use a synthetic Bitwarden CLI and do not need an account.

MIT licensed. The optional Hermes patch includes context from Hermes Agent under [its MIT license](integrations/UPSTREAM-LICENSE).
