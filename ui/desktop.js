export default {
  id: "hermes-shared-bitwarden",
  name: "Hermes Bitwarden",
  register(ctx) {
    const Settings = makeSettings(React, SDK, (path, body) => ctx.rest(path, {
      method: body === undefined ? "GET" : "POST",
      ...(body === undefined ? {} : { body }),
      timeoutMs: 90000,
    }), {
      epoch: SDK.gatewayActivationEpoch,
      credentialsHint: "Set the three Bitwarden credential fields in this plugin’s Hermes settings before connecting.",
    });

    const page = {
      id: "settings", title: "Hermes Bitwarden", icon: "key", render: () => React.createElement(Settings),
    };
    if (typeof ctx.registerSettingsPage === "function") {
      ctx.registerSettingsPage(page);
    } else {
      ctx.register({ ...page, area: SDK.SETTINGS_PLUGINS_AREA || "settings.plugins", data: { icon: "key" } });
    }
  },
};
