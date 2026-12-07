const dashboard = window.__HERMES_PLUGIN_SDK__;
const Settings = makeSettings(dashboard.React, dashboard.components, (path, body) => {
  const route = "/api/plugins/hermes-shared-bitwarden" + path;
  return dashboard.fetchJSON(route, body === undefined ? undefined : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}, {
  canEnroll: () => window.isSecureContext,
  credentialsHint: "Add these custom keys in Hermes Keys → Custom Keys, then connect here.",
  showCredentialKeys: true,
});

window.__HERMES_PLUGINS__.register("hermes-shared-bitwarden", Settings);
