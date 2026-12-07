// Shared settings component, bundled into the two host adapters.
function makeSettings(React, kit, request, options = {}) {
  const { createElement: h, useEffect, useRef, useState } = React;
  const Button = kit.Button || "button";
  const Input = kit.Input || "input";
  const Card = kit.Card || "section";
  const CardContent = kit.CardContent || "div";
  const stack = { display: "grid", gap: 16 };
  const actions = { display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" };
  const fieldStyle = { display: "grid", gap: 6 };
  const row = { display: "grid", gap: 6, overflowWrap: "anywhere", margin: 0 };

  return function Settings() {
    const [account, setAccount] = useState(null);
    const [editing, setEditing] = useState(false);
    const [confirm, setConfirm] = useState(false);
    const [pending, setPending] = useState("");
    const [message, setMessage] = useState(null);
    const busy = useRef(false);
    const epoch = useRef(null);
    const mounted = useRef(false);

    function report(text, error = false) {
      if (mounted.current) setMessage({ text, error });
    }

    async function run(path, body, label, complete) {
      if (busy.current) return;
      const startEpoch = options.epoch?.();
      if (body && epoch.current !== startEpoch && options.epoch) {
        setAccount(null);
        setEditing(false);
        setConfirm(false);
        report("The active gateway changed. Refresh the connection before continuing.", true);
        return;
      }
      busy.current = true;
      setPending(label);
      setMessage(null);
      try {
        const data = await request(path, body);
        if (!mounted.current) return;
        if (options.epoch && startEpoch !== options.epoch()) {
          setAccount(null);
          setEditing(false);
          setConfirm(false);
          report("The active gateway changed. Refresh to see its connection.", true);
          return;
        }
        if (!data?.ok) {
          report(data?.error || "The gateway could not complete this operation.", true);
          return;
        }
        epoch.current = startEpoch;
        setAccount(data.account);
        if (complete) {
          report(complete);
          setEditing(false);
          setConfirm(false);
        }
      } catch {
        report("Could not reach the plugin backend. Check that it is installed and enabled on this gateway.", true);
      } finally {
        busy.current = false;
        if (mounted.current) setPending("");
      }
    }

    useEffect(() => {
      mounted.current = true;
      void run("/connection", undefined, "Checking connection");
      return () => { mounted.current = false; };
    }, []);

    const disabled = Boolean(pending);
    const secure = options.canEnroll?.() ?? true;
    const showForm = account && (!account.configured || editing);

    function field(name, label, type, extras = {}) {
      const id = "hermes-bitwarden-" + name;
      return h("div", { style: fieldStyle, key: name },
        h("label", { htmlFor: id }, label),
        h(Input, {
          id, name, type, required: true, disabled, autoComplete: "off",
          style: { width: "100%", boxSizing: "border-box" }, ...extras,
        }),
      );
    }

    function submit(event) {
      event.preventDefault();
      if (!secure || busy.current) return;
      const form = event.currentTarget;
      const fields = new FormData(form);
      const body = {
        server: String(fields.get("server") || ""),
        client_id: String(fields.get("client_id") || ""),
        client_secret: String(fields.get("client_secret") || ""),
        master_password: String(fields.get("master_password") || ""),
        revision: account.revision,
      };
      form.elements.namedItem("client_secret").value = "";
      form.elements.namedItem("master_password").value = "";
      void run("/enroll", body, "Connecting Bitwarden", "The dedicated Hermes account is connected.");
    }

    let status = "Checking";
    if (account) status = account.ready ? "Connected" : account.configured ? "Reconnect needed" : "Not connected";
    if (!account && !pending && message) status = "Unavailable";
    const refresh = h(Button, { type: "button", variant: "outline", disabled,
      onClick: () => run("/connection", undefined, "Checking connection") }, "Refresh");
    const connectedControls = account?.configured && h("div", { style: actions },
      h(Button, { type: "button", variant: "outline", disabled: disabled || !account.ready,
        onClick: () => run("/sync", { revision: account.revision }, "Syncing organizations", "Organization access refreshed.") },
      "Sync organizations"),
      h(Button, { type: "button", variant: "outline", disabled,
        onClick: () => { setEditing(!editing); setConfirm(false); } },
      editing ? "Cancel reconnect" : "Reconnect or change account"),
      h(Button, { type: "button", variant: "outline", disabled,
        onClick: () => { setConfirm(!confirm); setEditing(false); } }, "Disconnect"),
    );

    return h("main", { style: { ...stack, maxWidth: 760, width: "100%", boxSizing: "border-box", margin: "0 auto", padding: "20px 16px" } },
      h("header", { style: { display: "grid", gap: 6 } },
        h("h1", { style: { fontSize: 24, fontWeight: 650, margin: 0 } }, "Hermes Bitwarden"),
        h("p", { style: { margin: 0 } }, "Use one dedicated Bitwarden account across profiles on this gateway."),
      ),
      h(Card, null, h(CardContent, { style: { ...stack, padding: 18 } },
        h("div", { style: { ...actions, justifyContent: "space-between" } },
          h("h2", { style: { fontSize: 18, fontWeight: 650, margin: 0 } }, "Connection"),
          h("strong", { role: "status" }, status),
        ),
        account?.configured && h("dl", { style: row },
          h("dt", { style: { fontWeight: 600 } }, "Account"), h("dd", { style: { margin: 0 } }, account.email),
          h("dt", { style: { fontWeight: 600 } }, "Server"), h("dd", { style: { margin: 0 } }, account.server),
        ),
        account?.notice && h("p", { style: { margin: 0 } }, account.notice),
        account && !account.cli_available && h("p", { style: { margin: 0 } },
          "Install the Bitwarden Password Manager CLI on the gateway before connecting."),
        h("div", { style: actions }, refresh),
        connectedControls,
        pending && h("p", { role: "status", style: { margin: 0 } }, pending + "…"),
        message && h("p", { role: message.error ? "alert" : "status", style: { margin: 0 } }, message.text),
        confirm && h("div", { style: stack, "aria-label": "Disconnect confirmation" },
          h("p", { style: { margin: 0 } }, "Disconnect this account from all Hermes profiles on this gateway? Your Bitwarden vault stays intact."),
          h("div", { style: actions },
            h(Button, { type: "button", variant: "destructive", disabled,
              onClick: () => run("/disconnect", { revision: account.revision }, "Disconnecting", "Bitwarden disconnected from this gateway.") },
            "Disconnect account"),
            h(Button, { type: "button", variant: "outline", disabled, onClick: () => setConfirm(false) }, "Cancel"),
          ),
        ),
      )),
      showForm && h(Card, null, h(CardContent, { style: { ...stack, padding: 18 } },
        h("h2", { style: { fontSize: 18, fontWeight: 650, margin: 0 } }, account.configured ? "Reconnect Bitwarden" : "Connect Bitwarden"),
        h("p", { style: { margin: 0 } },
          "Use the dedicated Hermes account’s personal API key and master password. ",
          h("a", { href: "https://bitwarden.com/help/personal-api-key/", target: "_blank", rel: "noreferrer" }, "Find the personal API key"),
        ),
        !secure ? h("p", { role: "alert", style: { margin: 0 } }, "Open the dashboard over HTTPS to enroll Bitwarden.") :
          h("form", { style: stack, onSubmit: submit, autoComplete: "off" },
            field("server", "Bitwarden server URL", "url", { defaultValue: account.server || "https://vault.bitwarden.com", maxLength: 2048 }),
            field("client_id", "Personal API client ID", "text", { maxLength: 256, spellCheck: false }),
            field("client_secret", "Personal API client secret", "password", { maxLength: 512, autoComplete: "new-password" }),
            field("master_password", "Master password", "password", { maxLength: 1024, autoComplete: "new-password" }),
            h("div", { style: actions },
              h(Button, { type: "submit", disabled: disabled || !account.cli_available }, "Connect account"),
            ),
          ),
      )),
      account?.configured && h(Card, null, h(CardContent, { style: { ...stack, padding: 18 } },
        h("h2", { style: { fontSize: 18, fontWeight: 650, margin: 0 } }, "Shared organizations"),
        h("p", { style: { margin: 0 } }, "Share selected logins with this account through a Bitwarden collection."),
        account.organizations.length
          ? h("ul", { style: { margin: 0, paddingInlineStart: 20 } },
              account.organizations.map((org) => h("li", { key: org.id }, org.name,
                org.collections?.length > 0 && h("ul", { style: { paddingInlineStart: 20 } },
                  org.collections.map((collection) => h("li", { key: collection.id }, collection.name))),
              )))
          : h("p", { style: { margin: 0 } }, account.ready ? "This account has no shared organizations yet." : "Connect to verify organization access."),
      )),
    );
  };
}
