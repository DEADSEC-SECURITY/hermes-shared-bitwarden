// Included in both host bundles.
function makeAccessSettings(h, useState, Button, Card, CardContent, stack, fieldStyle) {
  const inputStyle = {
    width: "100%", boxSizing: "border-box", padding: "6px 8px",
    color: "inherit", background: "var(--background, Canvas)", border: "1px solid var(--border, GrayText)", borderRadius: 6,
  };
  const groupStyle = { ...fieldStyle, minWidth: 0, margin: 0, padding: 0, border: 0 };

  return function AccessSettings({ account, disabled, onSave }) {
    const access = account.access;
    const [profileMode, setProfileMode] = useState(access.profile_mode);
    const [profiles, setProfiles] = useState(access.profiles);
    const [vault, setVault] = useState(access.organization_id || access.vault_scope);
    const [collections, setCollections] = useState(access.collection_ids);
    const [writeCollection, setWriteCollection] = useState(access.write_collection_id || "");
    const [includeDedicated, setIncludeDedicated] = useState(access.include_dedicated);
    const organization = account.organizations.find((item) => item.id === vault);
    const scope = ["all", "dedicated", "disabled"].includes(vault) ? vault : "organization";
    const visibleProfiles = profiles.filter((name) => account.profiles.includes(name));
    const visibleCollections = organization?.collections.filter((entry) => collections.includes(entry.id)) || [];
    const destinations = visibleCollections.filter((entry) => !entry.read_only);
    const writeOptions = [
      ["", "Disable new login creation"],
      ...(includeDedicated ? [["dedicated", "Dedicated account’s own vault"]] : []),
      ...destinations.map((item) => [item.id, item.name]),
    ];
    const validWrite = scope === "organization" && writeOptions.some(([id]) => id === writeCollection)
      ? writeCollection : "";

    function select(id, label, value, change, entries) {
      return h("div", { style: fieldStyle },
        h("label", { htmlFor: id }, label),
        h("select", { id, value, onChange: (event) => change(event.target.value), disabled, style: inputStyle },
          entries.map(([value, name]) => h("option", { key: value, value }, name))),
      );
    }

    function choices(label, entries, selected, toggle) {
      return h("fieldset", { style: groupStyle, disabled },
        h("legend", { style: { fontWeight: 600, padding: 0 } }, label),
        entries.map(([id, name]) => h("label", { key: id, style: { display: "flex", alignItems: "center", gap: 8 } },
          h("input", {
            type: "checkbox", checked: selected.includes(id),
            onChange: (event) => toggle(id, event.target.checked),
          }), name)),
      );
    }

    function submit(event) {
      event.preventDefault();
      onSave({
        revision: account.revision,
        access_revision: access.revision,
        profile_mode: profileMode,
        profiles: profileMode === "selected" ? visibleProfiles : [],
        vault_scope: scope,
        organization_id: organization?.id || null,
        collection_ids: visibleCollections.map((entry) => entry.id),
        write_collection_id: validWrite || null,
        include_dedicated: Boolean(organization && includeDedicated),
      });
    }

    return h(Card, null, h(CardContent, { style: { ...stack, padding: 18 } },
      h("h2", { style: { fontSize: 18, fontWeight: 650, margin: 0 } }, "Vault access"),
      h("form", { style: stack, onSubmit: submit },
        select("shared-bitwarden-profile-access", "Hermes profiles", profileMode, setProfileMode,
          [["all", "All current and future profiles"], ["selected", "Selected profiles only"]]),
        profileMode === "selected" && choices("Allowed profiles", account.profiles.map((name) => [name, name]),
          visibleProfiles, (id, checked) => setProfiles((current) => checked ? [...current, id] : current.filter((name) => name !== id))),
        profileMode === "selected" && visibleProfiles.length === 0 &&
          h("p", { style: { margin: 0 } }, "With no profiles selected, every profile is denied access."),
        select("shared-bitwarden-vault-scope", "Bitwarden vault scope", vault, (value) => {
          setVault(value);
          setCollections([]);
          setWriteCollection("");
          setIncludeDedicated(false);
        }, [
          ["dedicated", "Dedicated account’s own vault"],
          ...account.organizations.map((item) => [item.id, "Organization — " + item.name]),
          ...(scope === "organization" && !organization ? [[vault, "Previously selected organization (unavailable)"]] : []),
          ["all", "Dedicated account and all shared collections"],
          ["disabled", "Pause access to all vaults"],
        ]),
        account.ready && !account.organizations.length &&
          h("p", { style: { margin: 0 } }, "This account has no shared organizations yet."),
        scope === "organization" && !organization &&
          h("p", { style: { margin: 0 } }, "Sync organizations or choose another vault scope."),
        organization && (organization.collections.length
          ? choices("Allowed collections", organization.collections.map((item) => [
            item.id, item.name + (item.read_only ? " (read only)" : ""),
          ]), collections, (id, checked) => {
            setCollections((current) => checked ? [...current, id] : current.filter((cid) => cid !== id));
            if (!checked && writeCollection === id) setWriteCollection("");
          })
          : h("p", { style: { margin: 0 } }, "The dedicated account has no access to collections in this organization.")),
        organization && h("label", { style: { display: "flex", alignItems: "center", gap: 8 } },
          h("input", { type: "checkbox", checked: includeDedicated, disabled, onChange: (event) => {
            setIncludeDedicated(event.target.checked);
            if (!event.target.checked && writeCollection === "dedicated") setWriteCollection("");
          } }), "Also allow the dedicated account’s own vault"),
        organization && visibleCollections.length > 0 &&
          select("shared-bitwarden-write-collection", "Save new logins to", validWrite, setWriteCollection, writeOptions),
        h("div", null, h(Button, {
          type: "submit", disabled: disabled || (scope === "organization" && visibleCollections.length === 0),
        }, "Save access")),
      ),
    ));
  };
}
