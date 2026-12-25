import { useState } from "react";
import { LuPlus } from "react-icons/lu";
import { api } from "../api";
import { date } from "../lib";
import { useCan, useMe } from "../session";
import type { AccessKey, AcmeEndpoint, CA, Template } from "../types";
import {
  Alert, Button, Check, CopyButton, Dialog, Empty, Facts, Form, Loaded, message, Page, Secret, Select, Text, useLoad,
} from "../ui";

export default function Acme() {
  const admin = useCan("admin");
  const me = useMe();
  const [creating, setCreating] = useState(false);
  const [keysOf, setKeysOf] = useState<AcmeEndpoint | null>(null);
  const [error, setError] = useState<string | null>(null);
  const state = useLoad(async () => {
    const [endpoints, cas, templates] = await Promise.all([
      api.get<AcmeEndpoint[]>("/acme/endpoints"),
      api.get<CA[]>("/cas"),
      api.get<Template[]>("/templates"),
    ]);
    return { endpoints, cas, templates };
  });
  const directory = (e: AcmeEndpoint) => `${me.acme_url}/acme/${me.tenant?.slug}/${e.name}/directory`;

  async function update(endpoint: AcmeEndpoint, values: Partial<AcmeEndpoint>) {
    const { enabled, access_key_required } = { ...endpoint, ...values };
    try {
      await api.put(`/acme/endpoints/${endpoint.id}`, { enabled, access_key_required });
      setError(null);
    } catch (e) {
      setError(message(e));
    }
    await state.reload();
  }

  return (
    <Page
      title="ACME"
      intro="Servers get and renew their own certificates, with certbot, cert-manager, Caddy and others."
      actions={
        admin && (
          <Button look="primary" onClick={() => setCreating(true)} disabled={!state.data}>
            <LuPlus aria-hidden /> New endpoint
          </Button>
        )
      }
    >
      {error && <Alert>{error}</Alert>}
      <Loaded of={state}>
        {({ endpoints, cas, templates }) => (
          <>
            {endpoints.length === 0 && (
              <Empty title="No ACME endpoints yet">
                An endpoint offers one authority and one template. Clients prove that they control the names they ask for.
              </Empty>
            )}
            <div className="stack">
              {endpoints.map((e) => (
                <section className="panel" key={e.id}>
                  <header>
                    <div className="badges">
                      <h2>{e.name}</h2>
                      <span className={`badge ${e.enabled ? "valid" : ""}`}>{e.enabled ? "On" : "Off"}</span>
                    </div>
                    {admin && (
                      <div className="actions">
                        <Button className="small" onClick={() => setKeysOf(e)}>Access keys</Button>
                        <Button className="small" onClick={() => update(e, { enabled: !e.enabled })}>
                          Turn {e.enabled ? "off" : "on"}
                        </Button>
                      </div>
                    )}
                  </header>
                  <Facts
                    rows={[
                      ["Directory", <><code>{directory(e)}</code> <CopyButton value={directory(e)} /></>],
                      ["Authority", cas.find((c) => c.id === e.ca_id)?.name ?? ""],
                      ["Template", templates.find((t) => t.id === e.template_id)?.name ?? ""],
                      ["New clients", e.access_key_required ? "Need an access key" : "Anyone who can reach it"],
                    ]}
                  />
                </section>
              ))}
            </div>
            {creating && (
              <Create
                cas={cas.filter((c) => c.parent_id && c.key_is_here && !c.revoked_at)}
                templates={templates}
                onClose={() => setCreating(false)}
                onDone={async () => {
                  setCreating(false);
                  await state.reload();
                }}
              />
            )}
          </>
        )}
      </Loaded>
      {keysOf && <Keys endpoint={keysOf} directory={directory(keysOf)} onClose={() => setKeysOf(null)} />}
    </Page>
  );
}

function Create(props: { cas: CA[]; templates: Template[]; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const [ca, setCa] = useState(props.cas[0]?.id ?? "");
  const [template, setTemplate] = useState(props.templates[0]?.id ?? "");
  const [keyed, setKeyed] = useState(true);
  if (!props.cas.length || !props.templates.length) {
    return (
      <Dialog title="New ACME endpoint" onClose={props.onClose}>
        <p>Create an issuing authority and a template first.</p>
      </Dialog>
    );
  }
  return (
    <Dialog title="New ACME endpoint" onClose={props.onClose}>
      <Form
        submit="Create"
        onCancel={props.onClose}
        onSubmit={async () => {
          await api.post("/acme/endpoints", { name, ca_id: ca, template_id: template, access_key_required: keyed });
          props.onDone();
        }}
      >
        <Text
          label="Name" value={name} onChange={setName} required maxLength={40} pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?"
          hint="Part of the address: small letters, digits and dashes"
        />
        <Select label="Authority" value={ca} onChange={setCa} options={props.cas.map((c) => ({ value: c.id, label: c.name }))} />
        <Select label="Template" value={template} onChange={setTemplate} options={props.templates.map((t) => ({ value: t.id, label: t.name }))} />
        <Check
          label="New clients need an access key" checked={keyed} onChange={setKeyed}
          hint="Without this, anyone who can reach Mjolnir and controls an allowed name can get a certificate for it."
        />
      </Form>
    </Dialog>
  );
}

function Keys(props: { endpoint: AcmeEndpoint; directory: string; onClose: () => void }) {
  const base = `/acme/endpoints/${props.endpoint.id}/access-keys`;
  const state = useLoad(() => api.get<AccessKey[]>(base), [base]);
  const [name, setName] = useState("");
  const [made, setMade] = useState<AccessKey | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function revoke(key: AccessKey) {
    const warning = key.account_id
      ? `Revoke ${key.name}? The client that uses it can't renew its certificates any more.`
      : `Revoke ${key.name}?`;
    if (!window.confirm(warning)) return;
    try {
      await api.delete(`/acme/access-keys/${key.id}`);
    } catch (e) {
      setError(message(e));
    }
    await state.reload();
  }

  return (
    <Dialog title={`Access keys for ${props.endpoint.name}`} onClose={props.onClose} wide>
      {made?.hmac_key && (
        <div className="stack">
          <Alert kind="success">Copy this now. The key is shown only once, and lets one client register.</Alert>
          <Secret label="Key ID" value={made.id} />
          <Secret label="HMAC key" value={made.hmac_key} />
          <pre>{`certbot certonly --standalone -d www.example.com \\
  --server ${props.directory} \\
  --eab-kid ${made.id} \\
  --eab-hmac-key ${made.hmac_key}`}</pre>
        </div>
      )}
      <Form
        submit="Create access key"
        onSubmit={async () => {
          setMade(await api.post<AccessKey>(base, { name }));
          setName("");
          await state.reload();
        }}
      >
        <Text label="Who is it for?" value={name} onChange={setName} required maxLength={100} placeholder="web server 1" />
      </Form>
      {error && <Alert>{error}</Alert>}
      <Loaded of={state}>
        {(keys) =>
          keys.length === 0 ? null : (
            <div className="table">
              <table>
                <thead><tr><th>Name</th><th>Created</th><th>State</th><th /></tr></thead>
                <tbody>
                  {keys.map((k) => (
                    <tr key={k.id}>
                      <td>{k.name}</td>
                      <td>{date(k.created_at)}</td>
                      <td>
                        {k.revoked_at ? <span className="badge revoked">Revoked</span>
                          : k.account_id ? <span className="badge valid">In use</span>
                          : <span className="badge">Not used yet</span>}
                      </td>
                      <td className="end">
                        {!k.revoked_at && <Button className="small" onClick={() => revoke(k)}>Revoke</Button>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Loaded>
    </Dialog>
  );
}
