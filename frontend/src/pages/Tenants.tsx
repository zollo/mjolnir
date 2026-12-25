import { useState } from "react";
import { LuPlus } from "react-icons/lu";
import { api } from "../api";
import { date } from "../lib";
import type { Tenant } from "../types";
import { Button, Dialog, Empty, Form, Loaded, Page, Text, useLoad } from "../ui";
import { NewKey, NewPerson } from "./Settings";

export default function Tenants() {
  const state = useLoad(() => api.get<Tenant[]>("/tenants"));
  const [creating, setCreating] = useState(false);
  const [adminFor, setAdminFor] = useState<Tenant | null>(null);
  const [keyFor, setKeyFor] = useState<Tenant | null>(null);
  return (
    <Page
      title="Tenants"
      intro="Each tenant has its own authorities, people and audit log. You can't see inside them."
      actions={<Button look="primary" onClick={() => setCreating(true)}><LuPlus aria-hidden /> New tenant</Button>}
    >
      <Loaded of={state}>
        {(tenants) =>
          tenants.length === 0 ? (
            <Empty title="No tenants yet">Create one, then an account for its first administrator.</Empty>
          ) : (
            <div className="table">
              <table>
                <thead><tr><th>Name</th><th>Organization name for sign-in</th><th>Created</th><th /></tr></thead>
                <tbody>
                  {tenants.map((t) => (
                    <tr key={t.id}>
                      <td>{t.name}</td>
                      <td><code>{t.slug}</code></td>
                      <td>{date(t.created_at)}</td>
                      <td className="end">
                        <div className="actions" style={{ justifyContent: "flex-end" }}>
                          <Button className="small" onClick={() => setAdminFor(t)}>New administrator</Button>
                          <Button className="small" onClick={() => setKeyFor(t)}>New API key</Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Loaded>
      {creating && (
        <Create
          onClose={() => setCreating(false)}
          onDone={async (tenant) => {
            setCreating(false);
            await state.reload();
            setAdminFor(tenant);
          }}
        />
      )}
      {adminFor && (
        <NewPerson
          path={`/tenants/${adminFor.slug}/users`}
          initial={["admin", "issuer", "auditor"]}
          onClose={() => setAdminFor(null)}
          onDone={() => {}}
        />
      )}
      {keyFor && (
        <NewKey
          path={`/tenants/${keyFor.slug}/keys`}
          initial={["admin", "issuer", "auditor"]}
          onClose={() => setKeyFor(null)}
          onDone={() => {}}
        />
      )}
    </Page>
  );
}

function Create(props: { onClose: () => void; onDone: (tenant: Tenant) => void }) {
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  return (
    <Dialog title="New tenant" onClose={props.onClose}>
      <Form
        submit="Create"
        onCancel={props.onClose}
        onSubmit={async () => props.onDone(await api.post<Tenant>("/tenants", { name, slug }))}
      >
        <Text label="Name" value={name} onChange={setName} required maxLength={100} />
        <Text
          label="Short name" value={slug} onChange={setSlug} required maxLength={40} pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?"
          hint="For addresses and signing in: small letters, digits and dashes. It can't be changed."
        />
      </Form>
    </Dialog>
  );
}
