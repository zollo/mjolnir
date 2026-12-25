import { useState } from "react";
import { LuPlus, LuTrash2 } from "react-icons/lu";
import { api } from "../api";
import { date, dateTime } from "../lib";
import { useMe } from "../session";
import type { ApiKey, Role, Sso, SsoSettings, User, UserLink } from "../types";
import {
  Alert, Button, Check, Dialog, Empty, Facts, Form, Loaded, message, Page, RoleChoices, Secret, Text, useLoad,
} from "../ui";

export default function Settings() {
  return (
    <Page title="Access" intro="Who can use Mjolnir, and what they may do.">
      <div className="stack">
        <People />
        <SingleSignOn />
        <Keys />
      </div>
    </Page>
  );
}

function SingleSignOn() {
  const state = useLoad(() => api.get<Sso>("/sso"));
  const [editing, setEditing] = useState(false);
  return (
    <section className="panel">
      <header>
        <h2>Single sign-on</h2>
        <Button onClick={() => setEditing(true)} disabled={!state.data}>
          {state.data?.settings ? "Edit" : "Set up"}
        </Button>
      </header>
      <Loaded of={state}>
        {({ settings, redirect_uri }) => (
          <>
            {settings ? (
              <Facts
                rows={[
                  ["State", <span className={`badge ${settings.enabled ? "valid" : ""}`}>{settings.enabled ? "On" : "Off"}</span>],
                  ["Provider", settings.issuer],
                  ["Client ID", settings.client_id],
                  ["Roles from", <><code>{settings.role_claim}</code> {Object.entries(settings.role_map).map(([g, r]) => `${g} → ${r.join(", ")}`).join("; ")}</>],
                  ["Everyone gets", settings.default_roles.join(", ") || "Nothing"],
                ]}
              />
            ) : (
              <p className="muted">
                Let people sign in with Microsoft Entra, Okta, Google, Keycloak or any other OpenID Connect provider.
              </p>
            )}
            {editing && (
              <EditSso
                settings={settings}
                redirectUri={redirect_uri}
                onClose={() => setEditing(false)}
                onDone={async () => {
                  setEditing(false);
                  await state.reload();
                }}
              />
            )}
          </>
        )}
      </Loaded>
    </section>
  );
}

function EditSso(props: { settings: SsoSettings | null; redirectUri: string; onClose: () => void; onDone: () => void }) {
  const old = props.settings;
  const [issuer, setIssuer] = useState(old?.issuer ?? "");
  const [clientId, setClientId] = useState(old?.client_id ?? "");
  const [secret, setSecret] = useState("");
  const [claim, setClaim] = useState(old?.role_claim ?? "roles");
  const [everyone, setEveryone] = useState<Role[]>(old?.default_roles ?? []);
  const [enabled, setEnabled] = useState(old?.enabled ?? true);
  const [groups, setGroups] = useState<{ id: number; group: string; roles: Role[] }[]>(() =>
    Object.entries(old?.role_map ?? { "": [] }).map(([group, roles], id) => ({ id, group, roles })),
  );
  const change = (id: number, values: { group?: string; roles?: Role[] }) =>
    setGroups((all) => all.map((g) => (g.id === id ? { ...g, ...values } : g)));

  async function save() {
    const used = groups.filter((g) => g.group.trim());
    await api.put("/sso", {
      issuer,
      client_id: clientId,
      client_secret: secret || null,
      role_claim: claim,
      role_map: Object.fromEntries(used.map((g) => [g.group.trim(), g.roles])),
      default_roles: everyone,
      enabled,
    });
    props.onDone();
  }

  return (
    <Dialog title="Single sign-on" onClose={props.onClose} wide>
      <Secret label="Redirect URI" value={props.redirectUri} />
      <p className="muted small">
        Register this address with your provider as a web application, then fill in what the provider gives you.
      </p>
      <Form submit="Save" onSubmit={save} onCancel={props.onClose}>
        <Text
          label="Issuer" value={issuer} onChange={setIssuer} required type="url"
          placeholder="https://login.microsoftonline.com/<directory id>/v2.0"
          hint="For Entra, use your own directory's ID, not “common”."
        />
        <div className="row">
          <Text label="Client ID" value={clientId} onChange={setClientId} required />
          <Text
            label="Client secret" type="password" value={secret} onChange={setSecret} required={!old}
            autoComplete="new-password" hint={old ? "Leave empty to keep the current one" : undefined}
          />
        </div>
        <Text
          label="Claim with groups or roles" value={claim} onChange={setClaim} required
          hint="“roles” for Entra app roles; often “groups” elsewhere"
        />
        <fieldset className="choices" style={{ gridTemplateColumns: "minmax(0, 1fr)" }}>
          <legend>Who gets which roles</legend>
          {groups.map((g) => (
            <div key={g.id} className="stack" style={{ gap: 8 }}>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  aria-label="Group or role at the provider" placeholder="Group or role at the provider"
                  value={g.group} onChange={(e) => change(g.id, { group: e.target.value })}
                />
                <Button aria-label="Remove" onClick={() => setGroups((all) => all.filter((x) => x.id !== g.id))}>
                  <LuTrash2 aria-hidden />
                </Button>
              </div>
              <RoleChoices label={`Roles for ${g.group || "this group"}`} value={g.roles} onChange={(roles) => change(g.id, { roles })} />
            </div>
          ))}
          <Button
            className="small"
            onClick={() => setGroups((all) => [...all, { id: Math.max(0, ...all.map((g) => g.id)) + 1, group: "", roles: [] }])}
          >
            <LuPlus aria-hidden /> Add a group
          </Button>
        </fieldset>
        <RoleChoices label="Everyone who can sign in gets" value={everyone} onChange={setEveryone} />
        <Check label="Let people sign in this way" checked={enabled} onChange={setEnabled} />
        {old && <Alert kind="warning">Saving signs out everyone else who uses single sign-on.</Alert>}
      </Form>
    </Dialog>
  );
}

function People() {
  const me = useMe();
  const state = useLoad(() => api.get<User[]>("/users"));
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<User | null>(null);
  const [link, setLink] = useState<UserLink | null>(null);

  async function run(action: () => Promise<unknown>) {
    try {
      await action();
      setError(null);
    } catch (e) {
      setError(message(e));
    }
    await state.reload();
  }

  return (
    <section className="panel">
      <header>
        <h2>People</h2>
        <Button onClick={() => setCreating(true)}><LuPlus aria-hidden /> New person</Button>
      </header>
      {error && <Alert>{error}</Alert>}
      <Loaded of={state}>
        {(users) =>
          users.length === 0 ? (
            <p className="muted">
              Create an account here, or set up single sign-on. People who use that show up after they sign in once.
            </p>
          ) : (
            <div className="table">
              <table>
                <thead><tr><th>Name</th><th>Roles</th><th>Signs in with</th><th>Last sign-in</th><th /></tr></thead>
                <tbody>
                  {users.map((u) => {
                    const self = me.kind === "user" && me.name === u.email && u.local === me.has_password;
                    return (
                      <tr key={u.id}>
                        <td>{u.name}<br /><span className="muted small">{u.email}</span></td>
                        <td>{u.disabled_at ? <span className="badge revoked">Disabled</span> : u.roles.join(", ")}</td>
                        <td>{u.local ? "Password" : "Single sign-on"}</td>
                        <td>{u.last_login_at ? dateTime(u.last_login_at) : <span className="muted">Never</span>}</td>
                        <td className="end">
                          <div className="actions" style={{ justifyContent: "flex-end" }}>
                            {u.local && !u.disabled_at && !self && (
                              <>
                                <Button className="small" onClick={() => setEditing(u)}>Roles</Button>
                                <Button
                                  className="small"
                                  onClick={() => run(async () => setLink(await api.post<UserLink>(`/users/${u.id}/password-link`)))}
                                >
                                  Password link
                                </Button>
                              </>
                            )}
                            {self ? <span className="muted">You</span> : (
                              <Button className="small" onClick={() => run(() => api.put(`/users/${u.id}`, { disabled: !u.disabled_at }))}>
                                {u.disabled_at ? "Enable" : "Disable"}
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )
        }
      </Loaded>
      {creating && <NewPerson path="/users" onClose={() => setCreating(false)} onDone={state.reload} />}
      {editing && (
        <EditRoles
          user={editing}
          onClose={() => setEditing(null)}
          onDone={async () => {
            setEditing(null);
            await state.reload();
          }}
        />
      )}
      {link && <Dialog title="Password link" onClose={() => setLink(null)}><LinkFor {...link} /></Dialog>}
    </section>
  );
}

function LinkFor({ user, link }: UserLink) {
  return (
    <>
      <p>
        Send this link to {user.name} in a private message. It lets them choose a password, works once, and expires
        after 72 hours. Whoever opens it first gets the account.
      </p>
      <Secret label="Link" value={link} />
    </>
  );
}

function EditRoles(props: { user: User; onClose: () => void; onDone: () => void }) {
  const [roles, setRoles] = useState<Role[]>(props.user.roles);
  return (
    <Dialog title={`Roles of ${props.user.name}`} onClose={props.onClose}>
      <Form
        submit="Save"
        onCancel={props.onClose}
        onSubmit={async () => {
          await api.put(`/users/${props.user.id}`, { roles });
          props.onDone();
        }}
      >
        <RoleChoices value={roles} onChange={setRoles} />
      </Form>
    </Dialog>
  );
}

export function NewPerson(props: { path: string; initial?: Role[]; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [roles, setRoles] = useState<Role[]>(props.initial ?? []);
  const [made, setMade] = useState<UserLink | null>(null);
  return (
    <Dialog title={made ? "Account created" : "New person"} onClose={props.onClose}>
      {made ? <LinkFor {...made} /> : (
        <Form
          submit="Create account"
          onCancel={props.onClose}
          onSubmit={async () => {
            setMade(await api.post<UserLink>(props.path, { name, email, roles }));
            props.onDone();
          }}
        >
          <Text label="Name" value={name} onChange={setName} required maxLength={100} />
          <Text label="Email" type="email" value={email} onChange={setEmail} required maxLength={255} hint="They sign in with this" />
          <RoleChoices value={roles} onChange={setRoles} />
        </Form>
      )}
    </Dialog>
  );
}

function Keys() {
  const state = useLoad(() => api.get<ApiKey[]>("/keys"));
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function revoke(key: ApiKey) {
    if (!window.confirm(`Revoke ${key.name}? Whatever uses it stops working at once.`)) return;
    try {
      await api.delete(`/keys/${key.id}`);
      setError(null);
    } catch (e) {
      setError(message(e));
    }
    await state.reload();
  }

  return (
    <section className="panel">
      <header>
        <h2>API keys</h2>
        <Button onClick={() => setCreating(true)}><LuPlus aria-hidden /> New key</Button>
      </header>
      {error && <Alert>{error}</Alert>}
      <Loaded of={state}>
        {(keys) =>
          keys.length === 0 ? <Empty title="No API keys" /> : (
            <div className="table">
              <table>
                <thead><tr><th>Name</th><th>Roles</th><th>Created</th><th /></tr></thead>
                <tbody>
                  {keys.map((k) => (
                    <tr key={k.id}>
                      <td>{k.name}</td>
                      <td>{k.roles.join(", ")}</td>
                      <td>{date(k.created_at)}</td>
                      <td className="end">
                        {k.revoked_at ? <span className="badge revoked">Revoked</span>
                          : <Button className="small" onClick={() => revoke(k)}>Revoke</Button>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Loaded>
      {creating && <NewKey path="/keys" onClose={() => setCreating(false)} onDone={state.reload} />}
    </section>
  );
}

export function NewKey(props: { path: string; initial?: Role[]; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const [roles, setRoles] = useState<Role[]>(props.initial ?? []);
  const [made, setMade] = useState<ApiKey | null>(null);
  return (
    <Dialog title="New API key" onClose={props.onClose}>
      {made?.token ? (
        <>
          <Alert kind="success">Copy this key now. It is shown only once.</Alert>
          <Secret label={made.name} value={made.token} />
        </>
      ) : (
        <Form
          submit="Create key"
          onCancel={props.onClose}
          onSubmit={async () => {
            setMade(await api.post<ApiKey>(props.path, { name, roles }));
            props.onDone();
          }}
        >
          <Text label="Name" value={name} onChange={setName} required maxLength={100} placeholder="deploy script" />
          <RoleChoices value={roles} onChange={setRoles} />
        </Form>
      )}
    </Dialog>
  );
}
