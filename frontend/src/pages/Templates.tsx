import { useState } from "react";
import { LuPlus } from "react-icons/lu";
import { api } from "../api";
import { list } from "../lib";
import { useCan, useMe } from "../session";
import type { Template, TemplateSpec } from "../types";
import { Area, Button, Check, Choices, Dialog, Empty, Facts, Form, Loaded, Page, Select, Text, useLoad } from "../ui";

const KEYS = [
  "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-2048", "rsa-3072", "rsa-4096",
  "ed25519", "ed448", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
].map((value) => ({ value, label: value }));
const PURPOSES = [
  { value: "server_auth", label: "TLS server" },
  { value: "client_auth", label: "TLS client" },
  { value: "email_protection", label: "Email (S/MIME)" },
  { value: "code_signing", label: "Code signing" },
];
const USAGES = [
  { value: "digital_signature", label: "Signing" },
  { value: "key_encipherment", label: "Key encipherment", hint: "RSA keys only" },
  { value: "content_commitment", label: "Non-repudiation" },
];
const COMMON_NAME: { value: TemplateSpec["common_name"]; label: string }[] = [
  { value: "san", label: "Must match one of the names" },
  { value: "any", label: "Any text (people, devices)" },
  { value: "drop", label: "Leave it out" },
];
const PRESETS: Record<string, string> = {
  "tls-server": "TLS server",
  "tls-client": "TLS client",
  user: "Person",
  "code-signing": "Code signing",
};

export default function Templates() {
  const admin = useCan("admin");
  const [editing, setEditing] = useState<Template | "new" | null>(null);
  const state = useLoad(async () => {
    const [templates, presets] = await Promise.all([
      api.get<Template[]>("/templates"),
      api.get<Record<string, TemplateSpec>>("/template-presets"),
    ]);
    return { templates, presets };
  });

  return (
    <Page
      title="Templates"
      intro="A template decides who can get what: names, key types, purposes and lifetime."
      actions={
        admin && (
          <Button look="primary" onClick={() => setEditing("new")} disabled={!state.data}>
            <LuPlus aria-hidden /> New template
          </Button>
        )
      }
    >
      <Loaded of={state}>
        {({ templates, presets }) => (
          <>
            {templates.length === 0 && (
              <Empty title="No templates yet">Nothing can be issued until a template allows it.</Empty>
            )}
            <div className="stack">
              {templates.map((t) => (
                <section className="panel" key={t.id}>
                  <header>
                    <div className="badges">
                      <h2>{t.name}</h2>
                      <span className="badge">Version {t.version}</span>
                    </div>
                    {admin && <Button className="small" onClick={() => setEditing(t)}>Edit</Button>}
                  </header>
                  <Facts
                    rows={[
                      ["For", t.spec.extended_key_usage.map((u) => PURPOSES.find((p) => p.value === u)?.label ?? u).join(", ")],
                      ["Names", allowedNames(t.spec)],
                      ["Lifetime", `${t.spec.default_days} days, at most ${t.spec.max_days}`],
                      ["Key types", t.spec.key_algorithms.join(", ")],
                    ]}
                  />
                </section>
              ))}
            </div>
            {editing && (
              <Edit
                template={editing === "new" ? null : editing}
                presets={presets}
                onClose={() => setEditing(null)}
                onDone={async () => {
                  setEditing(null);
                  await state.reload();
                }}
              />
            )}
          </>
        )}
      </Loaded>
    </Page>
  );
}

function allowedNames(spec: TemplateSpec): string {
  const parts = [
    ...spec.dns_domains.map((d) =>
      d === "*" ? "any domain" : spec.allow_subdomains ? `${d} and subdomains` : d,
    ),
    ...(spec.allow_wildcards ? ["wildcards"] : []),
    ...spec.ip_ranges,
    ...spec.email_domains.map((d) => `@${d}`),
    ...spec.uri_prefixes.map((p) => `${p}…`),
  ];
  if (spec.common_name === "any") parts.push("any common name");
  return parts.join(", ") || "None yet, so nothing can be issued";
}

function Edit(props: {
  template: Template | null;
  presets: Record<string, TemplateSpec>;
  onClose: () => void;
  onDone: () => void;
}) {
  const { fips_algorithms_only: fips } = useMe();
  const [preset, setPreset] = useState("tls-server");
  const [name, setName] = useState(props.template?.name ?? "");
  const [spec, setSpec] = useState<TemplateSpec>(props.template?.spec ?? props.presets["tls-server"]);
  const lists = (s: TemplateSpec) => ({
    dns_domains: s.dns_domains.join("\n"),
    ip_ranges: s.ip_ranges.join("\n"),
    email_domains: s.email_domains.join("\n"),
    uri_prefixes: s.uri_prefixes.join("\n"),
  });
  const [names, setNames] = useState(lists(spec));
  const set = (values: Partial<TemplateSpec>) => setSpec((s) => ({ ...s, ...values }));

  async function save() {
    const body: TemplateSpec = {
      ...spec,
      dns_domains: list(names.dns_domains),
      ip_ranges: list(names.ip_ranges),
      email_domains: list(names.email_domains),
      uri_prefixes: list(names.uri_prefixes),
      organization: spec.organization || null,
      organizational_unit: spec.organizational_unit || null,
      country: spec.country?.toUpperCase() || null,
    };
    if (props.template) await api.put(`/templates/${props.template.id}`, body);
    else await api.post("/templates", { name, spec: body });
    props.onDone();
  }

  return (
    <Dialog title={props.template ? `Edit ${props.template.name}` : "New template"} onClose={props.onClose} wide>
      <Form submit={props.template ? "Save new version" : "Create"} onSubmit={save} onCancel={props.onClose}>
        {props.template ? (
          <p className="muted">Certificates that were already issued don't change.</p>
        ) : (
          <div className="row">
            <Text label="Name" value={name} onChange={setName} required maxLength={100} />
            <Select
              label="Start from"
              value={preset}
              onChange={(value) => {
                setPreset(value);
                // Keep the names already typed in.
                setSpec(props.presets[value]);
              }}
              options={Object.keys(props.presets).map((value) => ({ value, label: PRESETS[value] ?? value }))}
            />
          </div>
        )}
        <Area
          label="Domains"
          value={names.dns_domains}
          onChange={(v) => setNames({ ...names, dns_domains: v })}
          placeholder={"example.com\ninternal.example.net"}
          hint="One per line. * allows every domain. Leave empty to allow none."
        />
        <div className="row">
          <Check label="Allow subdomains" checked={spec.allow_subdomains} onChange={(v) => set({ allow_subdomains: v })} />
          <Check label="Allow wildcards" hint="Such as *.example.com" checked={spec.allow_wildcards} onChange={(v) => set({ allow_wildcards: v })} />
        </div>
        <div className="row">
          <Text label="Days valid" type="number" required value={String(spec.default_days)} onChange={(v) => set({ default_days: Number(v) })} />
          <Text label="At most" type="number" required value={String(spec.max_days)} onChange={(v) => set({ max_days: Number(v) })} />
        </div>
        <Choices label="Purposes" options={PURPOSES} value={spec.extended_key_usage} onChange={(v) => set({ extended_key_usage: v })} />
        <Choices
          label="Key types"
          options={KEYS.filter((k) => !fips || !k.value.startsWith("ed"))}
          value={spec.key_algorithms}
          onChange={(v) => set({ key_algorithms: v })}
        />
        <details>
          <summary>More names and details</summary>
          <div className="stack">
            <div className="row">
              <Area label="IP ranges" value={names.ip_ranges} onChange={(v) => setNames({ ...names, ip_ranges: v })} placeholder="10.0.0.0/8" />
              <Area label="Email domains" value={names.email_domains} onChange={(v) => setNames({ ...names, email_domains: v })} placeholder="example.com" />
              <Area label="URI prefixes" value={names.uri_prefixes} onChange={(v) => setNames({ ...names, uri_prefixes: v })} placeholder="spiffe://prod/" />
            </div>
            <div className="row">
              <Select label="Common name" value={spec.common_name} onChange={(v) => set({ common_name: v })} options={COMMON_NAME} />
              <Text label="Organization" value={spec.organization ?? ""} onChange={(v) => set({ organization: v })} maxLength={64} />
              <Text label="Unit" value={spec.organizational_unit ?? ""} onChange={(v) => set({ organizational_unit: v })} maxLength={64} />
              <Text label="Country" value={spec.country ?? ""} onChange={(v) => set({ country: v })} maxLength={2} />
            </div>
            <Choices label="Key usage" options={USAGES} value={spec.key_usage} onChange={(v) => set({ key_usage: v })} />
          </div>
        </details>
      </Form>
    </Dialog>
  );
}
