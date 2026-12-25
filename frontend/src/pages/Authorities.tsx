import { useState } from "react";
import { LuDownload, LuPlus } from "react-icons/lu";
import { api } from "../api";
import { colons, date, dateTime, download, fileName, list, statusOf } from "../lib";
import { useCan, useMe } from "../session";
import type { CA, CARequest } from "../types";
import {
  Alert, Area, Button, CopyButton, Dialog, Empty, Facts, Form, Loaded, Page, PemInput, Select, StatusBadge, Text,
  useLoad,
} from "../ui";

export const CA_ALGORITHMS = [
  { value: "ecdsa-p384", label: "ECDSA P-384 (works everywhere)" },
  { value: "ecdsa-p256", label: "ECDSA P-256" },
  { value: "ecdsa-p521", label: "ECDSA P-521" },
  { value: "rsa-4096", label: "RSA 4096 (oldest clients)" },
  { value: "rsa-3072", label: "RSA 3072" },
  { value: "ml-dsa-65", label: "ML-DSA-65 (post-quantum, needs new clients)" },
  { value: "ml-dsa-87", label: "ML-DSA-87 (post-quantum)" },
  { value: "ml-dsa-44", label: "ML-DSA-44 (post-quantum)" },
  { value: "ed25519", label: "Ed25519" },
  { value: "ed448", label: "Ed448" },
];

type Open =
  | { kind: "create"; parent: CA | null }
  | { kind: "import" }
  | { kind: "request" }
  | { kind: "complete"; request: CARequest }
  | { kind: "crl"; ca: CA }
  | null;

export default function Authorities() {
  const admin = useCan("admin");
  const [open, setOpen] = useState<Open>(null);
  const state = useLoad(async () => {
    const [cas, requests] = await Promise.all([api.get<CA[]>("/cas"), api.get<CARequest[]>("/ca-requests")]);
    return { cas, requests };
  });
  async function done() {
    setOpen(null);
    await state.reload();
  }

  return (
    <Page
      title="Authorities"
      intro="A root vouches for issuing authorities, and those issue your certificates."
      actions={
        admin && (
          <>
            <Button onClick={() => setOpen({ kind: "import" })}>Import offline root</Button>
            <Button look="primary" onClick={() => setOpen({ kind: "create", parent: null })}>
              <LuPlus aria-hidden /> New root
            </Button>
          </>
        )
      }
    >
      <Loaded of={state}>
        {({ cas, requests }) => (
          <div className="stack">
            {cas.length === 0 && (
              <Empty title="No authorities yet">
                Create a root here to get going quickly, or import one whose key stays on an offline machine.
              </Empty>
            )}
            <Tree cas={cas} parent={null} admin={admin} onOpen={setOpen} />
            {(requests.length > 0 || cas.some((c) => !c.key_is_here)) && (
              <section className="panel">
                <header>
                  <h2>Waiting for an offline signature</h2>
                  {admin && <Button onClick={() => setOpen({ kind: "request" })}>New request</Button>}
                </header>
                {requests.length === 0 ? (
                  <p className="muted">Start a request to create an issuing authority under your offline root.</p>
                ) : (
                  <table>
                    <tbody>
                      {requests.map((r) => (
                        <tr key={r.id}>
                          <td><strong>{r.name}</strong><br /><span className="muted small">{r.algorithm}, since {date(r.created_at)}</span></td>
                          <td className="end">
                            <div className="actions" style={{ justifyContent: "flex-end" }}>
                              <Button className="small" onClick={() => download(`${fileName(r.name)}.csr`, r.csr_pem)}>
                                <LuDownload aria-hidden /> Request
                              </Button>
                              {admin && (
                                <Button className="small" look="primary" onClick={() => setOpen({ kind: "complete", request: r })}>
                                  Hand in certificate
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </section>
            )}
          </div>
        )}
      </Loaded>
      {open?.kind === "create" && <Create parent={open.parent} onClose={() => setOpen(null)} onDone={done} />}
      {open?.kind === "import" && (
        <PemDialog
          title="Import an authority"
          label="Certificate"
          named
          submit="Import"
          intro="Only the certificate is needed. The private key stays where it is, so Mjolnir can't sign with this authority."
          send={(name, pem) => api.post("/cas/import", { name, certificate_pem: pem })}
          onClose={() => setOpen(null)}
          onDone={done}
        />
      )}
      {open?.kind === "request" && <Request onClose={() => setOpen(null)} onDone={done} />}
      {open?.kind === "complete" && (
        <PemDialog
          title={`Finish ${open.request.name}`}
          label="Signed certificate"
          submit="Finish"
          intro="Paste the certificate that your offline root signed for this request."
          send={(_, pem) => api.post(`/ca-requests/${open.request.id}/complete`, { certificate_pem: pem })}
          onClose={() => setOpen(null)}
          onDone={done}
          extra={
            <CancelRequest request={open.request} onDone={done} />
          }
        />
      )}
      {open?.kind === "crl" && (
        <PemDialog
          title={`Revocation list of ${open.ca.name}`}
          label="CRL"
          submit="Publish"
          intro="Publish a new list from your offline root before the old one expires. Authorities it revokes stop at once."
          send={(_, pem) => api.put(`/cas/${open.ca.id}/crl`, { crl_pem: pem })}
          onClose={() => setOpen(null)}
          onDone={done}
        />
      )}
    </Page>
  );
}

function Tree(props: { cas: CA[]; parent: string | null; admin: boolean; onOpen: (open: Open) => void }) {
  const children = props.cas.filter((c) => c.parent_id === props.parent);
  if (!children.length) return null;
  return (
    <ul className="tree">
      {children.map((ca) => (
        <li key={ca.id}>
          <Authority ca={ca} admin={props.admin} onOpen={props.onOpen} />
          <Tree {...props} parent={ca.id} />
        </li>
      ))}
    </ul>
  );
}

function Authority({ ca, admin, onOpen }: { ca: CA; admin: boolean; onOpen: (open: Open) => void }) {
  const me = useMe();
  const base = `${me.public_url}/pki/${me.tenant?.slug}/${ca.id}`;
  const limits = ca.permitted_names && Object.values(ca.permitted_names).flat().join(", ");
  return (
    <section className={`panel ${ca.revoked_at ? "revoked" : ""}`}>
      <header>
        <div className="badges">
          <h2>{ca.name}</h2>
          <span className="badge">{ca.parent_id ? "Issuing" : "Root"}</span>
          {!ca.key_is_here && <span className="badge">Offline</span>}
          <StatusBadge status={statusOf(ca)} />
        </div>
        <div className="actions">
          <Button className="small" onClick={() => download(`${fileName(ca.name)}.pem`, ca.certificate_pem)}>
            <LuDownload aria-hidden /> Certificate
          </Button>
          {admin && !ca.parent_id && ca.key_is_here && !ca.revoked_at && (
            <Button className="small" onClick={() => onOpen({ kind: "create", parent: ca })}>
              <LuPlus aria-hidden /> Issuing authority
            </Button>
          )}
          {admin && !ca.key_is_here && (
            <Button className="small" onClick={() => onOpen({ kind: "crl", ca })}>Upload CRL</Button>
          )}
        </div>
      </header>
      <Facts
        rows={[
          ["Key", ca.algorithm],
          ["Expires", dateTime(ca.not_after)],
          ...(limits ? ([["Limited to", limits]] as [string, string][]) : []),
        ]}
      />
      <details style={{ marginTop: 10 }}>
        <summary>Fingerprint and addresses</summary>
        <Facts
          rows={[
            ["SHA-256", <><code>{colons(ca.sha256_fingerprint)}</code> <CopyButton value={colons(ca.sha256_fingerprint)} /></>],
            ["Certificate", <code>{base}.crt</code>],
            ["CRL", <code>{base}.crl</code>],
            ...(ca.key_is_here ? ([["OCSP", <code>{base}/ocsp</code>]] as [string, JSX.Element][]) : []),
          ]}
        />
      </details>
    </section>
  );
}

function Create(props: { parent: CA | null; onClose: () => void; onDone: () => void }) {
  const { fips_algorithms_only: fips } = useMe();
  const [name, setName] = useState("");
  const [commonName, setCommonName] = useState("");
  const [organization, setOrganization] = useState("");
  const [country, setCountry] = useState("");
  const [algorithm, setAlgorithm] = useState(props.parent?.algorithm ?? "ecdsa-p384");
  const [years, setYears] = useState(props.parent ? "5" : "20");
  const [dns, setDns] = useState("");
  const [ips, setIps] = useState("");
  const [emails, setEmails] = useState("");

  async function create() {
    const permitted = { dns_domains: list(dns), ip_ranges: list(ips), email_domains: list(emails) };
    await api.post("/cas", {
      name,
      common_name: commonName,
      organization: organization || null,
      country: country.toUpperCase() || null,
      algorithm,
      days: Math.round(Number(years) * 365),
      parent_id: props.parent?.id ?? null,
      permitted_names: Object.values(permitted).some((v) => v.length) ? permitted : null,
    });
    props.onDone();
  }

  return (
    <Dialog title={props.parent ? `New issuing authority under ${props.parent.name}` : "New root authority"} onClose={props.onClose}>
      <Form submit="Create" onSubmit={create} onCancel={props.onClose}>
        <Text label="Name" value={name} onChange={setName} required maxLength={100} hint="How it is listed here" />
        <Text
          label="Common name" value={commonName} onChange={setCommonName} required maxLength={64}
          hint="Written into the certificate, and what people see in their browser. It can't be changed."
          placeholder={props.parent ? "Example Issuing CA 1" : "Example Root CA"}
        />
        <div className="row">
          <Text label="Organization" value={organization} onChange={setOrganization} maxLength={64} />
          <Text label="Country" value={country} onChange={setCountry} maxLength={2} placeholder="US" pattern="[A-Za-z]{2}" />
        </div>
        <div className="row">
          <Select
            label="Key type" value={algorithm} onChange={setAlgorithm}
            options={CA_ALGORITHMS.filter((a) => !fips || !a.value.startsWith("ed"))}
          />
          <Text label="Years valid" type="number" value={years} onChange={setYears} required />
        </div>
        <details>
          <summary>Limit which names it can ever issue for</summary>
          <div className="stack">
            <p className="muted small">
              Clients enforce these limits too. Once you allow one kind of name, the kinds you leave empty are refused.
            </p>
            <Area label="Domains, with everything below them" value={dns} onChange={setDns} placeholder="example.com" rows={2} />
            <Area label="IP ranges" value={ips} onChange={setIps} placeholder="10.0.0.0/8" rows={2} />
            <Area label="Email domains" value={emails} onChange={setEmails} placeholder="example.com" rows={2} />
          </div>
        </details>
      </Form>
    </Dialog>
  );
}

function Request(props: { onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const [commonName, setCommonName] = useState("");
  const [algorithm, setAlgorithm] = useState("ecdsa-p384");
  return (
    <Dialog title="New request" onClose={props.onClose}>
      <Form
        submit="Create request"
        onCancel={props.onClose}
        onSubmit={async () => {
          await api.post("/ca-requests", { name, common_name: commonName, algorithm });
          props.onDone();
        }}
      >
        <p className="muted">
          Mjolnir creates the key and a request. Have your offline root sign it, then hand in the certificate.
        </p>
        <Text label="Name" value={name} onChange={setName} required maxLength={100} />
        <Text label="Common name" value={commonName} onChange={setCommonName} required maxLength={64} />
        <Select label="Key type" value={algorithm} onChange={setAlgorithm} options={CA_ALGORITHMS} />
      </Form>
    </Dialog>
  );
}

function CancelRequest({ request, onDone }: { request: CARequest; onDone: () => void }) {
  const [sure, setSure] = useState(false);
  if (!sure) return <Button look="plain" onClick={() => setSure(true)}>Give up on this request…</Button>;
  return (
    <Form
      submit="Destroy its key"
      look="danger"
      onCancel={() => setSure(false)}
      onSubmit={async () => {
        await api.delete(`/ca-requests/${request.id}`);
        onDone();
      }}
    >
      <Alert kind="warning">A certificate your offline root signs for this request will be useless afterwards.</Alert>
    </Form>
  );
}

function PemDialog(props: {
  title: string;
  intro: string;
  label: string;
  submit: string;
  named?: boolean;
  send: (name: string, pem: string) => Promise<unknown>;
  onClose: () => void;
  onDone: () => void;
  extra?: JSX.Element;
}) {
  const [name, setName] = useState("");
  const [pem, setPem] = useState("");
  return (
    <Dialog title={props.title} onClose={props.onClose}>
      <Form
        submit={props.submit}
        onCancel={props.onClose}
        onSubmit={async () => {
          await props.send(name, pem);
          props.onDone();
        }}
      >
        <p className="muted">{props.intro}</p>
        {props.named && <Text label="Name" value={name} onChange={setName} required maxLength={100} />}
        <PemInput label={props.label} value={pem} onChange={setPem} placeholder="-----BEGIN …" />
      </Form>
      {props.extra}
    </Dialog>
  );
}
