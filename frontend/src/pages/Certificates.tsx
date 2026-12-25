import { useEffect, useState } from "react";
import { LuDownload, LuPlus } from "react-icons/lu";
import { useSearchParams } from "react-router-dom";
import { api, query } from "../api";
import { colons, date, dateTime, download, fileName, relative, statusOf, titleOf, type Status } from "../lib";
import { useCan } from "../session";
import type { CA, Certificate, Template } from "../types";
import {
  Alert, Button, CopyButton, Dialog, Empty, Facts, Form, Loaded, Page, PemInput, Select, StatusBadge, Text,
  useLoad,
} from "../ui";

const PAGE = 50;

export default function Certificates() {
  const [params, setParams] = useSearchParams();
  const [issuing, setIssuing] = useState(false);
  const [text, setText] = useState(params.get("q") ?? "");
  const canIssue = useCan("issuer");
  const q = params.get("q") ?? "";
  const status = params.get("status") ?? "";
  const ca = params.get("ca") ?? "";
  const page = Math.max(0, Number(params.get("page")) || 0);
  const open = params.get("id");

  function change(values: Record<string, string | null>, replace = false) {
    setParams(
      (old) => {
        const next = new URLSearchParams(old);
        for (const [key, value] of Object.entries(values)) {
          if (value) next.set(key, value);
          else next.delete(key);
        }
        return next;
      },
      { replace },
    );
  }

  // Search a moment after typing stops.
  useEffect(() => {
    if (text === q) return;
    const timer = setTimeout(() => change({ q: text, page: null }, true), 300);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const setup = useLoad(async () => {
    const [cas, templates] = await Promise.all([api.get<CA[]>("/cas"), api.get<Template[]>("/templates")]);
    return { cas, templates };
  });
  const rows = useLoad(
    () =>
      api.get<Certificate[]>(
        // One more than a page, to know whether there is a next one.
        `/certificates${query({ q, status, ca_id: ca, kind: "issued", limit: PAGE + 1, offset: page * PAGE })}`,
      ),
    [q, status, ca, page],
  );
  const caName = (id: string) => setup.data?.cas.find((c) => c.id === id)?.name ?? "";
  const filtered = Boolean(q || status || ca);

  return (
    <Page
      title="Certificates"
      actions={
        canIssue && (
          <Button look="primary" onClick={() => setIssuing(true)} disabled={!setup.data}>
            <LuPlus aria-hidden /> Issue certificate
          </Button>
        )
      }
    >
      <div className="filters">
        <input
          type="search"
          aria-label="Search by name, subject or serial number"
          placeholder="Search by name, subject or serial number"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <select aria-label="Status" value={status} onChange={(e) => change({ status: e.target.value, page: null })}>
          <option value="">Any status</option>
          <option value="valid">Valid</option>
          <option value="expiring">Expires soon</option>
          <option value="expired">Expired</option>
          <option value="revoked">Revoked</option>
        </select>
        <select aria-label="Authority" value={ca} onChange={(e) => change({ ca: e.target.value, page: null })}>
          <option value="">Any authority</option>
          {setup.data?.cas.filter((c) => c.parent_id).map((c) => (
            <option key={c.id} value={c.id}>{c.name}</option>
          ))}
        </select>
      </div>
      <Loaded of={rows}>
        {(all) =>
          all.length === 0 ? (
            <Empty title={filtered ? "No certificates match" : "No certificates yet"}>
              {filtered ? "Try another search or filter." : "Certificates show up here however they were issued."}
            </Empty>
          ) : (
            <>
              <div className="table">
                <table>
                  <thead>
                    <tr><th>Name</th><th>Status</th><th>Expires</th><th>Authority</th><th>Key</th></tr>
                  </thead>
                  <tbody>
                    {all.slice(0, PAGE).map((c) => (
                      <tr key={c.id}>
                        <td>
                          <button className="link" onClick={() => change({ id: c.id })}>{titleOf(c)}</button>
                          {c.names.length > 1 && <span className="muted"> +{c.names.length - 1}</span>}
                        </td>
                        <td><StatusBadge status={statusOf(c)} /></td>
                        <td title={dateTime(c.not_after)}>{date(c.not_after)}</td>
                        <td>{caName(c.ca_id)}</td>
                        <td className="muted">{c.algorithm}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {(page > 0 || all.length > PAGE) && (
                <div className="pager">
                  <Button disabled={page === 0} onClick={() => change({ page: page > 1 ? String(page - 1) : null })}>
                    Newer
                  </Button>
                  <Button disabled={all.length <= PAGE} onClick={() => change({ page: String(page + 1) })}>
                    Older
                  </Button>
                </div>
              )}
            </>
          )
        }
      </Loaded>
      {open && (
        <Detail
          key={open}
          id={open}
          caName={caName}
          templates={setup.data?.templates ?? []}
          onClose={() => change({ id: null })}
          onChange={rows.reload}
        />
      )}
      {issuing && setup.data && (
        <Issue {...setup.data} onClose={() => setIssuing(false)} onIssued={rows.reload} />
      )}
    </Page>
  );
}

const REASONS = [
  { value: "unspecified", label: "No particular reason" },
  { value: "key_compromise", label: "The private key may have leaked" },
  { value: "superseded", label: "Replaced by a newer certificate" },
  { value: "cessation_of_operation", label: "No longer in use" },
  { value: "affiliation_changed", label: "The owner changed" },
  { value: "privilege_withdrawn", label: "No longer allowed" },
];

function Detail(props: {
  id: string;
  caName: (id: string) => string;
  templates: Template[];
  onClose: () => void;
  onChange: () => void;
}) {
  const state = useLoad(() => api.get<Certificate>(`/certificates/${props.id}`), [props.id]);
  const [revoking, setRevoking] = useState(false);
  const [reason, setReason] = useState("unspecified");
  const canRevoke = useCan("issuer");

  async function revoke() {
    await api.post(`/certificates/${props.id}/revoke`, { reason });
    setRevoking(false);
    await state.reload();
    props.onChange();
  }

  return (
    <Dialog title="Certificate" onClose={props.onClose} wide>
      <Loaded of={state}>
        {(c) => {
          const status: Status = statusOf(c);
          const template = props.templates.find((t) => t.id === c.template_id);
          const reasonLabel = REASONS.find((r) => r.value === c.revocation_reason)?.label;
          return (
            <>
              <Facts
                rows={[
                  ["Status", <StatusBadge status={status} />],
                  ...(c.revoked_at
                    ? ([["Revoked", `${dateTime(c.revoked_at)} · ${reasonLabel ?? c.revocation_reason}`]] as [string, string][])
                    : []),
                  ["Names", c.names.join(", ") || "None"],
                  ["Subject", c.subject || "Empty"],
                  ["Valid from", dateTime(c.not_before)],
                  ["Expires", `${dateTime(c.not_after)} (${relative(c.not_after)})`],
                  ["Authority", props.caName(c.ca_id)],
                  ["Template", template ? `${template.name}, version ${c.template_version}` : "None"],
                  ["Key", c.algorithm],
                  ["Serial number", <code>{colons(c.serial)}</code>],
                ]}
              />
              {!revoking && <pre>{c.certificate_pem}</pre>}
              <div className="form-actions">
                <CopyButton value={c.certificate_pem} label="Copy PEM" />
                <Button className="small" onClick={() => download(`${fileName(titleOf(c))}.pem`, c.certificate_pem)}>
                  <LuDownload aria-hidden /> Download
                </Button>
                {canRevoke && status !== "revoked" && status !== "expired" && !revoking && (
                  <Button className="small" look="danger" onClick={() => setRevoking(true)}>Revoke</Button>
                )}
              </div>
              {revoking && (
                <Form submit="Revoke for good" look="danger" onSubmit={revoke} onCancel={() => setRevoking(false)}>
                  <Alert kind="warning">
                    Clients that check for revocation will stop trusting this certificate. This can't be undone.
                  </Alert>
                  <Select label="Reason" value={reason} onChange={setReason} options={REASONS} />
                </Form>
              )}
            </>
          );
        }}
      </Loaded>
    </Dialog>
  );
}

function Issue(props: { cas: CA[]; templates: Template[]; onClose: () => void; onIssued: () => void }) {
  const cas = props.cas.filter((c) => c.parent_id && c.key_is_here && !c.revoked_at);
  const [ca, setCa] = useState(cas[0]?.id ?? "");
  const [templateId, setTemplateId] = useState(props.templates[0]?.id ?? "");
  const [csr, setCsr] = useState("");
  const [days, setDays] = useState("");
  const [done, setDone] = useState<Certificate | null>(null);
  const template = props.templates.find((t) => t.id === templateId);

  if (done) {
    const name = fileName(titleOf(done));
    const full = done.certificate_pem + (done.chain_pem ?? "");
    return (
      <Dialog title="Certificate issued" onClose={props.onClose} wide>
        <Alert kind="success">{done.names.join(", ") || done.subject}, valid until {date(done.not_after)}</Alert>
        <p>Install the certificate together with its chain, next to the private key you made the request with.</p>
        <pre>{full}</pre>
        <div className="form-actions">
          <CopyButton value={full} label="Copy with chain" />
          <Button className="small" onClick={() => download(`${name}.pem`, done.certificate_pem)}>Certificate only</Button>
          <Button className="small" look="primary" onClick={() => download(`${name}-fullchain.pem`, full)}>
            <LuDownload aria-hidden /> Download with chain
          </Button>
        </div>
      </Dialog>
    );
  }
  if (!cas.length || !props.templates.length) {
    return (
      <Dialog title="Issue certificate" onClose={props.onClose}>
        <p>This needs an issuing authority and a template first. An administrator can create them.</p>
      </Dialog>
    );
  }
  return (
    <Dialog title="Issue certificate" onClose={props.onClose} wide>
      <Form
        submit="Issue certificate"
        onCancel={props.onClose}
        onSubmit={async () => {
          setDone(
            await api.post<Certificate>("/certificates", {
              ca_id: ca, template_id: templateId, csr, days: days ? Number(days) : null,
            }),
          );
          props.onIssued();
        }}
      >
        <div className="row">
          <Select label="Authority" value={ca} onChange={setCa} options={cas.map((c) => ({ value: c.id, label: c.name }))} />
          <Select
            label="Template"
            value={templateId}
            onChange={setTemplateId}
            options={props.templates.map((t) => ({ value: t.id, label: t.name }))}
          />
          <Text
            label="Days valid"
            type="number"
            value={days}
            onChange={setDays}
            placeholder={String(template?.spec.default_days ?? "")}
            hint={template && `At most ${template.spec.max_days}`}
          />
        </div>
        <PemInput
          label="Certificate request (CSR)"
          value={csr}
          onChange={setCsr}
          placeholder="-----BEGIN CERTIFICATE REQUEST-----"
        />
        <details>
          <summary>How do I make a request?</summary>
          <pre>{`openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \\
  -keyout www.key -out www.csr -subj /CN=www.example.com \\
  -addext subjectAltName=DNS:www.example.com`}</pre>
          <p className="muted small">Keep www.key private. Mjolnir never needs it.</p>
        </details>
      </Form>
    </Dialog>
  );
}
