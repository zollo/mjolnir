import { Link } from "react-router-dom";
import { api } from "../api";
import { date, relative, titleOf } from "../lib";
import { useCan } from "../session";
import type { CA, Certificate, Summary, Template } from "../types";
import { Empty, Loaded, Page, useLoad } from "../ui";

export default function Dashboard() {
  const admin = useCan("admin");
  const state = useLoad(async () => {
    const [summary, expiring, cas, templates] = await Promise.all([
      api.get<Summary>("/summary"),
      api.get<Certificate[]>("/certificates?status=expiring&kind=issued&limit=200"),
      api.get<CA[]>("/cas"),
      api.get<Template[]>("/templates"),
    ]);
    expiring.sort((a, b) => a.not_after.localeCompare(b.not_after));
    return { summary, expiring: expiring.slice(0, 8), cas, templates };
  });

  return (
    <Page title="Overview">
      <Loaded of={state}>
        {({ summary, expiring, cas, templates }) => {
          const canIssue = cas.some((ca) => ca.parent_id && ca.key_is_here && !ca.revoked_at);
          return (
            <div className="stack">
              <div className="stats">
                <Stat to="/certificates?status=valid" value={summary.valid} label="Valid certificates" />
                <Stat to="/certificates?status=expiring" value={summary.expiring} label="Expire within 30 days" />
                <Stat to="/certificates?status=expired" value={summary.expired} label="Expired" />
                <Stat to="/certificates?status=revoked" value={summary.revoked} label="Revoked" />
                <Stat to="/authorities" value={summary.cas} label="Authorities in service" />
              </div>
              {(!canIssue || templates.length === 0) && (
                <section className="panel">
                  <header>
                    <h2>Get started</h2>
                  </header>
                  {admin ? (
                    <ol>
                      <li>
                        <Link to="/authorities">Create a root authority</Link>, then an issuing authority below it
                        {canIssue && " ✓"}
                      </li>
                      <li>
                        <Link to="/templates">Create a template</Link> that says which names may get a certificate
                        {templates.length > 0 && " ✓"}
                      </li>
                      <li>
                        <Link to="/certificates">Issue a certificate</Link>, or let servers fetch their own with{" "}
                        <Link to="/acme">ACME</Link>
                      </li>
                    </ol>
                  ) : (
                    <p className="muted">An administrator still has to set up an authority and a template.</p>
                  )}
                </section>
              )}
              <section>
                <h2 style={{ marginBottom: 10 }}>Expiring next</h2>
                {expiring.length === 0 ? (
                  <Empty title="Nothing expires in the next 30 days" />
                ) : (
                  <div className="table">
                    <table>
                      <tbody>
                        {expiring.map((c) => (
                          <tr key={c.id}>
                            <td>
                              <Link to={`/certificates?id=${c.id}`}>{titleOf(c)}</Link>
                            </td>
                            <td className="end">
                              {relative(c.not_after)} <span className="muted">· {date(c.not_after)}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>
          );
        }}
      </Loaded>
    </Page>
  );
}

function Stat(props: { to: string; value: number; label: string }) {
  return (
    <Link className="stat" to={props.to}>
      <b>{props.value.toLocaleString()}</b>
      <span className="muted">{props.label}</span>
    </Link>
  );
}
