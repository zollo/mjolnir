import { Fragment, useState } from "react";
import { LuShieldCheck } from "react-icons/lu";
import { api } from "../api";
import { dateTime } from "../lib";
import type { AuditCheck, AuditEvent } from "../types";
import { Alert, Button, Loaded, message, Page, useLoad } from "../ui";

const PAGE = 100;

/** "user:joe@example.com:<id>" without the id. */
function who(actor: string): string {
  const parts = actor.split(":");
  return parts.length > 2 ? `${parts.slice(1, -1).join(":")}${parts[0] === "user" ? "" : ` (${parts[0]})`}` : actor;
}

export default function Audit() {
  // Events are numbered from 1 without gaps, so the newest page starts at (total - PAGE).
  const [end, setEnd] = useState<number | null>(null);
  const [check, setCheck] = useState<AuditCheck | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const state = useLoad(async () => {
    const total = (await api.get<{ last: number }>("/audit/last")).last;
    const last = end ?? total;
    const after = Math.max(0, last - PAGE);
    const limit = Math.max(1, last - after);
    const events = await api.get<AuditEvent[]>(`/audit?after=${after}&limit=${limit}`);
    return { events: events.reverse(), total, last, after };
  }, [end]);

  return (
    <Page
      title="Audit log"
      intro="Everything that changed, and who did it. Entries can't be edited without it showing."
      actions={
        <Button
          onClick={async () => {
            try {
              setCheck(await api.get<AuditCheck>("/audit/verify"));
              setError(null);
            } catch (e) {
              setError(message(e));
            }
          }}
        >
          <LuShieldCheck aria-hidden /> Check integrity
        </Button>
      }
    >
      <div className="stack">
        {error && <Alert>{error}</Alert>}
        {check &&
          (check.intact ? (
            <Alert kind="success">
              All {check.events.toLocaleString()} entries are intact. To prove that later, keep this fingerprint
              somewhere else: <code>{check.head}</code>
            </Alert>
          ) : (
            <Alert>The log was tampered with. Entry {check.broken_at} is the first that doesn't fit.</Alert>
          ))}
        <Loaded of={state}>
          {({ events, total, last, after }) => (
            <div>
              <div className="table">
                <table>
                  <thead><tr><th>#</th><th>When</th><th>Who</th><th>What</th><th /></tr></thead>
                  <tbody>
                    {events.map((e) => (
                      <Fragment key={e.seq}>
                        <tr>
                          <td className="muted">{e.seq}</td>
                          <td style={{ whiteSpace: "nowrap" }}>{dateTime(e.at)}</td>
                          <td>{who(e.actor)}</td>
                          <td><code>{e.action}</code></td>
                          <td className="end">
                            <Button
                              className="small" aria-expanded={open === e.seq}
                              onClick={() => setOpen(open === e.seq ? null : e.seq)}
                            >
                              Details
                            </Button>
                          </td>
                        </tr>
                        {open === e.seq && (
                          <tr><td colSpan={5}><pre>{JSON.stringify({ target: e.target, ...e.details }, null, 2)}</pre></td></tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              </div>
              {total > PAGE && (
                <div className="pager">
                  <Button disabled={last >= total} onClick={() => setEnd(last + PAGE >= total ? null : last + PAGE)}>Newer</Button>
                  <Button disabled={after === 0} onClick={() => setEnd(after)}>Older</Button>
                </div>
              )}
            </div>
          )}
        </Loaded>
      </div>
    </Page>
  );
}
