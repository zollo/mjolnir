// The building blocks every page uses.
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type FormEvent,
  type ReactNode,
} from "react";
import { LuCheck, LuCopy, LuX } from "react-icons/lu";
import type { Status } from "./lib";
import { ROLES, type Role } from "./types";

export function message(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong";
}

/** Loads data for a page; `reload` fetches it again without blanking the page. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const latest = useRef(0);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(load, deps);
  const reload = useCallback(async () => {
    const id = ++latest.current;
    try {
      const result = await run();
      // A slower, older answer must not replace a newer one.
      if (id === latest.current) {
        setData(result);
        setError(null);
      }
    } catch (e) {
      if (id === latest.current) setError(message(e));
    }
  }, [run]);
  useEffect(() => {
    void reload();
    return () => {
      latest.current++;
    };
  }, [reload]);
  return { data, error, reload };
}

export function Page(props: { title: string; intro?: string; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    document.title = `${props.title} · Mjolnir`;
  }, [props.title]);
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{props.title}</h1>
          {props.intro && <p className="muted">{props.intro}</p>}
        </div>
        {props.actions && <div className="actions">{props.actions}</div>}
      </header>
      {props.children}
    </>
  );
}

/** Shows loading and errors until there is data. */
export function Loaded<T>(props: {
  of: { data: T | null; error: string | null };
  children: (data: T) => ReactNode;
}) {
  const { data, error } = props.of;
  return (
    <>
      {error && <Alert>{error}</Alert>}
      {data === null ? !error && <p className="muted loading">Loading…</p> : props.children(data)}
    </>
  );
}

export function Alert(props: { children: ReactNode; kind?: "danger" | "warning" | "success" }) {
  const kind = props.kind ?? "danger";
  return (
    <div className={`alert ${kind}`} role={kind === "danger" ? "alert" : "status"}>
      {props.children}
    </div>
  );
}

export function Empty(props: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <strong>{props.title}</strong>
      {props.children && <p className="muted">{props.children}</p>}
    </div>
  );
}

const STATUS: Record<Status, string> = {
  valid: "Valid",
  expiring: "Expires soon",
  expired: "Expired",
  revoked: "Revoked",
};

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`badge ${status}`}>{STATUS[status]}</span>;
}

export function Button(
  props: ButtonHTMLAttributes<HTMLButtonElement> & { look?: "primary" | "danger" | "plain" },
) {
  const { look, className, type, ...rest } = props;
  return <button type={type ?? "button"} className={`btn ${look ?? ""} ${className ?? ""}`} {...rest} />;
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setDone(true);
      setTimeout(() => setDone(false), 1500);
    } catch {
      window.prompt("Copy this:", value); // no clipboard access without https
    }
  }
  return (
    <Button className="small" onClick={copy} aria-label={`${label}: ${value.slice(0, 40)}`}>
      {done ? <LuCheck /> : <LuCopy />} {done ? "Copied" : label}
    </Button>
  );
}

export function Secret(props: { label: string; value: string }) {
  return (
    <div className="secret">
      <span className="muted">{props.label}</span>
      <code>{props.value}</code>
      <CopyButton value={props.value} />
    </div>
  );
}

export function Dialog(props: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const title = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={title}
      className={props.wide ? "wide" : ""}
      onCancel={(e) => {
        e.preventDefault();
        props.onClose();
      }}
    >
      <header>
        <h2 id={title}>{props.title}</h2>
        <Button look="plain" onClick={props.onClose} aria-label="Close">
          <LuX />
        </Button>
      </header>
      <div className="dialog-body">{props.children}</div>
    </dialog>
  );
}

/** A form that shows its own error and can't be sent twice. */
export function Form(props: {
  submit: string;
  onSubmit: () => Promise<unknown>;
  children: ReactNode;
  look?: "primary" | "danger";
  onCancel?: () => void;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function send(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await props.onSubmit();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={send}>
      {props.children}
      {error && <Alert>{error}</Alert>}
      <div className="form-actions">
        {props.onCancel && <Button onClick={props.onCancel}>Cancel</Button>}
        <Button type="submit" look={props.look ?? "primary"} disabled={busy}>
          {busy ? "Working…" : props.submit}
        </Button>
      </div>
    </form>
  );
}

export function Field(props: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span>{props.label}</span>
      {props.children}
      {props.hint && <small className="muted">{props.hint}</small>}
    </label>
  );
}

export function Text(props: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: ReactNode;
  required?: boolean;
  type?: string;
  placeholder?: string;
  maxLength?: number;
  pattern?: string;
  autoComplete?: string;
}) {
  const { label, hint, onChange, ...input } = props;
  return (
    <Field label={label} hint={hint}>
      <input autoComplete="off" {...input} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

export function Area(props: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: ReactNode;
  placeholder?: string;
  rows?: number;
  required?: boolean;
}) {
  const { label, hint, onChange, ...input } = props;
  return (
    <Field label={label} hint={hint}>
      <textarea spellCheck={false} rows={3} {...input} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

export function Select<T extends string>(props: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: { value: T; label: string }[];
  hint?: ReactNode;
  required?: boolean;
}) {
  return (
    <Field label={props.label} hint={props.hint}>
      <select
        value={props.value}
        required={props.required}
        onChange={(e) => props.onChange(e.target.value as T)}
      >
        {props.options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </Field>
  );
}

export function Check(props: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  hint?: string;
}) {
  return (
    <label className="check">
      <input
        type="checkbox"
        checked={props.checked}
        onChange={(e) => props.onChange(e.target.checked)}
      />
      <span>
        {props.label}
        {props.hint && <small className="muted">{props.hint}</small>}
      </span>
    </label>
  );
}

/** Tick any number of options. */
export function Choices<T extends string>(props: {
  label: string;
  options: { value: T; label: string; hint?: string }[];
  value: T[];
  onChange: (value: T[]) => void;
}) {
  return (
    <fieldset className="choices">
      <legend>{props.label}</legend>
      {props.options.map((o) => (
        <Check
          key={o.value}
          label={o.label}
          hint={o.hint}
          checked={props.value.includes(o.value)}
          onChange={(on) =>
            props.onChange(on ? [...props.value, o.value] : props.value.filter((v) => v !== o.value))
          }
        />
      ))}
    </fieldset>
  );
}

export function RoleChoices(props: { value: Role[]; onChange: (value: Role[]) => void; label?: string }) {
  return <Choices label={props.label ?? "Roles"} options={ROLES} {...props} />;
}

/** Paste a PEM file, or pick it from disk. */
export function PemInput(props: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: ReactNode;
  placeholder?: string;
}) {
  return (
    <>
      <Area {...props} rows={7} required />
      <input
        type="file"
        aria-label={`${props.label}: choose a file`}
        accept=".pem,.crt,.cer,.csr,.crl,.txt"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          if (file) props.onChange(await file.text());
        }}
      />
    </>
  );
}

export function Facts(props: { rows: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {props.rows.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
