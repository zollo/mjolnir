import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { Alert, Dialog, Form, Text } from "../ui";
import { SignInCard } from "./Login";

const HINT = "At least 12 characters. A few random words work well.";

function NewPassword(props: { value: string; again: string; onChange: (value: string, again: string) => void }) {
  return (
    <>
      <Text
        label="New password" type="password" value={props.value} required autoComplete="new-password" hint={HINT}
        onChange={(v) => props.onChange(v, props.again)}
      />
      <Text
        label="New password again" type="password" value={props.again} required autoComplete="new-password"
        onChange={(v) => props.onChange(props.value, v)}
      />
    </>
  );
}

function same(password: string, again: string) {
  if (password !== again) throw new Error("The two passwords are not the same");
}

/** Where a one-time link leads. The token is after the "#", which never reaches a server log. */
export function SetPassword({ onSignedIn }: { onSignedIn: () => Promise<void> }) {
  const navigate = useNavigate();
  const [token] = useState(() => window.location.hash.slice(1));
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");

  useEffect(() => {
    document.title = "Choose a password · Mjolnir";
    // Take the token out of the address bar and the browser history.
    window.history.replaceState(window.history.state, "", window.location.pathname);
  }, []);

  return (
    <SignInCard>
      <h2>Choose your password</h2>
      {token ? (
        <Form
          submit="Save and sign in"
          onSubmit={async () => {
            same(password, again);
            await api.post("/auth/set-password", { token, password });
            navigate("/", { replace: true });
            await onSignedIn();
          }}
        >
          <NewPassword value={password} again={again} onChange={(p, a) => { setPassword(p); setAgain(a); }} />
        </Form>
      ) : (
        <Alert>This link is incomplete. Open it again from the message you received.</Alert>
      )}
    </SignInCard>
  );
}

export function ChangePassword({ onClose }: { onClose: () => void }) {
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [done, setDone] = useState(false);
  return (
    <Dialog title="Change password" onClose={onClose}>
      {done ? (
        <Alert kind="success">Your password is changed. Your other browsers have been signed out.</Alert>
      ) : (
        <Form
          submit="Change password"
          onCancel={onClose}
          onSubmit={async () => {
            same(password, again);
            await api.post("/auth/change-password", { current, new: password });
            setDone(true);
          }}
        >
          <Text label="Current password" type="password" value={current} onChange={setCurrent} required autoComplete="current-password" />
          <NewPassword value={password} again={again} onChange={(p, a) => { setPassword(p); setAgain(a); }} />
        </Form>
      )}
    </Dialog>
  );
}
