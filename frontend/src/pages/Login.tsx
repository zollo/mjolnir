import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { safePath } from "../lib";
import { Alert, Form, Text } from "../ui";

const ERRORS: Record<string, string> = {
  expired: "That sign-in took too long or was started in another window. Please try again.",
  denied: "Your identity provider didn't sign you in.",
  unavailable: "Single sign-on isn't set up for that organization. Check the name.",
  provider: "There is a problem with the identity provider. An administrator can find details in the server log.",
  "no-role": "You are signed in, but nobody has given you access to Mjolnir yet. Ask an administrator.",
  disabled: "Your access to Mjolnir has been turned off. Ask an administrator.",
};

const REMEMBER = "mjolnir-organization";
function remembered(): string {
  try {
    return localStorage.getItem(REMEMBER) ?? "";
  } catch {
    return "";
  }
}

export default function Login({ onSignedIn }: { onSignedIn: () => Promise<void> }) {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [slug, setSlug] = useState(params.get("org") ?? remembered());
  const [key, setKey] = useState("");
  const next = safePath(params.get("next"));
  const error = params.get("error");

  useEffect(() => {
    document.title = "Sign in · Mjolnir";
  }, []);

  async function sso() {
    try {
      localStorage.setItem(REMEMBER, slug);
    } catch {
      // Private windows may refuse; it is only a convenience.
    }
    window.location.assign(
      `/api/auth/login/${encodeURIComponent(slug.trim().toLowerCase())}?next=${encodeURIComponent(next)}`,
    );
    await new Promise(() => {}); // keep the button busy until the page is gone
  }

  async function withKey() {
    await api.post("/auth/key", { key });
    navigate(next, { replace: true });
    await onSignedIn();
  }

  return (
    <div className="login">
      <div>
        <picture>
          <source srcSet="/mjolnir-horizontal-dark.svg" media="(prefers-color-scheme: dark)" />
          <img src="/mjolnir-horizontal-light.svg" alt="Mjolnir" />
        </picture>
        {error && <Alert>{ERRORS[error] ?? "Signing in didn't work. Please try again."}</Alert>}
        <Form submit="Continue with single sign-on" onSubmit={sso}>
          <Text label="Organization" value={slug} onChange={setSlug} required placeholder="my-company" />
        </Form>
        <div className="or">or</div>
        <Form submit="Sign in with an API key" onSubmit={withKey}>
          <Text label="API key" type="password" value={key} onChange={setKey} required placeholder="mjolnir_…" />
        </Form>
      </div>
    </div>
  );
}
