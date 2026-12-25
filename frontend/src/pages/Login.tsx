import { useEffect, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { safePath } from "../lib";
import { Alert, Button, Form, Text } from "../ui";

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

type Way = "password" | "sso" | "key";

export default function Login({ onSignedIn }: { onSignedIn: () => Promise<void> }) {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const error = params.get("error");
  // Errors in the address come from single sign-on, so stay there.
  const [way, setWay] = useState<Way>(error ? "sso" : "password");
  const [organization, setOrganization] = useState(params.get("org") ?? remembered());
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const next = safePath(params.get("next"));

  useEffect(() => {
    document.title = "Sign in · Mjolnir";
  }, []);

  function remember() {
    try {
      localStorage.setItem(REMEMBER, organization.trim());
    } catch {
      // Private windows may refuse; it is only a convenience.
    }
  }

  async function signedIn() {
    navigate(next, { replace: true });
    await onSignedIn();
  }

  async function submit() {
    if (way === "key") {
      await api.post("/auth/key", { key });
      return signedIn();
    }
    remember();
    if (way === "password") {
      await api.post("/auth/password", { organization, email, password });
      return signedIn();
    }
    const slug = encodeURIComponent(organization.trim().toLowerCase());
    window.location.assign(`/api/auth/login/${slug}?next=${encodeURIComponent(next)}`);
    await new Promise(() => {}); // keep the button busy until the page is gone
  }

  const others: { way: Way; label: string }[] = [
    { way: "password", label: "Use email and password" },
    { way: "sso", label: "Use single sign-on" },
    { way: "key", label: "Use an API key" },
  ];
  return (
    <SignInCard>
      {error && way === "sso" && (
        <Alert>{ERRORS[error] ?? "Signing in didn't work. Please try again."}</Alert>
      )}
      <Form key={way} submit={way === "sso" ? "Continue with single sign-on" : "Sign in"} onSubmit={submit}>
        {way === "key" ? (
          <Text label="API key" type="password" value={key} onChange={setKey} required placeholder="mjolnir_…" />
        ) : (
          <Text
            label="Organization" value={organization} onChange={setOrganization} required
            autoComplete="organization" placeholder="my-company"
          />
        )}
        {way === "password" && (
          <>
            <Text label="Email" type="email" value={email} onChange={setEmail} required autoComplete="username" />
            <Text
              label="Password" type="password" value={password} onChange={setPassword} required
              autoComplete="current-password" hint="Forgot it? An administrator can give you a new link."
            />
          </>
        )}
      </Form>
      <div className="or">or</div>
      <div className="ways">
        {others.filter((o) => o.way !== way).map((o) => (
          <Button key={o.way} onClick={() => setWay(o.way)}>{o.label}</Button>
        ))}
      </div>
    </SignInCard>
  );
}

export function SignInCard({ children }: { children: ReactNode }) {
  return (
    <div className="login">
      <div>
        <picture>
          <source srcSet="/mjolnir-horizontal-dark.svg" media="(prefers-color-scheme: dark)" />
          <img src="/mjolnir-horizontal-light.svg" alt="Mjolnir" />
        </picture>
        {children}
      </div>
    </div>
  );
}
