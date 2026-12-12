import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { Navigate } from "react-router";
import { Button, ErrorState, Field, inputClass } from "../components/ui";
import { ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";

const DEFAULT_ORG = import.meta.env.VITE_DEFAULT_ORGANIZATION ?? "";
const LAST_ORG_KEY = "sentinel.last_organization";

export function LoginPage() {
  const { user, login } = useAuth();
  const [organization, setOrganization] = useState(() => localStorage.getItem(LAST_ORG_KEY) ?? DEFAULT_ORG);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needsMfa, setNeedsMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login({
        organization: organization.trim().toLowerCase(),
        email: email.trim(),
        password,
        totp_code: needsMfa ? totp : undefined,
      });
      // The organization slug is not secret; remembering it saves typing next time.
      localStorage.setItem(LAST_ORG_KEY, organization.trim().toLowerCase());
    } catch (err) {
      if (err instanceof ApiError && err.code === "mfa_required") {
        setNeedsMfa(true);
      } else if (err instanceof ApiError && err.code === "validation_error") {
        setError("Please check the organization, email and password fields.");
      } else {
        setError(err instanceof Error ? err.message : "Sign-in failed");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-full items-center justify-center bg-slate-950 p-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-2 text-center">
          <ShieldCheck className="h-10 w-10 text-sky-400" aria-hidden />
          <h1 className="text-2xl font-semibold text-slate-100">Gyangmi Sentinel</h1>
          <p className="text-sm text-slate-400">Security monitoring platform</p>
        </div>
        <form onSubmit={onSubmit} className="space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-6">
          {!needsMfa ? (
            <>
              <Field label="Organization">
                <input className={inputClass} value={organization} onChange={(e) => setOrganization(e.target.value)} placeholder="e.g. gyangmi-lab" autoComplete="organization" required />
              </Field>
              <Field label="Email">
                <input className={inputClass} type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
              </Field>
              <Field label="Password">
                <input className={inputClass} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
              </Field>
            </>
          ) : (
            <Field label="Authentication code" hint="Enter the 6-digit code from your authenticator app.">
              <input
                className={`${inputClass} text-center font-mono tracking-[0.5em]`}
                value={totp}
                onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                required
                pattern="\d{6}"
              />
            </Field>
          )}
          {error && <ErrorState message={error} />}
          <Button type="submit" loading={submitting} className="w-full">
            {needsMfa ? "Verify" : "Sign in"}
          </Button>
          {needsMfa && (
            <button type="button" className="w-full text-center text-xs text-slate-400 hover:text-slate-200" onClick={() => { setNeedsMfa(false); setTotp(""); }}>
              Back
            </button>
          )}
        </form>
        <p className="mt-6 text-center text-xs text-slate-600">
          Authorized use only. Activity is logged and audited.
        </p>
      </div>
    </div>
  );
}
