import { useState } from "react";
import type { FormEvent } from "react";
import { Badge, Button, ErrorState, Field, PageHeader, inputClass } from "../components/ui";
import { QrCode } from "../components/QrCode";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage } from "../lib/format";

interface MfaSetup {
  secret: string;
  provisioning_uri: string;
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-5">
      <h2 className="mb-4 font-semibold text-slate-100">{title}</h2>
      {children}
    </section>
  );
}

function PasswordCard() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setDone(false);
    if (next !== confirm) {
      setError("New passwords do not match");
      return;
    }
    setBusy(true);
    try {
      await apiRequest("/auth/password", {
        method: "POST",
        body: { current_password: current, new_password: next },
      });
      setDone(true);
      setCurrent("");
      setNext("");
      setConfirm("");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Change password">
      <form onSubmit={submit} className="space-y-3">
        <Field label="Current password">
          <input className={inputClass} type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Field label="New password" hint="At least 12 characters with upper-case, lower-case, digit and symbol.">
          <input className={inputClass} type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Field label="Confirm new password">
          <input className={inputClass} type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />
        </Field>
        {error && <ErrorState message={error} />}
        {done && <p className="text-sm text-emerald-400">Password changed. Your other sessions were signed out.</p>}
        <Button type="submit" loading={busy}>Update password</Button>
      </form>
    </Card>
  );
}

function MfaCard() {
  const { user, reload } = useAuth();
  const [setup, setSetup] = useState<MfaSetup | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(action: () => Promise<void>) {
    setError(null);
    setBusy(true);
    try {
      await action();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  const start = () => run(async () => setSetup(await apiRequest<MfaSetup>("/auth/mfa/setup", { method: "POST" })));
  const enable = (e: FormEvent) => {
    e.preventDefault();
    return run(async () => {
      await apiRequest("/auth/mfa/enable", { method: "POST", body: { code } });
      setSetup(null);
      setCode("");
      await reload();
    });
  };
  const disable = (e: FormEvent) => {
    e.preventDefault();
    return run(async () => {
      await apiRequest("/auth/mfa/disable", { method: "POST", body: { password, code } });
      setPassword("");
      setCode("");
      await reload();
    });
  };

  return (
    <Card title="Multi-factor authentication">
      <div className="mb-4 flex items-center gap-2 text-sm text-slate-300">
        Status: {user?.mfa_enabled ? <Badge tone="green">Enabled</Badge> : <Badge tone="amber">Not enabled</Badge>}
      </div>
      {!user?.mfa_enabled && !setup && (
        <Button onClick={() => void start()} loading={busy}>Set up authenticator app</Button>
      )}
      {!user?.mfa_enabled && setup && (
        <form onSubmit={enable} className="space-y-3">
          <p className="text-sm text-slate-400">
            Scan this QR code with your authenticator app (Google Authenticator, Microsoft
            Authenticator, 1Password…), then enter the 6-digit code. Do not share or screenshot it.
          </p>
          <QrCode value={setup.provisioning_uri} label="MFA setup QR code" />
          <p className="text-xs text-slate-500">Can't scan? Enter this setup key manually:</p>
          <div className="rounded-md bg-slate-950 p-3 font-mono text-sm break-all text-sky-300" data-testid="mfa-secret">{setup.secret}</div>
          <details className="text-xs text-slate-500">
            <summary className="cursor-pointer">Show otpauth URI</summary>
            <code className="mt-1 block break-all">{setup.provisioning_uri}</code>
          </details>
          <Field label="Code from app">
            <input className={inputClass} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" required pattern="\d{6}" />
          </Field>
          <Button type="submit" loading={busy}>Enable MFA</Button>
        </form>
      )}
      {user?.mfa_enabled && (
        <form onSubmit={disable} className="space-y-3">
          <p className="text-sm text-slate-400">To disable MFA, confirm your password and a current code.</p>
          <Field label="Password">
            <input className={inputClass} type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </Field>
          <Field label="Code from app">
            <input className={inputClass} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" required pattern="\d{6}" />
          </Field>
          <Button type="submit" variant="danger" loading={busy}>Disable MFA</Button>
        </form>
      )}
      {error && <div className="mt-3"><ErrorState message={error} /></div>}
    </Card>
  );
}

export function SettingsPage() {
  return (
    <div className="max-w-3xl">
      <PageHeader title="System Settings" description="Your account security. Organization settings arrive in later phases." />
      <div className="grid gap-6">
        <MfaCard />
        <PasswordCard />
      </div>
    </div>
  );
}
