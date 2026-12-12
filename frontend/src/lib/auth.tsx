import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { apiRequest, refreshTokens, setSessionExpiredHandler, tokens } from "./api";
import type { TokenPair } from "./api";
import type { Me } from "./types";

export interface LoginInput {
  organization: string;
  email: string;
  password: string;
  totp_code?: string;
}

interface AuthState {
  user: Me | null;
  initializing: boolean;
  login: (input: LoginInput) => Promise<void>;
  logout: () => Promise<void>;
  reload: () => Promise<void>;
  can: (permission: string) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<Me | null>(null);
  const [initializing, setInitializing] = useState(true);

  const reload = useCallback(async () => {
    setUser(await apiRequest<Me>("/auth/me"));
  }, []);

  useEffect(() => {
    setSessionExpiredHandler(() => setUser(null));
    // Restore the session after a page reload using the stored refresh token.
    (async () => {
      try {
        if (tokens.hasRefresh() && (await refreshTokens())) await reload();
      } catch {
        tokens.clear();
      } finally {
        setInitializing(false);
      }
    })();
    return () => setSessionExpiredHandler(null);
  }, [reload]);

  const login = useCallback(
    async (input: LoginInput) => {
      const pair = await apiRequest<TokenPair>("/auth/login", {
        method: "POST",
        body: input,
        auth: false,
      });
      tokens.set(pair);
      await reload();
    },
    [reload],
  );

  const logout = useCallback(async () => {
    try {
      await apiRequest<void>("/auth/logout", { method: "POST" });
    } finally {
      tokens.clear();
      setUser(null);
    }
  }, []);

  const value = useMemo<AuthState>(
    () => ({
      user,
      initializing,
      login,
      logout,
      reload,
      can: (permission) => user?.permissions.includes(permission) ?? false,
    }),
    [user, initializing, login, logout, reload],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
