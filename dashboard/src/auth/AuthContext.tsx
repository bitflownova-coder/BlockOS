// Session handling (docs/10 section 2): JWT kept in sessionStorage; 30 min lifetime; warn 2 min before expiry.
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, setToken, setUnauthorizedHandler, type Schemas } from "../api/client";
import type { Role } from "../domain/permissions";

type User = Schemas["UserOut"] & { role: Role };

interface Session {
  token: string;
  expiresAt: string;
  user: User;
}

interface AuthValue {
  session: Session | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  expiringSoon: boolean;
}

const STORAGE_KEY = "blockos.session";
const AuthContext = createContext<AuthValue | null>(null);

function loadSession(): Session | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const session = JSON.parse(raw) as Session;
    if (new Date(session.expiresAt).getTime() <= Date.now()) return null;
    setToken(session.token);
    return session;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(loadSession);
  const [now, setNow] = useState(() => Date.now());

  const logout = useCallback(() => {
    if (session) void api("/auth/logout", { method: "POST" }).catch(() => undefined);
    setToken(null);
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      /* storage unavailable: session is memory-only */
    }
    setSession(null);
  }, [session]);

  const login = useCallback(async (username: string, password: string) => {
    const result = await api<Schemas["LoginOut"]>("/auth/login", {
      method: "POST",
      body: { username, password },
    });
    const next: Session = {
      token: result.accessToken,
      expiresAt: result.expiresAt,
      user: result.user as User,
    };
    setToken(next.token);
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      /* storage unavailable */
    }
    setSession(next);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setToken(null);
      setSession(null);
    });
    const timer = setInterval(() => setNow(Date.now()), 15_000);
    return () => clearInterval(timer);
  }, []);

  const expiringSoon = !!session && new Date(session.expiresAt).getTime() - now < 2 * 60_000;
  const value = useMemo(
    () => ({ session, login, logout, expiringSoon }),
    [session, login, logout, expiringSoon],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth outside AuthProvider");
  return value;
}
