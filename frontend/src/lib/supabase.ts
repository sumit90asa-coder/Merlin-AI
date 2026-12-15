import { createClient, type SupabaseClient } from "@supabase/supabase-js";

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined;
const publishableKey = (
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
  import.meta.env.VITE_SUPABASE_ANON_KEY
) as string | undefined;

export const isSupabaseEnabled = Boolean(url && publishableKey);

export const supabase: SupabaseClient | null =
  isSupabaseEnabled && url && publishableKey ? createClient(url, publishableKey) : null;

export interface AnalystSession {
  mode: "supabase" | "local" | "guest";
  label: string;
  email: string | null;
  accessToken: string | null;
}

interface LocalAccount {
  name: string;
  email: string;
  salt: string;
  hash: string;
}

// shortcut: offline auth stores salted SHA-256 hashes in localStorage when Supabase env vars are unset; configure VITE_SUPABASE_URL/VITE_SUPABASE_PUBLISHABLE_KEY for production auth.
const LOCAL_ACCOUNTS_KEY = "merlin_ai_local_accounts";
const LOCAL_SESSION_KEY = "merlin_ai_local_session";
const GUEST_DEMO_KEY = "merlin_ai_guest_demo";

export function isGuestModeActive(): boolean {
  try {
    return localStorage.getItem(GUEST_DEMO_KEY) === "1";
  } catch {
    return false;
  }
}

export function enterGuestMode(): void {
  try {
    localStorage.setItem(GUEST_DEMO_KEY, "1");
  } catch {
    // Ignore storage failures
  }
}

export function exitGuestMode(): void {
  try {
    localStorage.removeItem(GUEST_DEMO_KEY);
  } catch {
    // Ignore storage failures
  }
}

export function subscribeAuthChanges(onChange: (session: AnalystSession) => void): () => void {
  if (!supabase) return () => {};
  const { data } = supabase.auth.onAuthStateChange((_event, session) => {
    if (session?.access_token) {
      exitGuestMode();
      const email = session.user?.email || null;
      const fullName = (session.user?.user_metadata?.full_name as string | undefined) || "";
      onChange({
        mode: "supabase",
        label: fullName || email || "Authenticated Analyst",
        email,
        accessToken: session.access_token,
      });
      return;
    }
    onChange({ mode: "guest", label: "Guest", email: null, accessToken: null });
  });
  return () => data.subscription.unsubscribe();
}

async function sha256Hex(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function readLocalAccounts(): LocalAccount[] {
  try {
    const raw = localStorage.getItem(LOCAL_ACCOUNTS_KEY);
    return raw ? (JSON.parse(raw) as LocalAccount[]) : [];
  } catch {
    return [];
  }
}

export async function getAnalystSession(): Promise<AnalystSession> {
  if (supabase) {
    try {
      const { data } = await supabase.auth.getSession();
      if (data.session?.access_token) {
        const email = data.session.user?.email || null;
        const fullName = (data.session.user?.user_metadata?.full_name as string | undefined) || "";
        return {
          mode: "supabase",
          label: fullName || email || "Authenticated Analyst",
          email,
          accessToken: data.session.access_token,
        };
      }
      return { mode: "guest", label: "Guest", email: null, accessToken: null };
    } catch {
      return { mode: "guest", label: "Guest", email: null, accessToken: null };
    }
  }

  try {
    const raw = localStorage.getItem(LOCAL_SESSION_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as { name?: string; email: string };
      return {
        mode: "local",
        label: parsed.name || parsed.email,
        email: parsed.email,
        accessToken: null,
      };
    }
  } catch {
    // Ignore corrupted local session
  }
  return { mode: "guest", label: "Guest", email: null, accessToken: null };
}

export async function signInAnalyst(email: string, password: string): Promise<string | null> {
  const normalized = email.trim().toLowerCase();
  if (!normalized || !password) return "Please enter both email and password.";

  if (supabase) {
    const { error } = await supabase.auth.signInWithPassword({ email: normalized, password });
    if (!error) exitGuestMode();
    return error ? error.message : null;
  }

  const acct = readLocalAccounts().find((a) => a.email === normalized);
  if (!acct) return "No local account found for this email. Create an account first.";
  const candidate = await sha256Hex(`${acct.salt}:${password}`);
  if (candidate !== acct.hash) return "Incorrect password. Please try again.";
  exitGuestMode();
  localStorage.setItem(LOCAL_SESSION_KEY, JSON.stringify({ name: acct.name, email: acct.email }));
  return null;
}

export async function signUpAnalyst(
  email: string,
  password: string,
  fullName = ""
): Promise<string | null> {
  const normalized = email.trim().toLowerCase();
  const cleanName = fullName.trim();
  if (!normalized || !normalized.includes("@")) return "Please enter a valid email address.";
  if (password.length < 6) return "Password must be at least 6 characters.";

  if (supabase) {
    const { data, error } = await supabase.auth.signUp({
      email: normalized,
      password,
      options: cleanName ? { data: { full_name: cleanName } } : undefined,
    });
    if (!error && data.session?.access_token) exitGuestMode();
    return error ? error.message : null;
  }

  const accounts = readLocalAccounts();
  if (accounts.some((a) => a.email === normalized)) {
    return "An account with this email already exists. Please sign in.";
  }
  const saltBytes = new Uint8Array(12);
  crypto.getRandomValues(saltBytes);
  const salt = Array.from(saltBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const hash = await sha256Hex(`${salt}:${password}`);
  const displayName = cleanName || normalized.split("@")[0];
  accounts.push({ name: displayName, email: normalized, salt, hash });
  localStorage.setItem(LOCAL_ACCOUNTS_KEY, JSON.stringify(accounts));
  localStorage.setItem(LOCAL_SESSION_KEY, JSON.stringify({ name: displayName, email: normalized }));
  return null;
}

export async function signOutAnalyst(): Promise<void> {
  if (supabase) {
    await supabase.auth.signOut();
  }
  exitGuestMode();
  localStorage.removeItem(LOCAL_SESSION_KEY);
}
