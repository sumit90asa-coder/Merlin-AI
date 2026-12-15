import { createClient, type SupabaseClient } from "@supabase/supabase-js";

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined;
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined;

export const isSupabaseEnabled = Boolean(url && anonKey);

export const supabase: SupabaseClient | null =
  isSupabaseEnabled && url && anonKey ? createClient(url, anonKey) : null;

export interface AnalystSession {
  mode: "supabase" | "guest";
  label: string;
  accessToken: string | null;
}

export async function getAnalystSession(): Promise<AnalystSession> {
  if (!supabase) {
    return { mode: "guest", label: "Offline / Guest Analyst", accessToken: null };
  }
  try {
    const { data } = await supabase.auth.getSession();
    if (data.session?.access_token) {
      return {
        mode: "supabase",
        label: data.session.user?.email || "Authenticated Analyst",
        accessToken: data.session.access_token,
      };
    }
    return { mode: "guest", label: "Supabase Guest Mode", accessToken: null };
  } catch {
    return { mode: "guest", label: "Offline / Guest Analyst", accessToken: null };
  }
}

export async function signInAnalyst(email: string, password: string): Promise<string | null> {
  if (!supabase) return "Supabase is not configured in frontend/.env.";
  const { error } = await supabase.auth.signInWithPassword({ email, password });
  return error ? error.message : null;
}

export async function signUpAnalyst(email: string, password: string): Promise<string | null> {
  if (!supabase) return "Supabase is not configured in frontend/.env.";
  const { error } = await supabase.auth.signUp({ email, password });
  return error ? error.message : null;
}

export async function signOutAnalyst(): Promise<void> {
  if (supabase) await supabase.auth.signOut();
}
