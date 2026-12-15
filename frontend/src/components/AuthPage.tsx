import { useState, type FormEvent } from "react";
import { isSupabaseEnabled, signInAnalyst, signUpAnalyst } from "../lib/supabase";

interface Props {
  initialMode: "login" | "register";
  reasonMessage?: string | null;
  onModeChange: (mode: "login" | "register") => void;
  onSuccess: () => void;
  onContinueGuest?: () => void;
  onBackHome: () => void;
}

export function AuthPage({ initialMode, reasonMessage, onModeChange, onSuccess, onContinueGuest, onBackHome }: Props) {
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isRegister = initialMode === "register";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (isRegister && password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const errMsg = isRegister
        ? await signUpAnalyst(email, password, fullName)
        : await signInAnalyst(email, password);
      if (errMsg) {
        setError(errMsg);
        return;
      }
      if (isRegister && isSupabaseEnabled) {
        setNotice("Account created! If email confirmation is enabled, verify your inbox before signing in.");
      }
      onSuccess();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="mx-auto max-w-5xl px-6 py-14 md:py-20">
      <div className="grid grid-cols-1 lg:grid-cols-12 rounded-md border border-neutral-800 bg-[#111111] overflow-hidden">
        {/* Left editorial panel */}
        <div className="hidden lg:flex lg:col-span-5 flex-col justify-between border-r border-neutral-800 bg-[#0d0d0d] p-8 hero-glow">
          <div className="space-y-4">
            <div className="font-mono text-xs uppercase tracking-[0.18em] text-neutral-500">
              Merlin-AI Analyst Access
            </div>
            <h2 className="text-3xl font-extrabold leading-tight tracking-tight text-white">
              Every scan,
              <span className="block text-outline mt-1">yours to keep.</span>
            </h2>
            <p className="text-xs leading-relaxed text-neutral-400">
              Sign in to track your forensic investigations, revisit verdicts, and delete uploaded
              emails whenever you choose.
            </p>
          </div>

          <div className="space-y-3 border-t border-neutral-800 pt-6 text-xs text-neutral-400">
            <div className="flex items-start gap-2.5">
              <span className="font-mono text-white">01</span>
              <span>Private investigation history &amp; one-click deletion.</span>
            </div>
            <div className="flex items-start gap-2.5">
              <span className="font-mono text-white">02</span>
              <span>Explainable DistilBERT + header forensics on every scan.</span>
            </div>
            <div className="flex items-start gap-2.5">
              <span className="font-mono text-white">03</span>
              <span>Zero-click static analysis — built for private email inspection.</span>
            </div>
          </div>
        </div>

        {/* Right form panel */}
        <div className="lg:col-span-7 p-7 sm:p-10 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex rounded-[4px] border border-neutral-800 bg-[#0a0a0a] p-0.5 text-xs">
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setNotice(null);
                  onModeChange("login");
                }}
                className={`rounded-[3px] px-4 py-1.5 transition cursor-pointer ${!isRegister
                  ? "bg-white text-black font-semibold"
                  : "text-neutral-400 hover:text-white"
                  }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setNotice(null);
                  onModeChange("register");
                }}
                className={`rounded-[3px] px-4 py-1.5 transition cursor-pointer ${isRegister
                  ? "bg-white text-black font-semibold"
                  : "text-neutral-400 hover:text-white"
                  }`}
              >
                Register
              </button>
            </div>
            <button
              type="button"
              onClick={onBackHome}
              className="text-xs text-neutral-400 hover:text-white cursor-pointer"
            >
              &larr; Back to Home
            </button>
          </div>

          <div className="space-y-1">
            <h1 className="text-2xl font-bold tracking-tight text-white">
              {isRegister ? "Create Analyst Account" : "Welcome Back"}
            </h1>
            <p className="text-xs text-neutral-400">
              {isRegister
                ? "Register to open the workspace and manage your email scans."
                : "Sign in to access your email scanner and past investigations."}
            </p>
          </div>

          {reasonMessage && (
            <div className="rounded-[4px] border border-amber-500/40 bg-amber-950/30 px-3.5 py-2.5 text-xs text-amber-200">
              {reasonMessage}
            </div>
          )}

          {error && (
            <div className="rounded-[4px] border border-rose-500/40 bg-rose-950/30 px-3.5 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}
          {notice && (
            <div className="rounded-[4px] border border-emerald-500/40 bg-emerald-950/30 px-3.5 py-2.5 text-xs text-emerald-200">
              {notice}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {isRegister && (
              <div className="space-y-1.5">
                <label className="block text-[0.8125rem] font-medium uppercase tracking-wider text-neutral-400">
                  Full Name
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Aryan Sharma"
                  autoComplete="name"
                  className="w-full rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3.5 py-2.5 text-sm text-white placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </div>
            )}

            <div className="space-y-1.5">
              <label className="block text-[0.8125rem] font-medium uppercase tracking-wider text-neutral-400">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@company.com"
                autoComplete="email"
                className="w-full rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3.5 py-2.5 text-sm text-white placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-[0.8125rem] font-medium uppercase tracking-wider text-neutral-400">
                Password
              </label>
              <input
                type="password"
                required
                minLength={6}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 6 characters"
                autoComplete={isRegister ? "new-password" : "current-password"}
                className="w-full rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3.5 py-2.5 text-sm text-white placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
              />
            </div>

            {isRegister && (
              <div className="space-y-1.5">
                <label className="block text-[0.8125rem] font-medium uppercase tracking-wider text-neutral-400">
                  Confirm Password
                </label>
                <input
                  type="password"
                  required
                  minLength={6}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  autoComplete="new-password"
                  className="w-full rounded-[4px] border border-neutral-800 bg-[#0a0a0a] px-3.5 py-2.5 text-sm text-white placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-[4px] bg-white px-5 py-3 text-xs font-semibold text-black hover:bg-neutral-200 disabled:opacity-50 transition cursor-pointer"
            >
              {submitting
                ? "Please wait..."
                : isRegister
                  ? "Create Account & Open Scanner →"
                  : "Sign In →"}
            </button>
          </form>

          <p className="text-center text-xs text-neutral-500">
            {isRegister ? "Already have an account? " : "New to Merlin-AI? "}
            <button
              type="button"
              onClick={() => onModeChange(isRegister ? "login" : "register")}
              className="text-white hover:underline underline-offset-4 cursor-pointer"
            >
              {isRegister ? "Sign in" : "Create an account"}
            </button>
          </p>

          {onContinueGuest && (
            <div className="pt-3 border-t border-neutral-800/80 text-center">
              <button
                type="button"
                onClick={onContinueGuest}
                className="w-full rounded-[4px] border border-neutral-700 bg-[#0a0a0a] px-4 py-2.5 text-xs font-medium text-neutral-300 hover:border-white hover:text-white transition cursor-pointer"
              >
                Continue in Guest Mode (Demo) &rarr;
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
