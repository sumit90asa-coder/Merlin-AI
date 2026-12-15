import { useEffect, useState } from "react";
import { AuthPage } from "./components/AuthPage";
import { HeroSection } from "./components/HeroSection";
import { ThemeToggle } from "./components/ThemeToggle";
import { UserDashboard, type DashboardSection } from "./components/UserDashboard";
import { VoiceIntelWorkspace } from "./components/VoiceIntelWorkspace";
import {
  analyzeEmlFile,
  analyzeRawText,
  deleteInvestigation,
  fetchHealth,
  fetchHistory,
  fetchInvestigation,
} from "./lib/api";
import {
  enterGuestMode,
  getAnalystSession,
  isGuestModeActive,
  signOutAnalyst,
  subscribeAuthChanges,
  type AnalystSession,
} from "./lib/supabase";
import type { AnalysisReport, HistoryItem } from "./types";

type PageView = "landing" | "dashboard" | "voice" | "login" | "register";

function parseHash(): { view: PageView; dashSection?: DashboardSection } {
  const hash = window.location.hash.replace(/^#\/?/, "").toLowerCase();
  if (hash === "dashboard") return { view: "dashboard", dashSection: "dashboard" };
  if (hash === "scanner" || hash === "upload-eml" || hash === "paste-email") {
    return { view: "dashboard", dashSection: "scanner" };
  }
  if (hash === "history") return { view: "dashboard", dashSection: "dashboard" };
  if (hash === "settings") return { view: "dashboard", dashSection: "settings" };
  if (hash === "audio" || hash === "voice" || hash === "voice-forensics") return { view: "voice" };
  if (hash === "login") return { view: "login" };
  if (hash === "register") return { view: "register" };
  return { view: "landing" };
}

export default function App() {
  const initialHash = parseHash();
  const [view, setView] = useState<PageView>(initialHash.view);
  const [dashSection, setDashSection] = useState<DashboardSection>(initialHash.dashSection || "dashboard");
  const [authReady, setAuthReady] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [pendingSection, setPendingSection] = useState<DashboardSection>("dashboard");

  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [vtConfigured, setVtConfigured] = useState(false);
  const [supabaseConfigured, setSupabaseConfigured] = useState(false);
  const [guestMode, setGuestMode] = useState<boolean>(() => isGuestModeActive());
  const [session, setSession] = useState<AnalystSession>({
    mode: "guest",
    label: "Guest",
    email: null,
    accessToken: null,
  });

  const isSignedIn = session.mode !== "guest";
  const hasWorkspaceAccess = isSignedIn || guestMode;

  const navigate = (next: PageView, opts?: { section?: DashboardSection; scrollTarget?: string; reason?: string | null }) => {
    setError(null);
    if (next === "dashboard" && !hasWorkspaceAccess) {
      setPendingSection(opts?.section || "dashboard");
      setAuthNotice(
        opts?.reason ||
        "Please sign in, create an account, or continue in Guest Mode to scan emails."
      );
      setView("login");
      window.history.pushState(null, "", "#/login");
      window.scrollTo({ top: 0, behavior: "smooth" });
      return;
    }

    if (next === "dashboard" && opts?.section) {
      setDashSection(opts.section);
    }
    if (next !== "login" && next !== "register") {
      setAuthNotice(null);
    }
    setView(next);
    const nextHash =
      next === "landing"
        ? "#/"
        : next === "dashboard"
          ? `#/${opts?.section || dashSection || "dashboard"}`
          : `#/${next}`;
    if (window.location.hash !== nextHash) {
      window.history.pushState(null, "", nextHash);
    }
    setTimeout(() => {
      if (opts?.scrollTarget) {
        document.getElementById(opts.scrollTarget)?.scrollIntoView({ behavior: "smooth", block: "start" });
      } else {
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    }, 50);
  };

  const refreshMeta = async () => {
    try {
      const [h, hist] = await Promise.all([fetchHealth(), fetchHistory()]);
      setVtConfigured(h.vt_configured);
      setSupabaseConfigured(h.supabase_configured);
      setHistory(hist);
    } catch {
      setError("Backend API unreachable. Ensure the FastAPI server is running.");
    }
  };

  useEffect(() => {
    let mounted = true;
    refreshMeta();
    getAnalystSession().then((s) => {
      if (!mounted) return;
      setSession(s);
      setAuthReady(true);
      const guestActive = isGuestModeActive();
      if (s.mode === "guest" && !guestActive && parseHash().view === "dashboard") {
        setPendingSection(parseHash().dashSection || "dashboard");
        setAuthNotice("Please sign in, create an account, or continue in Guest Mode to scan emails.");
        setView("login");
        window.history.replaceState(null, "", "#/login");
      }
    });

    const unsubAuth = subscribeAuthChanges((nextSession) => {
      if (!mounted) return;
      setSession(nextSession);
      if (nextSession.mode !== "guest") setGuestMode(false);
    });

    const onHashChange = () => {
      const parsed = parseHash();
      getAnalystSession().then((s) => {
        setSession(s);
        if (parsed.view === "dashboard" && s.mode === "guest" && !isGuestModeActive()) {
          setPendingSection(parsed.dashSection || "dashboard");
          setAuthNotice("Please sign in, create an account, or continue in Guest Mode to scan emails.");
          setView("login");
          return;
        }
        if (parsed.dashSection) setDashSection(parsed.dashSection);
        setView(parsed.view);
      });
    };
    window.addEventListener("hashchange", onHashChange);
    return () => {
      mounted = false;
      unsubAuth();
      window.removeEventListener("hashchange", onHashChange);
    };
  }, []);

  const requireAuth = (): boolean => {
    if (hasWorkspaceAccess) return true;
    setAuthNotice("Please sign in, create an account, or continue in Guest Mode to scan emails.");
    setView("login");
    window.history.pushState(null, "", "#/login");
    return false;
  };

  const handleAnalyzeFile = async (file: File) => {
    if (!requireAuth()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeEmlFile(file);
      setReport(res);
      setHistory(await fetchHistory());
      setTimeout(() => {
        document.getElementById("results")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 80);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze .eml file");
    } finally {
      setLoading(false);
    }
  };

  const handleAnalyzeRaw = async (rawText: string) => {
    if (!requireAuth()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeRawText(rawText);
      setReport(res);
      setHistory(await fetchHistory());
      setTimeout(() => {
        document.getElementById("results")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 80);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze pasted email");
    } finally {
      setLoading(false);
    }
  };

  const handleLoadHistory = async (id: string) => {
    if (!requireAuth()) return;
    setLoading(true);
    setError(null);
    try {
      setReport(await fetchInvestigation(id));
      setTimeout(() => {
        document.getElementById("results")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 80);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load investigation");
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteHistory = async (id: string) => {
    if (!requireAuth()) return;
    setDeletingId(id);
    setError(null);
    try {
      await deleteInvestigation(id);
      setHistory((prev) => prev.filter((item) => item.id !== id));
      setReport((prev) => (prev?.investigation_id === id ? null : prev));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete investigation");
    } finally {
      setDeletingId(null);
    }
  };

  const handleAuthSuccess = async () => {
    const nextSession = await getAnalystSession();
    setSession(nextSession);
    setAuthNotice(null);
    await refreshMeta();
    if (nextSession.mode !== "guest") {
      setGuestMode(false);
      setDashSection(pendingSection);
      setView("dashboard");
      window.history.pushState(null, "", `#/${pendingSection}`);
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const handleContinueGuest = async () => {
    enterGuestMode();
    setGuestMode(true);
    setAuthNotice(null);
    await refreshMeta();
    setDashSection(pendingSection);
    setView("dashboard");
    window.history.pushState(null, "", `#/${pendingSection}`);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleSignOut = async () => {
    await signOutAnalyst();
    const nextSession = await getAnalystSession();
    setGuestMode(false);
    setSession(nextSession);
    setReport(null);
    setView("landing");
    window.history.pushState(null, "", "#/");
    await refreshMeta();
  };

  // Logged-in or Guest Demo dashboard uses its own full-bleed dark-sidebar + light-workspace console layout
  if (authReady && view === "dashboard" && hasWorkspaceAccess) {
    return (
      <UserDashboard
        key={dashSection}
        session={session}
        history={history}
        report={report}
        loading={loading}
        deletingId={deletingId}
        error={error}
        vtConfigured={vtConfigured}
        supabaseConfigured={supabaseConfigured}
        initialSection={dashSection}
        onAnalyzeFile={handleAnalyzeFile}
        onAnalyzeRaw={handleAnalyzeRaw}
        onLoadHistory={handleLoadHistory}
        onDeleteHistory={handleDeleteHistory}
        onBackHome={() => navigate("landing")}
        onSignOut={handleSignOut}
      />
    );
  }

  const handleOpenAudio = () => {
    if (hasWorkspaceAccess) {
      navigate("dashboard", { section: "audio" });
    } else {
      navigate("voice");
    }
  };

  return (
    <div id="top" className="min-h-screen flex flex-col bg-[#0a0a0a] text-neutral-100">
      <header className="sticky top-0 z-30 border-b border-neutral-900 bg-[#0a0a0a]/90 backdrop-blur-md">
        <div className="mx-auto max-w-7xl px-6 h-16 flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => navigate("landing")}
            className="flex items-center gap-2.5 cursor-pointer"
          >
            <svg className="w-6 h-6 text-white" viewBox="0 0 28 28" fill="none">
              <path d="M14 2L25 8.5V19.5L14 26L3 19.5V8.5L14 2Z" stroke="currentColor" strokeWidth="1.8" />
              <path d="M14 7L20 10.5V17.5L14 21L8 17.5V10.5L14 7Z" fill="currentColor" />
            </svg>
            <div className="leading-none text-left">
              <div className="text-[15px] font-bold tracking-tight text-white">merlin-ai</div>
              <div className="text-[0.7rem] text-neutral-500 text-right tracking-wide">security.</div>
            </div>
          </button>

          <nav className="hidden md:flex items-center gap-7 text-[0.95rem] text-neutral-400">
            <button
              type="button"
              onClick={() => navigate("landing")}
              className={`hover:text-white transition cursor-pointer ${view === "landing" ? "text-white font-medium" : ""}`}
            >
              Home
            </button>
            <button
              type="button"
              onClick={() => navigate("landing", { scrollTarget: "capabilities" })}
              className="hover:text-white transition cursor-pointer"
            >
              Capabilities
            </button>
            <button
              type="button"
              onClick={() => navigate("dashboard", { section: "scanner" })}
              className="hover:text-white transition cursor-pointer"
            >
              Scanner
            </button>
            <button
              type="button"
              onClick={handleOpenAudio}
              className={`hover:text-white transition cursor-pointer ${view === "voice" ? "text-white font-medium" : ""}`}
            >
              Audio Check
            </button>
          </nav>

          <div className="flex items-center gap-2">
            <ThemeToggle />
            {hasWorkspaceAccess ? (
              <>
                <button
                  type="button"
                  onClick={() => navigate("dashboard", { section: "dashboard" })}
                  className="rounded-[4px] border border-neutral-700 bg-[#111111] px-3.5 py-2 text-xs font-medium text-white hover:border-white transition cursor-pointer"
                >
                  Dashboard
                </button>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="rounded-[4px] px-3 py-2 text-xs text-neutral-400 hover:text-white transition cursor-pointer"
                >
                  {isSignedIn ? "Sign Out" : "Exit Guest"}
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => navigate("login")}
                  className="px-3 py-2 text-xs font-medium text-neutral-300 hover:text-white transition cursor-pointer"
                >
                  Login
                </button>
                <button
                  type="button"
                  onClick={() => navigate("register")}
                  className="hidden sm:inline-flex rounded-[4px] border border-neutral-700 px-3.5 py-2 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
                >
                  Register
                </button>
                <button
                  type="button"
                  onClick={() => navigate("dashboard", { section: "scanner" })}
                  className="rounded-[4px] bg-white px-4 py-2 text-xs font-semibold text-black hover:bg-neutral-200 transition cursor-pointer"
                >
                  Scan Email
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      <div className="flex-1">
        {view === "landing" && (
          <HeroSection
            isSignedIn={hasWorkspaceAccess}
            onOpenScanner={() => navigate("dashboard", { section: "scanner" })}
            onOpenVoice={handleOpenAudio}
            onOpenRegister={() => navigate("register")}
            onOpenLogin={() => navigate("login")}
          />
        )}

        {view === "voice" && <VoiceIntelWorkspace />}

        {(view === "login" || view === "register") && (
          <AuthPage
            initialMode={view}
            reasonMessage={authNotice}
            onModeChange={(nextMode) => navigate(nextMode)}
            onSuccess={handleAuthSuccess}
            onContinueGuest={handleContinueGuest}
            onBackHome={() => navigate("landing")}
          />
        )}
      </div>

      <footer className="border-t border-neutral-900 bg-[#0a0a0a]">
        <div className="mx-auto max-w-7xl px-6 py-5 flex flex-wrap items-center justify-between gap-3 text-[0.8125rem] text-neutral-500">
          <span>Merlin-AI Security &bull; Trust headers, not hype.</span>
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-300">
              Core: Active
            </span>
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-400">
              VT: {vtConfigured ? "Active" : "Inactive"}
            </span>
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-400">
              DB: {supabaseConfigured ? "Supabase" : "Local Memory"}
            </span>
            <span className="rounded-[4px] border border-neutral-800 bg-[#111111] px-2.5 py-1 text-neutral-400">
              Auth: {session.mode === "supabase" ? "Supabase" : session.mode === "local" ? "Local Account" : guestMode ? "Guest Demo" : "Sign In Required"}
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
