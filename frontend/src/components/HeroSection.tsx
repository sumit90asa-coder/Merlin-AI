function MailRadarArtwork() {
  return (
    <svg
      viewBox="0 0 540 440"
      className="w-full max-w-[520px] h-auto select-none"
      role="img"
      aria-label="Abstract radar reticle scanning an email envelope"
    >
      <defs>
        <linearGradient id="envFill" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#1b1b1b" />
          <stop offset="100%" stopColor="#0c0c0c" />
        </linearGradient>
        <linearGradient id="scanBeam" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0" />
          <stop offset="22%" stopColor="#ffffff" stopOpacity="0.85" />
          <stop offset="78%" stopColor="#ffffff" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
        <radialGradient id="coreHalo" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.1" />
          <stop offset="65%" stopColor="#ffffff" stopOpacity="0.02" />
          <stop offset="100%" stopColor="#000000" stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* Soft ambient core halo */}
      <circle cx="270" cy="220" r="205" fill="url(#coreHalo)" />

      {/* Concentric forensic radar rings */}
      <circle cx="270" cy="220" r="190" fill="none" stroke="#1f1f1f" strokeWidth="1" />
      <circle cx="270" cy="220" r="142" fill="none" stroke="#262626" strokeWidth="1" strokeDasharray="4 6" />
      <circle cx="270" cy="220" r="96" fill="none" stroke="#2d2d2d" strokeWidth="1" />

      {/* Subtle crosshair axes */}
      <line x1="270" y1="22" x2="270" y2="418" stroke="#1c1c1c" strokeWidth="1" />
      <line x1="56" y1="220" x2="484" y2="220" stroke="#1c1c1c" strokeWidth="1" />

      {/* Corner reticle brackets around envelope */}
      <g stroke="#d4d4d4" strokeWidth="1.6" fill="none" opacity="0.75">
        <path d="M126 144 V122 H148" />
        <path d="M392 122 H414 V144" />
        <path d="M126 296 V318 H148" />
        <path d="M392 318 H414 V296" />
      </g>

      {/* Minimal geometric email envelope */}
      <g>
        <rect
          x="148"
          y="144"
          width="244"
          height="152"
          rx="10"
          fill="url(#envFill)"
          stroke="#525252"
          strokeWidth="1.5"
        />
        <path
          d="M152 150 L270 232 L388 150"
          fill="none"
          stroke="#e5e5e5"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
        <line x1="154" y1="290" x2="232" y2="210" stroke="#303030" strokeWidth="1.2" />
        <line x1="386" y1="290" x2="308" y2="210" stroke="#303030" strokeWidth="1.2" />

        {/* Subtle signal bars inside bottom of envelope */}
        <rect x="176" y="256" width="82" height="5" rx="2.5" fill="#2e2e2e" />
        <rect x="176" y="268" width="136" height="5" rx="2.5" fill="#262626" />
        <circle cx="364" cy="262" r="7" fill="#0a0a0a" stroke="#e5e5e5" strokeWidth="1.4" />
        <circle cx="364" cy="262" r="2.2" fill="#e5e5e5" />
      </g>

      {/* Horizontal forensic scan line */}
      <rect x="108" y="198" width="324" height="2" fill="url(#scanBeam)" />
      <rect x="148" y="199" width="244" height="28" fill="#ffffff" opacity="0.035" />

      {/* Floating forensic signal callout chips */}
      <g fontFamily="JetBrains Mono, monospace" fontSize="10" fontWeight="500">
        {/* Top left */}
        <rect x="44" y="96" width="102" height="28" rx="4" fill="#111111" stroke="#333333" />
        <circle cx="58" cy="110" r="3" fill="#fb7185" />
        <text x="68" y="114" fill="#e5e5e5">SPF: FAIL</text>

        {/* Top right */}
        <rect x="372" y="74" width="128" height="28" rx="4" fill="#111111" stroke="#333333" />
        <circle cx="386" cy="88" r="3" fill="#f59e0b" />
        <text x="396" y="92" fill="#e5e5e5">HREF MISMATCH</text>

        {/* Bottom left */}
        <rect x="38" y="316" width="118" height="28" rx="4" fill="#111111" stroke="#333333" />
        <circle cx="52" cy="330" r="3" fill="#34d399" />
        <text x="62" y="334" fill="#e5e5e5">ZERO-CLICK</text>

        {/* Bottom right */}
        <rect x="368" y="330" width="126" height="28" rx="4" fill="#111111" stroke="#333333" />
        <circle cx="382" cy="344" r="3" fill="#ffffff" />
        <text x="392" y="348" fill="#e5e5e5">DISTILBERT AI</text>
      </g>
    </svg>
  );
}

const WORKFLOW = [
  {
    step: "01",
    title: "Bring Any Suspicious Mail",
    desc: "Upload a raw .eml archive or paste headers and message text directly in our isolated scanner workspace.",
  },
  {
    step: "02",
    title: "Dissect Every Layer",
    desc: "Cross-check SPF/DKIM/DMARC alignment, decode spoofed links, hash attachments, and score wording with DistilBERT.",
  },
  {
    step: "03",
    title: "Act On Proof, Not Panic",
    desc: "Read a plain-English verdict, inspect a zero-click mail preview, export a PDF dossier, or delete scans anytime.",
  },
];

const CAPABILITIES = [
  {
    index: "01",
    title: "DistilBERT Threat Brain",
    detail: "Local 4-class transformer detection fused with structural PyTorch attributions.",
  },
  {
    index: "02",
    title: "SMTP Header X-Ray",
    detail: "SPF, DKIM, DMARC alignment, display-name spoofing, and full Received hop timelines.",
  },
  {
    index: "03",
    title: "Zero-Click Mail Preview",
    detail: "Read suspicious messages safely in plain text with scripts and remote images blocked.",
  },
  {
    index: "04",
    title: "History & One-Click Delete",
    detail: "Reopen past scans anytime, export a clean PDF report, or delete uploaded mail permanently.",
  },
];

interface Props {
  onOpenScanner: () => void;
  onOpenVoice: () => void;
  onOpenRegister: () => void;
  onOpenLogin: () => void;
  isSignedIn: boolean;
}

export function HeroSection({ onOpenScanner, onOpenVoice, onOpenRegister, onOpenLogin, isSignedIn }: Props) {
  return (
    <div className="bg-[#0a0a0a]">
      {/* Primary Hero */}
      <section className="relative overflow-hidden border-b border-neutral-900 hero-glow">
        <div className="mx-auto max-w-7xl px-6 py-16 md:py-24 grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          <div className="lg:col-span-6 space-y-6">
            <div className="inline-flex items-center gap-2 rounded-[4px] border border-neutral-800 bg-[#111111] px-3 py-1 font-mono text-xs uppercase tracking-[0.18em] text-neutral-300">
              <span className="h-1.5 w-1.5 rounded-full bg-white" />
              AI-Powered &bull; Email Threat Forensics
            </div>

            <h1 className="text-[2.6rem] sm:text-5xl xl:text-[4rem] font-extrabold leading-[1.04] tracking-[-0.03em]">
              <span className="block text-white">Don&rsquo;t Trust</span>
              <span className="block text-white">The Sender.</span>
              <span className="block text-outline mt-1">Verify The Truth.</span>
            </h1>

            <p className="max-w-lg text-sm sm:text-[15px] leading-relaxed text-neutral-400">
              Phishers forge logos, weaponize urgency, and hide traps behind clean display names.
              Merlin-AI exposes spoofed headers, deceptive links, and scam psychology locally—before
              a single click costs you everything.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                type="button"
                onClick={onOpenScanner}
                className="inline-flex items-center gap-2 rounded-[4px] bg-white px-6 py-3 text-xs font-semibold text-black hover:bg-neutral-200 transition cursor-pointer"
              >
                Open Email Scanner <span aria-hidden="true">&rarr;</span>
              </button>
              <button
                type="button"
                onClick={onOpenVoice}
                className="rounded-[4px] border border-neutral-700 bg-transparent px-6 py-3 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
              >
                Voice Deepfake Check
              </button>
              {isSignedIn ? (
                <button
                  type="button"
                  onClick={onOpenScanner}
                  className="rounded-[4px] border border-neutral-700 bg-transparent px-6 py-3 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
                >
                  View Saved Scans
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onOpenRegister}
                  className="rounded-[4px] border border-neutral-700 bg-transparent px-6 py-3 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
                >
                  Create Free Account
                </button>
              )}
            </div>
          </div>

          <div className="lg:col-span-6 flex justify-center lg:justify-end">
            <MailRadarArtwork />
          </div>
        </div>
      </section>

      {/* Catchy Tagline Band */}
      <section className="border-b border-neutral-900 bg-[#0d0d0d]">
        <div className="mx-auto max-w-7xl px-6 py-4 flex flex-wrap items-center justify-between gap-4 font-mono text-[0.8125rem] uppercase tracking-[0.18em] text-neutral-400">
          <span>Trust headers, not hype.</span>
          <span className="hidden sm:inline text-neutral-700">/</span>
          <span>Zero clicks. Zero leaks.</span>
          <span className="hidden sm:inline text-neutral-700">/</span>
          <span>Read the threat before it reads you.</span>
        </div>
      </section>

      {/* How It Works */}
      <section className="border-b border-neutral-900">
        <div className="mx-auto max-w-7xl px-6 py-16 space-y-10">
          <div className="max-w-xl space-y-2">
            <div className="font-mono text-[0.8125rem] uppercase tracking-[0.18em] text-neutral-500">
              How Merlin-AI Works
            </div>
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
              From suspicious mail to clear proof in seconds.
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            {WORKFLOW.map((item) => (
              <div
                key={item.step}
                className="rounded-md border border-neutral-800 bg-[#111111] p-6 space-y-3"
              >
                <div className="font-mono text-xs text-neutral-500">{item.step}</div>
                <h3 className="text-base font-semibold text-white tracking-tight">{item.title}</h3>
                <p className="text-xs leading-relaxed text-neutral-400">{item.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Capabilities */}
      <section id="capabilities" className="border-b border-neutral-900 bg-[#0d0d0d]">
        <div className="mx-auto max-w-7xl px-6 py-16 space-y-8">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="space-y-2">
              <div className="font-mono text-[0.8125rem] uppercase tracking-[0.18em] text-neutral-500">
                Built For Real Threats
              </div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
                Every trick attackers use, decoded calmly.
              </h2>
            </div>
            <button
              type="button"
              onClick={onOpenScanner}
              className="text-xs font-medium text-neutral-300 hover:text-white underline underline-offset-4 cursor-pointer"
            >
              Try the Scanner &rarr;
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
            {CAPABILITIES.map((cap) => (
              <div key={cap.index} className="space-y-2 border-l border-neutral-800 pl-4">
                <div className="font-mono text-[0.8125rem] text-neutral-500">{cap.index}</div>
                <h3 className="text-sm font-semibold text-white tracking-tight">{cap.title}</h3>
                <p className="text-xs leading-relaxed text-neutral-400">{cap.detail}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Bottom CTA */}
      <section className="mx-auto max-w-7xl px-6 py-20">
        <div className="rounded-md border border-neutral-800 bg-[#111111] px-8 py-12 flex flex-col lg:flex-row lg:items-center justify-between gap-8">
          <div className="space-y-2 max-w-2xl">
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
              One fake invoice hits harder than a second look.
            </h2>
            <p className="text-sm text-neutral-400">
              Your inbox deserves more than guesswork. Run a forensic check in under a
              second—no browser plugins, no forwarding private mail to strangers.
            </p>
          </div>
          <div className="flex flex-wrap gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenScanner}
              className="rounded-[4px] bg-white px-6 py-3 text-xs font-semibold text-black hover:bg-neutral-200 transition cursor-pointer"
            >
              Launch Scanner &rarr;
            </button>
            {!isSignedIn && (
              <button
                type="button"
                onClick={onOpenLogin}
                className="rounded-[4px] border border-neutral-700 bg-transparent px-6 py-3 text-xs font-medium text-neutral-200 hover:border-white hover:text-white transition cursor-pointer"
              >
                Sign In
              </button>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
