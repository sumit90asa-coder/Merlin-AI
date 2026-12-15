export interface PieSlice {
  label: string;
  value: number;
  color: string;
}

interface Props {
  slices: PieSlice[];
  centerValue: string;
  centerLabel?: string;
  size?: number;
}

function allocatePercents(values: number[]): number[] {
  const clean = values.map((v) => Math.max(0, v));
  const total = clean.reduce((a, b) => a + b, 0);
  if (total <= 0) return clean.map(() => 0);

  const exact = clean.map((v) => (v / total) * 100);
  const floors = exact.map((e) => Math.floor(e));
  let rem = 100 - floors.reduce((a, b) => a + b, 0);

  const order = exact
    .map((e, i) => ({ i, frac: e - floors[i] }))
    .sort((a, b) => b.frac - a.frac);
  for (let k = 0; k < rem && k < order.length; k += 1) {
    floors[order[k].i] += 1;
  }
  return floors;
}

export function PieChart({ slices, centerValue, centerLabel, size = 148 }: Props) {
  const total = slices.reduce((sum, s) => sum + Math.max(0, s.value), 0);
  const percents = allocatePercents(slices.map((s) => s.value));
  const r = 52;
  const c = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="flex flex-wrap items-center gap-5">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg viewBox="0 0 140 140" className="w-full h-full -rotate-90" role="img" aria-label={centerValue}>
          <circle cx="70" cy="70" r={r} fill="none" stroke="rgba(128,128,128,0.22)" strokeWidth="20" />
          {total > 0 &&
            slices.map((slice) => {
              const v = Math.max(0, slice.value);
              if (v === 0) return null;
              const seg = Math.min(c, Math.max(0, (v / total) * c));
              const dashOffset = -offset;
              offset += seg;
              return (
                <circle
                  key={slice.label}
                  cx="70"
                  cy="70"
                  r={r}
                  fill="none"
                  stroke={slice.color}
                  strokeWidth="20"
                  strokeDasharray={`${seg} ${Math.max(0, c - seg)}`}
                  strokeDashoffset={dashOffset}
                />
              );
            })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none">
          <span className="text-lg font-bold text-white leading-tight">{centerValue}</span>
          {centerLabel && <span className="text-xs text-neutral-400">{centerLabel}</span>}
        </div>
      </div>

      <div className="space-y-1.5 text-xs">
        {slices.map((slice, idx) => (
          <div key={slice.label} className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ backgroundColor: slice.color }} />
            <span className="text-neutral-300">{slice.label}</span>
            <span className="font-mono font-semibold text-white">{percents[idx]}%</span>
          </div>
        ))}
      </div>
    </div>
  );
}
