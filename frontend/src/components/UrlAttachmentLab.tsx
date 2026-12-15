import type { AttachmentFinding, UrlFinding } from "../types";

interface Props {
  urls: UrlFinding[];
  attachments: AttachmentFinding[];
  vtEnabled: boolean;
}

export function UrlAttachmentLab({ urls, attachments, vtEnabled }: Props) {
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            Static URL &amp; Domain Forensics ({urls.length})
          </h3>
          <span className="text-[11px] text-slate-400">
            {vtEnabled ? "VirusTotal v3 Domain Lookup Active" : "Offline Mode — Zero Outbound Fetches"}
          </span>
        </div>

        {urls.length === 0 ? (
          <p className="text-xs text-slate-400">No URLs extracted from message body.</p>
        ) : (
          <div className="space-y-2">
            {urls.map((u, idx) => (
              <div key={idx} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <code className="text-cyan-300 break-all">{u.normalized_url}</code>
                  <div className="flex flex-wrap gap-1">
                    {u.anchor_mismatch && (
                      <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                        HREF MISMATCH
                      </span>
                    )}
                    {u.impersonated_brand && (
                      <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                        {u.impersonated_brand} ({u.impersonation_type})
                        {u.edit_distance !== null ? ` d=${u.edit_distance}` : ""}
                      </span>
                    )}
                    {(u.is_punycode || u.has_confusable_chars) && (
                      <span className="rounded bg-amber-500/20 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                        IDN/CONFUSABLE
                      </span>
                    )}
                    {u.vt_reputation && (
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300" title={String(u.vt_reputation.plain_english ?? "")}>
                        VT: {String(u.vt_reputation.plain_english ?? `${String(u.vt_reputation.malicious ?? 0)} malicious`)}
                      </span>
                    )}
                  </div>
                </div>
                {u.anchor_text && (
                  <div className="text-[11px] text-slate-400">
                    Visible anchor text: <code className="text-slate-200">{u.anchor_text}</code>
                  </div>
                )}
                {u.redirect_targets.length > 0 && (
                  <div className="text-[11px] text-amber-300">
                    Unwrapped redirect target: <code>{u.redirect_targets.join(", ")}</code>
                  </div>
                )}
                {u.risk_reasons.length > 0 && (
                  <div className="text-[11px] text-rose-300">{u.risk_reasons.join(" • ")}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
          Static Attachment, Magic-Byte &amp; SHA-256 Inspection ({attachments.length})
        </h3>
        {attachments.length === 0 ? (
          <p className="text-xs text-slate-400">No MIME attachments present.</p>
        ) : (
          <div className="space-y-2">
            {attachments.map((att, idx) => (
              <div key={idx} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{att.filename}</span>
                  <div className="flex items-center gap-2">
                    {att.vt_reputation && (
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300" title={String(att.vt_reputation.plain_english ?? "")}>
                        VT: {String(att.vt_reputation.plain_english ?? `${String(att.vt_reputation.malicious ?? 0)} malicious`)}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-slate-400">
                      {att.size_bytes} bytes • {att.detected_type}
                    </span>
                  </div>
                </div>
                <div className="font-mono text-[11px] text-slate-400 break-all">
                  SHA-256: {att.sha256} | Declared MIME: {att.declared_mime}
                </div>
                {att.archive_members.length > 0 && (
                  <div className="text-[11px] text-slate-300">
                    Archive members: {att.archive_members.join(", ")}
                    {att.archive_truncated ? " (truncated by safety cap)" : ""}
                  </div>
                )}
                {att.indicators.length > 0 && (
                  <div className="text-[11px] text-rose-300">{att.indicators.join(" • ")}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
