import type { AttachmentFinding, UrlFinding } from "../types";

interface Props {
  urls: UrlFinding[];
  attachments: AttachmentFinding[];
  vtEnabled: boolean;
}

export function UrlAttachmentLab({ urls, attachments, vtEnabled }: Props) {
  return (
    <div className="space-y-4">
      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
            Static URL &amp; Domain Forensics ({urls.length})
          </h3>
          <span className="text-[0.8125rem] text-neutral-500">
            {vtEnabled ? "VirusTotal v3 Lookup Active" : "Static Analysis — Zero Outbound Fetches"}
          </span>
        </div>

        {urls.length === 0 ? (
          <p className="text-xs text-neutral-500">No URLs extracted from message body.</p>
        ) : (
          <div className="space-y-2">
            {urls.map((u, idx) => (
              <div key={idx} className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3 text-xs space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <code className="text-white break-all">{u.normalized_url}</code>
                  <div className="flex flex-wrap gap-1.5">
                    {u.anchor_mismatch && (
                      <span className="rounded-[3px] border border-rose-500/40 bg-rose-950/40 px-2 py-0.5 text-xs font-semibold text-rose-300">
                        HREF MISMATCH
                      </span>
                    )}
                    {u.impersonated_brand && (
                      <span className="rounded-[3px] border border-rose-500/40 bg-rose-950/40 px-2 py-0.5 text-xs font-semibold text-rose-300">
                        {u.impersonated_brand} ({u.impersonation_type})
                        {u.edit_distance !== null ? ` d=${u.edit_distance}` : ""}
                      </span>
                    )}
                    {(u.is_punycode || u.has_confusable_chars) && (
                      <span className="rounded-[3px] border border-amber-500/40 bg-amber-950/40 px-2 py-0.5 text-xs font-semibold text-amber-300">
                        IDN/CONFUSABLE
                      </span>
                    )}
                    {u.vt_reputation && (
                      <span className="rounded-[3px] border border-neutral-700 bg-neutral-900 px-2 py-0.5 text-xs text-neutral-300" title={String(u.vt_reputation.plain_english ?? "")}>
                        VT: {String(u.vt_reputation.plain_english ?? `${String(u.vt_reputation.malicious ?? 0)} malicious`)}
                      </span>
                    )}
                  </div>
                </div>
                {u.anchor_text && (
                  <div className="text-[0.8125rem] text-neutral-400">
                    Visible anchor text: <code className="text-neutral-200">{u.anchor_text}</code>
                  </div>
                )}
                {u.redirect_targets.length > 0 && (
                  <div className="text-[0.8125rem] text-amber-300">
                    Unwrapped redirect target: <code>{u.redirect_targets.join(", ")}</code>
                  </div>
                )}
                {u.risk_reasons.length > 0 && (
                  <div className="text-[0.8125rem] text-rose-300">{u.risk_reasons.join(" • ")}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-md border border-neutral-800 bg-[#0a0a0a] p-4 space-y-3">
        <h3 className="font-mono text-[0.8125rem] font-semibold uppercase tracking-[0.14em] text-white">
          Static Attachment, Magic-Byte &amp; SHA-256 Inspection ({attachments.length})
        </h3>
        {attachments.length === 0 ? (
          <p className="text-xs text-neutral-500">No MIME attachments present.</p>
        ) : (
          <div className="space-y-2">
            {attachments.map((att, idx) => (
              <div key={idx} className="rounded-[4px] border border-neutral-800 bg-[#111111] p-3 text-xs space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-white">{att.filename}</span>
                  <div className="flex items-center gap-2">
                    {att.vt_reputation && (
                      <span className="rounded-[3px] border border-neutral-700 bg-neutral-900 px-2 py-0.5 text-xs text-neutral-300" title={String(att.vt_reputation.plain_english ?? "")}>
                        VT: {String(att.vt_reputation.plain_english ?? `${String(att.vt_reputation.malicious ?? 0)} malicious`)}
                      </span>
                    )}
                    <span className="font-mono text-[0.8125rem] text-neutral-400">
                      {att.size_bytes} bytes &bull; {att.detected_type}
                    </span>
                  </div>
                </div>
                <div className="font-mono text-[0.8125rem] text-neutral-500 break-all">
                  SHA-256: {att.sha256} | Declared MIME: {att.declared_mime}
                </div>
                {att.archive_members.length > 0 && (
                  <div className="text-[0.8125rem] text-neutral-300">
                    Archive members: {att.archive_members.join(", ")}
                    {att.archive_truncated ? " (truncated by safety cap)" : ""}
                  </div>
                )}
                {att.indicators.length > 0 && (
                  <div className="text-[0.8125rem] text-rose-300">{att.indicators.join(" • ")}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
