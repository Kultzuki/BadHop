import { useEffect, useRef, useState } from 'react';
import { Check, Copy, FileUp, Lock, Play, X } from 'lucide-react';
import { copyToClipboard } from '../utils/clipboard';

export interface CustomPemDraft {
  chainPem: string;
  customBundlePem: string;
  hostname: string;
  caaInput: string;
}

interface CustomPemDrawerProps {
  open: boolean;
  onClose: () => void;
  chainPem: string;
  customBundlePem: string;
  hostname: string;
  caaInput: string;
  onRunAudit: (draft: CustomPemDraft) => void;
  isAuditing: boolean;
  isReady: boolean;
}

export function CustomPemDrawer({
  open,
  onClose,
  chainPem,
  customBundlePem,
  hostname,
  caaInput,
  onRunAudit,
  isAuditing,
  isReady,
}: CustomPemDrawerProps) {
  const [draftChainPem, setDraftChainPem] = useState(chainPem);
  const [draftCustomBundlePem, setDraftCustomBundlePem] = useState(customBundlePem);
  const [draftHostname, setDraftHostname] = useState(hostname);
  const [draftCaaInput, setDraftCaaInput] = useState(caaInput);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const prevOpenRef = useRef(false);

  useEffect(() => {
    if (open && !prevOpenRef.current) {
      setDraftChainPem(chainPem);
      setDraftCustomBundlePem(customBundlePem);
      setDraftHostname(hostname);
      setDraftCaaInput(caaInput);
      setCopiedCmd(false);
    }
    prevOpenRef.current = open;
  }, [open, chainPem, customBundlePem, hostname, caaInput]);

  if (!open) return null;

  const sampleHost =
    draftHostname.trim().replace(/^https?:\/\//i, '').split(/[/?#:]/)[0] ||
    'your-internal-site.com';
  const opensslCmd = `openssl s_client -showcerts -servername ${sampleHost} -connect ${sampleHost}:443 </dev/null 2>/dev/null`;

  const handleFileUpload = (
    e: React.ChangeEvent<HTMLInputElement>,
    setter: (v: string) => void
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') setter(reader.result);
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-2 sm:p-4 backdrop-blur-sm">
      <div className="absolute inset-0" onClick={onClose} aria-hidden="true" />
      <div role="dialog" aria-modal="true" aria-labelledby="offline-audit-title" className="animate-fade-up relative z-10 flex max-h-[calc(100dvh-1rem)] sm:max-h-[90dvh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-[var(--border-hairline)] bg-[var(--bg-card)] shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[var(--border-hairline)] px-4 py-4 sm:px-6 sm:py-5">
          <div>
            <div className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
              <Lock className="h-3 w-3" />
              100% Offline · 0 bytes uploaded
            </div>
            <h2 id="offline-audit-title" className="mt-2 font-display text-xl font-bold text-[var(--text-primary)]">
              Audit a Private Server or Docker File
            </h2>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              Everything runs locally inside your browser using WebAssembly. Safe for staging
              servers, internal APIs, and private Docker root bundles.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close offline audit modal"
            className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
          >
            <X className="h-4.5 w-4.5" />
          </button>
        </div>

        {/* Body */}
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain px-4 py-4 sm:px-6 sm:py-5">
          {/* Optional Hostname + CAA */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-semibold text-[var(--text-primary)]">
                Website Domain (Optional)
              </label>
              <input
                type="text"
                value={draftHostname}
                onChange={(e) => setDraftHostname(e.target.value)}
                placeholder="e.g. api.example.com"
                className="mt-1.5 w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-[var(--text-primary)]">
                DNS CAA Providers (Optional)
              </label>
              <input
                type="text"
                value={draftCaaInput}
                onChange={(e) => setDraftCaaInput(e.target.value)}
                placeholder="e.g. pki.goog, letsencrypt.org"
                className="mt-1.5 w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none"
              />
            </div>
          </div>

          {/* 1-Click OpenSSL Helper */}
          <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-[var(--text-secondary)]">
                Need to grab a certificate from a private server? Run this locally:
              </span>
              <button
                type="button"
                onClick={async () => {
                  const ok = await copyToClipboard(opensslCmd);
                  if (ok) {
                    setCopiedCmd(true);
                    setTimeout(() => setCopiedCmd(false), 1800);
                  }
                }}
                className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
              >
                {copiedCmd ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                {copiedCmd ? 'Copied' : 'Copy Command'}
              </button>
            </div>
            <pre className="mt-2 overflow-x-auto font-mono text-[11px] text-[var(--text-primary)]">
              {opensslCmd}
            </pre>
          </div>

          {/* Certificate Chain PEM */}
          <div>
            <div className="flex items-center justify-between">
              <label className="text-xs font-semibold text-[var(--text-primary)]">
                Certificate Chain (fullchain.pem or tls.crt)
              </label>
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
                <FileUp className="h-3.5 w-3.5" />
                Upload File
                <input
                  type="file"
                  accept=".pem,.crt,.cer,.txt"
                  className="hidden"
                  onChange={(e) => handleFileUpload(e, setDraftChainPem)}
                />
              </label>
            </div>
            <textarea
              rows={6}
              value={draftChainPem}
              onChange={(e) => setDraftChainPem(e.target.value)}
              placeholder="Paste fullchain.pem, tls.crt, or raw openssl s_client stdout..."
              className="mt-1.5 w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none"
            />
          </div>

          {/* Optional Docker / Linux CA Bundle */}
          <div>
            <div className="flex items-center justify-between">
              <label className="text-xs font-semibold text-[var(--text-primary)]">
                Docker / Linux Root Bundle — Optional (ca-certificates.crt)
              </label>
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
                <FileUp className="h-3.5 w-3.5" />
                Upload Bundle
                <input
                  type="file"
                  accept=".pem,.crt,.cer,.txt"
                  className="hidden"
                  onChange={(e) => handleFileUpload(e, setDraftCustomBundlePem)}
                />
              </label>
            </div>
            <textarea
              rows={3}
              value={draftCustomBundlePem}
              onChange={(e) => setDraftCustomBundlePem(e.target.value)}
              placeholder="Optional: paste /etc/ssl/certs/ca-certificates.crt to check Docker container exposure..."
              className="mt-1.5 w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none"
            />
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between gap-3 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)]/60 px-4 py-3 sm:px-6 sm:py-4">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] px-4 py-2 text-xs font-semibold text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!isReady || isAuditing || !draftChainPem.trim()}
            onClick={() => {
              onRunAudit({
                chainPem: draftChainPem,
                customBundlePem: draftCustomBundlePem,
                hostname: draftHostname,
                caaInput: draftCaaInput,
              });
              onClose();
            }}
            className="inline-flex items-center gap-2 rounded-xl bg-[#111111] px-5 py-2.5 text-xs font-semibold text-white transition hover:bg-[#27272A] disabled:opacity-45 dark:bg-[#FAFAFA] dark:text-[#111111]"
          >
            <Play className="h-3.5 w-3.5" />
            {isAuditing ? 'Auditing...' : 'Run Offline Audit'}
          </button>
        </div>
      </div>
    </div>
  );
}
