import { useCallback, useEffect, useRef, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { HeaderBar, type ActiveView } from './components/HeaderBar';
import { HeroSearch } from './components/HeroSearch';
import { Step1ResultCard } from './components/Step1ResultCard';
import { TrustGraph } from './components/TrustGraph';
import { Step3ActionPlan } from './components/Step3ActionPlan';
import { DeveloperDetailsSection } from './components/DeveloperDetailsSection';
import { CustomPemDrawer } from './components/CustomPemDrawer';
import { GlobalPkiExplorer } from './components/GlobalPkiExplorer';
import { HowItWorksPage } from './components/HowItWorksPage';
import { parseAndVerifyPemBundle } from './crypto/pemParser';
import { CASE_STUDIES, type CaseStudyPreset } from './data/caseStudies';
import { RelateWorkerClient } from './worker/relateClient';
import type {
  AuditResult,
  CertMetadata,
  ExplorerData,
  GlobalBlastRadiusStats,
  LiveCaaLookup,
  WhatIfDistrustRule,
} from './types/pki';

export function App() {
  const clientRef = useRef<RelateWorkerClient | null>(null);
  const auditRequestIdRef = useRef(0);
  const liveFetchAbortRef = useRef<AbortController | null>(null);
  const explorerInFlightRef = useRef(false);
  const [activeView, setActiveView] = useState<ActiveView>('check');
  const [darkMode, setDarkMode] = useState<boolean>(false);
  const [customModalOpen, setCustomModalOpen] = useState(false);

  const [stats, setStats] = useState<GlobalBlastRadiusStats | null>(null);
  const [explorerData, setExplorerData] = useState<ExplorerData | null>(null);
  const [progress, setProgress] = useState({ percent: 5, message: 'Loading offline engine...' });
  const [workerError, setWorkerError] = useState<string | null>(null);

  const [activeCaseId, setActiveCaseId] = useState<string | null>(CASE_STUDIES[0].id);
  const [liveHostLabel, setLiveHostLabel] = useState<string | null>(null);
  const [isFetchingLive, setIsFetchingLive] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);

  const [simDate, setSimDate] = useState<string>(CASE_STUDIES[0].defaultSimDate);
  const [whatIfOwner, setWhatIfOwner] = useState<string>('');
  const [chainPem, setChainPem] = useState<string>('');
  const [customBundlePem, setCustomBundlePem] = useState<string>('');
  const [hostname, setHostname] = useState<string>(CASE_STUDIES[0].defaultHostname);
  const [caaInput, setCaaInput] = useState<string>(CASE_STUDIES[0].defaultCaa);
  const [caaSource, setCaaSource] = useState<'live_dns' | 'preset_example' | 'user_supplied'>(
    'preset_example'
  );
  const [liveCaa, setLiveCaa] = useState<LiveCaaLookup | null>(null);

  const [completedAudit, setCompletedAudit] = useState<{
    result: AuditResult;
    caa: LiveCaaLookup | null;
  } | null>(null);
  const audit = completedAudit?.result ?? null;
  const [selectedNode, setSelectedNode] = useState<CertMetadata | null>(null);
  const [isAuditing, setIsAuditing] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  // Sync light/dark class on <html> (Editorial Light Mode default!)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  const cancelInFlightLiveFetch = useCallback(() => {
    if (liveFetchAbortRef.current) {
      liveFetchAbortRef.current.abort();
      liveFetchAbortRef.current = null;
      setIsFetchingLive(false);
    }
  }, []);

  const executeAudit = useCallback(
    async (opts: {
      pem: string;
      bundlePem: string;
      date: string;
      host: string;
      caa: string;
      whatIf: string;
      source: 'live_dns' | 'preset_example' | 'user_supplied';
      liveCaa?: LiveCaaLookup | null;
      requestId?: number;
    }) => {
      const client = clientRef.current;
      if (!client || !opts.pem.trim()) return;
      if (opts.requestId === undefined) {
        cancelInFlightLiveFetch();
      }
      const requestId = opts.requestId ?? ++auditRequestIdRef.current;
      setIsAuditing(true);
      setAuditError(null);
      try {
        const parsed = await parseAndVerifyPemBundle(
          opts.pem,
          opts.bundlePem.trim() ? opts.bundlePem : null
        );
        const caaDomains = opts.caa
          .split(/[,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        const whatIfRules: WhatIfDistrustRule[] = opts.whatIf
          ? [{ ca_owner: opts.whatIf }]
          : [];
        if (requestId !== auditRequestIdRef.current) return;
        const result = await client.audit({
          bundle: parsed,
          hostname: opts.host.trim() || null,
          simDate: opts.date,
          caaDomains,
          whatIfRules,
          caaSource: opts.source,
        });
        if (requestId !== auditRequestIdRef.current) return;
        setCompletedAudit({ result, caa: opts.liveCaa ?? null });
        setSelectedNode(null);
      } catch (err) {
        if (requestId !== auditRequestIdRef.current) return;
        setCompletedAudit(null);
        setSelectedNode(null);
        setAuditError(err instanceof Error ? err.message : String(err));
      } finally {
        if (requestId === auditRequestIdRef.current) setIsAuditing(false);
      }
    },
    [cancelInFlightLiveFetch]
  );

  const loadCaseStudy = useCallback(
    async (preset: CaseStudyPreset) => {
      cancelInFlightLiveFetch();
      const requestId = ++auditRequestIdRef.current;
      setActiveView('check');
      setActiveCaseId(preset.id);
      setLiveHostLabel(null);
      setLiveError(null);
      setSimDate(preset.defaultSimDate);
      setWhatIfOwner('');
      setHostname(preset.defaultHostname);
      setCaaInput(preset.defaultCaa);
      setCaaSource('preset_example');
      setLiveCaa(null);
      setAuditError(null);
      setIsAuditing(true);
      try {
        const [chainResp, bundleResp] = await Promise.all([
          fetch(preset.chainFixture),
          preset.customBundleFixture ? fetch(preset.customBundleFixture) : Promise.resolve(null),
        ]);
        if (requestId !== auditRequestIdRef.current) return;
        if (!chainResp.ok) throw new Error(`Failed to load example: ${preset.shortTitle}`);
        const pemText = await chainResp.text();
        const bundleText = bundleResp && bundleResp.ok ? await bundleResp.text() : '';
        if (requestId !== auditRequestIdRef.current) return;
        setChainPem(pemText);
        setCustomBundlePem(bundleText);
        await executeAudit({
          pem: pemText,
          bundlePem: bundleText,
          date: preset.defaultSimDate,
          host: preset.defaultHostname,
          caa: preset.defaultCaa,
          whatIf: '',
          source: 'preset_example',
          requestId,
        });
      } catch (err) {
        if (requestId !== auditRequestIdRef.current) return;
        setAuditError(err instanceof Error ? err.message : String(err));
        setIsAuditing(false);
      }
    },
    [cancelInFlightLiveFetch, executeAudit]
  );

  const handleCheckWebsite = useCallback(
    async (rawInput: string) => {
      const cleaned = rawInput
        .trim()
        .replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '')
        .split(/[/?#]/)[0]
        .replace(/\.+$/, '')
        .toLowerCase();

      if (!cleaned) return;
      cancelInFlightLiveFetch();
      const controller = new AbortController();
      liveFetchAbortRef.current = controller;
      const requestId = ++auditRequestIdRef.current;

      setIsFetchingLive(true);
      setLiveError(null);
      setAuditError(null);

      try {
        const resp = await fetch(`/api/fetch-cert?host=${encodeURIComponent(cleaned)}`, {
          signal: controller.signal,
        });
        if (requestId !== auditRequestIdRef.current || controller.signal.aborted) return;
        const contentType = resp.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) {
          throw new Error(
            'Live website scanning is unavailable on this static host. Use the offline certificate checker below.'
          );
        }
        const payload = (await resp.json()) as Partial<LiveCaaLookup> & {
          host?: string;
          pem_chain?: string;
          error?: string;
        };
        if (requestId !== auditRequestIdRef.current || controller.signal.aborted) return;
        if (!resp.ok || !payload.pem_chain) {
          throw new Error(payload.error || `Could not inspect ${cleaned}.`);
        }

        const resolvedHost = payload.host || cleaned;
        const caa: LiveCaaLookup = {
          caa_status: payload.caa_status ?? 'unavailable',
          caa_policy: payload.caa_policy ?? 'unknown',
          caa_records: payload.caa_records ?? [],
          caa_domains: payload.caa_status === 'found' && payload.caa_policy === 'restricted'
            ? payload.caa_domains ?? []
            : [],
        };
        const caaStr = caa.caa_domains.join(', ');
        const targetDate = '2027-03-15';

        setActiveCaseId(null);
        setLiveHostLabel(resolvedHost);
        setHostname(resolvedHost);
        setCaaInput(caaStr);
        setCaaSource('live_dns');
        setLiveCaa(caa);
        setSimDate(targetDate);
        setWhatIfOwner('');
        setChainPem(payload.pem_chain);
        setCustomBundlePem('');

        await executeAudit({
          pem: payload.pem_chain,
          bundlePem: '',
          date: targetDate,
          host: resolvedHost,
          caa: caaStr,
          whatIf: '',
          source: 'live_dns',
          liveCaa: caa,
          requestId,
        });
      } catch (err) {
        if (controller.signal.aborted || requestId !== auditRequestIdRef.current) return;
        setLiveError(
          err instanceof Error
            ? err.message
            : 'Could not reach that website right now.'
        );
      } finally {
        if (liveFetchAbortRef.current === controller) {
          liveFetchAbortRef.current = null;
          setIsFetchingLive(false);
        }
      }
    },
    [cancelInFlightLiveFetch, executeAudit]
  );

  useEffect(() => {
    let cancelled = false;
    const client = new RelateWorkerClient((percent, message) => {
      if (!cancelled) setProgress({ percent, message });
    });
    clientRef.current = client;

    client
      .init()
      .then((s) => {
        if (cancelled) return;
        setStats(s);
        void loadCaseStudy(CASE_STUDIES[0]);
      })
      .catch((err) => {
        if (cancelled) return;
        setWorkerError(err instanceof Error ? err.message : String(err));
      });

    return () => {
      cancelled = true;
      cancelInFlightLiveFetch();
      client.terminate();
      clientRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (
      activeView === 'impact' &&
      stats &&
      !explorerData &&
      clientRef.current &&
      !explorerInFlightRef.current
    ) {
      explorerInFlightRef.current = true;
      void clientRef.current
        .getExplorerData()
        .then(setExplorerData)
        .catch(() => {
          // Handled silently; user can retry by revisiting the tab
        })
        .finally(() => {
          explorerInFlightRef.current = false;
        });
    }
  }, [activeView, stats, explorerData]);

  const handleSimDateChange = (newDate: string) => {
    if (isAuditing || isFetchingLive) return;
    setSimDate(newDate);
    if (stats && chainPem.trim()) {
      void executeAudit({
        pem: chainPem,
        bundlePem: customBundlePem,
        date: newDate,
        host: hostname,
        caa: caaInput,
        whatIf: whatIfOwner,
        source: caaSource,
        liveCaa,
      });
    }
  };

  const handleSelectSpki = useCallback((spki: string) => {
    if (!clientRef.current) {
      return Promise.reject(new Error('Engine not ready'));
    }
    return clientRef.current.getSpkiDiamond(spki);
  }, []);

  const handleSimulateKillSwitch = useCallback((owner: string) => {
    if (!clientRef.current) {
      return Promise.reject(new Error('Engine not ready'));
    }
    return clientRef.current.simulateCaKillSwitch(owner);
  }, []);

  const handleWhatIfChange = (newOwner: string) => {
    if (isAuditing || isFetchingLive) return;
    setWhatIfOwner(newOwner);
    if (stats && chainPem.trim()) {
      void executeAudit({
        pem: chainPem,
        bundlePem: customBundlePem,
        date: simDate,
        host: hostname,
        caa: caaInput,
        whatIf: newOwner,
        source: caaSource,
        liveCaa,
      });
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <HeaderBar
        activeView={activeView}
        onChangeView={(view) => {
          if (view !== 'check') cancelInFlightLiveFetch();
          setActiveView(view);
        }}
        stats={stats}
        progress={progress}
        error={workerError}
        darkMode={darkMode}
        onToggleDarkMode={() => setDarkMode((d) => !d)}
      />

      {activeView === 'check' && (
        <main className="mx-auto max-w-6xl px-3 pb-16 sm:px-6">
          <HeroSearch
            activeCaseId={activeCaseId}
            liveHostLabel={liveHostLabel}
            isFetchingLive={isFetchingLive}
            isAuditing={isAuditing}
            isReady={Boolean(stats)}
            liveError={liveError}
            onCheckWebsite={(raw) => void handleCheckWebsite(raw)}
            onSelectCaseStudy={(p) => void loadCaseStudy(p)}
            onOpenOfflineModal={() => setCustomModalOpen(true)}
          />

          {(auditError || workerError) && (
            <div role="alert" className="mb-6 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300">
              {auditError || workerError}
            </div>
          )}

          {!audit && !auditError && !workerError && (
            <div className="editorial-card flex flex-col items-center justify-center rounded-2xl py-20 text-center">
              <Loader2 className="h-6 w-6 animate-spin text-[var(--text-muted)]" />
              <div className="mt-3 text-sm font-medium text-[var(--text-primary)]">
                {progress.message}
              </div>
              <div className="mt-1 text-xs text-[var(--text-muted)]">
                Loading 6,295 real certificate authorities locally in WebAssembly
              </div>
            </div>
          )}
          {audit && (
            <div className="space-y-6">
              <Step1ResultCard
                audit={audit}
                simDate={simDate}
                onSimDateChange={handleSimDateChange}
                liveHostLabel={liveHostLabel}
                disabled={isAuditing || isFetchingLive}
              />

              <TrustGraph
                audit={audit}
                selectedNode={selectedNode}
                onSelectNode={setSelectedNode}
              />

              <Step3ActionPlan
                audit={audit}
                liveCaa={completedAudit?.caa ?? null}
                onExploreImpact={() => setActiveView('impact')}
              />

              <DeveloperDetailsSection
                audit={audit}
                whatIfOwner={whatIfOwner}
                onWhatIfOwnerChange={handleWhatIfChange}
                topCaOwners={stats?.top_ca_owners ?? []}
                onRunCypher={(q, p) => {
                  if (!clientRef.current) {
                    return Promise.resolve({
                      columns: [],
                      rows: [],
                      elapsed_ms: 0,
                      error: 'Engine not ready',
                    });
                  }
                  return clientRef.current.runCypher(
                    q,
                    p ? JSON.stringify(p) : undefined
                  );
                }}
                isReady={Boolean(stats)}
                disabled={isAuditing || isFetchingLive}
              />
            </div>
          )}
        </main>
      )}

      {activeView === 'impact' && (
        <main className="pb-16">
          <GlobalPkiExplorer
            stats={stats}
            explorerData={explorerData}
            onSelectSpki={handleSelectSpki}
            onSimulateKillSwitch={handleSimulateKillSwitch}
          />
        </main>
      )}

      {activeView === 'how-it-works' && (
        <main className="pb-16">
          <HowItWorksPage onStartChecking={() => setActiveView('check')} />
        </main>
      )}

      <CustomPemDrawer
        open={customModalOpen}
        onClose={() => setCustomModalOpen(false)}
        chainPem={chainPem}
        customBundlePem={customBundlePem}
        hostname={hostname}
        caaInput={caaInput}
        onRunAudit={(draft) => {
          setActiveView('check');
          setActiveCaseId(null);
          setLiveHostLabel(null);
          setLiveError(null);
          setChainPem(draft.chainPem);
          setCustomBundlePem(draft.customBundlePem);
          setHostname(draft.hostname);
          setCaaInput(draft.caaInput);
          setCaaSource('user_supplied');
          setLiveCaa(null);
          void executeAudit({
            pem: draft.chainPem,
            bundlePem: draft.customBundlePem,
            date: simDate,
            host: draft.hostname,
            caa: draft.caaInput,
            whatIf: whatIfOwner,
            source: 'user_supplied',
          });
        }}
        isAuditing={isAuditing}
        isReady={Boolean(stats)}
      />
    </div>
  );
}

export default App;
