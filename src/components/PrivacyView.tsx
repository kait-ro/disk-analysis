import { useEffect, useState } from 'react';
import { Shield } from 'lucide-react';
import { api } from '../api/client';
import type { ConfigInfo } from '../shared/types';

interface PrivacyViewProps {
  redactActive: boolean;
  onToggleRedact: () => void;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export function PrivacyView({ redactActive, onToggleRedact, onToast, onError }: PrivacyViewProps) {
  const [config, setConfig] = useState<ConfigInfo | null>(null);
  const [initializing, setInitializing] = useState(false);

  const loadConfig = async () => {
    try {
      const res = await api.getConfig(redactActive);
      setConfig(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Unable to load configuration');
    }
  };

  useEffect(() => {
    void loadConfig();
  }, [redactActive]);

  const handleInitProfile = async () => {
    setInitializing(true);
    try {
      const res = await api.initConfig();
      onToast(res.message);
      await loadConfig();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to initialize local profile');
    } finally {
      setInitializing(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <Shield className="mt-0.5 h-5 w-5 shrink-0 text-[#d71921]" />
            <div>
              <h2 className="text-sm font-semibold text-white">Privacy & redaction controls</h2>
              <p className="mt-0.5 text-xs text-[#808090]">
                Deterministically mask usernames, hostnames, and sensitive subtrees before sharing screenshots, bug reports, or JSON/CSV exports. Underlying disk files are never altered.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onToggleRedact}
            className={`h-9 rounded-md border px-4 text-xs font-semibold transition-colors whitespace-nowrap ${
              redactActive
                ? 'border-[#d71921] bg-[#d71921] text-white'
                : 'border-[#26262e] bg-[#18181d] text-[#e8e8ee] hover:border-[#d71921]'
            }`}
          >
            {redactActive ? 'Redaction: ON' : 'Redaction: OFF'}
          </button>
        </div>

        {config && (
          <div className="mt-4 border-t border-[#26262e] pt-3">
            <h3 className="mb-2 text-xs font-semibold text-[#c8c8d4]">Active masking rules</h3>
            <ul className="grid grid-cols-1 gap-1.5 font-mono text-[11px] text-[#9393a2] md:grid-cols-2">
              {config.redaction_patterns.map((pat) => (
                <li key={pat} className="truncate rounded border border-[#1f1f27] bg-[#15151a] px-2.5 py-1.5" title={pat}>
                  {pat}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {config && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">Local user profile</h3>
                <p className="text-xs text-[#808090]">
                  Stored outside the repository so personal paths stay private
                </p>
              </div>
              <button
                type="button"
                onClick={handleInitProfile}
                disabled={initializing || config.config_exists}
                className="h-8 rounded-md border border-[#26262e] bg-[#18181d] px-3 text-xs text-[#e8e8ee] hover:border-[#d71921] disabled:opacity-50 whitespace-nowrap"
              >
                {config.config_exists ? 'Profile exists' : initializing ? 'Creating...' : 'Create local profile'}
              </button>
            </div>

            <dl className="divide-y divide-[#1e1e25] border-y border-[#26262e] font-mono text-xs">
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-[#808090]">Active backend</dt>
                <dd className="text-white">{config.proxy_active ? 'Python daemon (proxied)' : 'Express live server'}</dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-[#808090]">Config path</dt>
                <dd className="truncate text-[#e8e8ee]" title={config.config_path}>{config.config_path}</dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-[#808090]">Snapshot store</dt>
                <dd className="truncate text-[#e8e8ee]" title={config.state_dir}>{config.state_dir}</dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-[#808090]">Tracked folder names</dt>
                <dd className="text-right text-[#a0a0b0]">{config.artifact_dir_names.length}</dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-[#808090]">Custom signals</dt>
                <dd className="text-right text-[#a0a0b0]">{config.custom_signals.length}</dd>
              </div>
            </dl>
          </div>

          <div className="rounded-lg border border-[#26262e] bg-[#111114] p-4">
            <h3 className="mb-1 text-sm font-semibold text-white">Environment configuration (.env)</h3>
            <p className="mb-3 text-xs text-[#808090]">
              Zero AI keys or external services — strictly server binding, access token, and local scan defaults
            </p>
            <div className="overflow-x-auto">
              <table className="w-full font-mono text-[11px]">
                <thead>
                  <tr className="border-b border-[#26262e] text-left text-[#808090]">
                    <th className="py-1.5 pr-2 font-medium">Variable</th>
                    <th className="py-1.5 text-right font-medium">Active value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c1c23]">
                  {config.env_keys_reference.map((row) => (
                    <tr key={row.key}>
                      <td className="py-1.5 pr-2">
                        <div className="text-[#e8e8ee]">{row.key}</div>
                        <div className="font-sans text-[10px] text-[#70707f]">{row.description}</div>
                      </td>
                      <td className="max-w-[180px] truncate py-1.5 text-right text-[#a0a0b0]" title={row.value_preview}>
                        {row.value_preview}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
