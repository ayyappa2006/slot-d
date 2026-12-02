import React, { useState } from 'react';
import { 
  Settings, 
  RotateCcw, 
  Save, 
  Key, 
  Bell, 
  Database, 
  CheckCircle2, 
  Sparkles,
  Sliders
} from 'lucide-react';
import toast from 'react-hot-toast';
import { useVuln } from '../context/VulnContext';

const SettingsPage = () => {
  const { resetToDefaults, stats, vulnerabilities } = useVuln();

  const [nvdApiKey, setNvdApiKey] = useState('NVD-DEMO-KEY-8824-SEC');
  const [rateLimit, setRateLimit] = useState('50');
  const [autoEnrichEpss, setAutoEnrichEpss] = useState(true);
  const [checkCisaKev, setCheckCisaKev] = useState(true);

  const handleSaveSettings = (e) => {
    e.preventDefault();
    toast.success('Demonstration configuration settings saved!');
  };

  const handleResetData = () => {
    if (window.confirm('Reset all sample vulnerability records and predictions back to the initial 20 benchmark entries?')) {
      resetToDefaults();
      toast.success('Sample database restored to default state!');
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Platform Settings & Demo Configuration
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Manage simulation parameters, simulated threat feed API keys, and demo session state.
        </p>
      </div>

      {/* Main Settings Form */}
      <form onSubmit={handleSaveSettings} className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-6">
        <div>
          <h3 className="text-xs font-mono uppercase text-slate-300 font-bold mb-1">
            Simulated API Connectors
          </h3>
          <p className="text-xs text-slate-400 mb-4">
            Configure mock credentials for external threat intelligence providers.
          </p>

          <div className="space-y-4">
            <div>
              <label className="block text-xs font-mono uppercase text-slate-400 mb-1">
                NIST NVD API v2.0 Key
              </label>
              <div className="relative">
                <Key className="absolute left-3.5 top-2.5 h-4 w-4 text-slate-500" />
                <input
                  type="text"
                  value={nvdApiKey}
                  onChange={(e) => setNvdApiKey(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-10 pr-4 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-1 block">
                Expands rate limit to 50 requests per 30-second window in production.
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
              <label className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between cursor-pointer">
                <div>
                  <span className="text-xs font-semibold text-slate-200 block">FIRST.org EPSS Scoring</span>
                  <span className="text-[10px] text-slate-400">Correlate exploit prediction probability</span>
                </div>
                <input
                  type="checkbox"
                  checked={autoEnrichEpss}
                  onChange={(e) => setAutoEnrichEpss(e.target.checked)}
                  className="accent-cyan-400 h-4 w-4"
                />
              </label>

              <label className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between cursor-pointer">
                <div>
                  <span className="text-xs font-semibold text-slate-200 block">CISA KEV Verification</span>
                  <span className="text-[10px] text-slate-400">Tag weaponized in-the-wild disclosures</span>
                </div>
                <input
                  type="checkbox"
                  checked={checkCisaKev}
                  onChange={(e) => setCheckCisaKev(e.target.checked)}
                  className="accent-cyan-400 h-4 w-4"
                />
              </label>
            </div>
          </div>
        </div>

        <button
          type="submit"
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs uppercase tracking-wider font-mono transition-all cursor-pointer shadow-md"
        >
          <Save className="h-4 w-4" /> Save Configuration
        </button>
      </form>

      {/* Demo Session Database Management */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-4">
        <div>
          <h3 className="text-xs font-mono uppercase text-red-400 font-bold mb-1">
            Demo State & Repository Reset
          </h3>
          <p className="text-xs text-slate-400">
            If you added custom test vulnerabilities or simulated batch imports, you can restore the initial 20 benchmark CVEs at any time.
          </p>
        </div>

        <div className="p-3.5 bg-slate-950 rounded-lg border border-slate-800 text-xs font-mono flex items-center justify-between">
          <span className="text-slate-300">Active In-Memory Disclosures:</span>
          <span className="text-cyan-400 font-bold">{vulnerabilities.length} entries</span>
        </div>

        <button
          type="button"
          onClick={handleResetData}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-red-600/20 hover:bg-red-600/30 text-red-300 hover:text-white border border-red-500/40 text-xs font-mono font-bold uppercase tracking-wider transition-all cursor-pointer"
        >
          <RotateCcw className="h-4 w-4" /> Reset Sample Dataset to Default
        </button>
      </div>
    </div>
  );
};

export default SettingsPage;
