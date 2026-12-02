import React, { useState } from 'react';
import { Search, ShieldAlert, ExternalLink, Zap } from 'lucide-react';
import toast from 'react-hot-toast';
import { useNavigate } from 'react-router-dom';
import { vulnService } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';

const CveSearchPage = () => {
  const navigate = useNavigate();
  const [cveId, setCveId] = useState('CVE-2021-44228');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!cveId.trim()) return;
    setLoading(true);
    setResult(null);
    try {
      const res = await vulnService.searchCve(cveId.trim());
      if (res.success && res.data) {
        setResult(res.data);
      } else {
        toast.error(res.message || 'CVE record not found in NVD');
      }
    } catch (err) {
      toast.error('Query failed: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Direct CVE Identifier Search
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Perform a direct real-time lookup against NIST NVD repository and EPSS exploitability index.
        </p>
      </div>

      {/* Search Input Box */}
      <form onSubmit={handleSearch} className="flex gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-3.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            required
            value={cveId}
            onChange={(e) => setCveId(e.target.value)}
            placeholder="e.g. CVE-2021-44228, CVE-2023-38606..."
            className="w-full bg-slate-900 border border-slate-800 rounded-xl pl-10 pr-4 py-3 text-sm text-slate-100 placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          className="px-6 py-3 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs uppercase tracking-wider flex items-center gap-2 transition-all cursor-pointer disabled:opacity-50"
        >
          {loading ? 'Searching...' : 'Search Record'}
        </button>
      </form>

      {/* Result Display Card */}
      {result && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
            <div>
              <div className="flex items-center gap-3">
                <span className="text-lg font-mono font-bold text-cyan-400">{result.cve_id}</span>
                <SeverityBadge severity={result.cvss_severity} size="md" />
                {result.is_cisa_kev && (
                  <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30 text-xs font-mono font-bold">
                    CISA KEV CATALOG
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400 mt-1 font-mono">
                {result.vendor ? `${result.vendor} - ${result.product}` : 'Vendor unassigned'}
              </p>
            </div>
            <button
              onClick={() => navigate('/prediction', { state: { text: result.description, cveId: result.cve_id } })}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-500/20 text-purple-300 border border-purple-500/40 text-xs font-mono hover:bg-purple-500/30 transition-colors cursor-pointer"
            >
              <Zap className="h-3.5 w-3.5" />
              Analyze with ML Model
            </button>
          </div>

          {/* Metrics grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <span className="text-[10px] uppercase font-mono text-slate-500">CVSS Score</span>
              <p className="text-base font-bold text-slate-100 font-mono mt-0.5">{result.cvss_score ?? 'N/A'}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <span className="text-[10px] uppercase font-mono text-slate-500">EPSS Probability</span>
              <p className="text-base font-bold text-cyan-400 font-mono mt-0.5">
                {result.epss_score ? (result.epss_score * 100).toFixed(2) + '%' : 'N/A'}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <span className="text-[10px] uppercase font-mono text-slate-500">Attack Vector</span>
              <p className="text-sm font-semibold text-slate-200 mt-0.5">{result.attack_vector || 'NETWORK'}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <span className="text-[10px] uppercase font-mono text-slate-500">CWE Classification</span>
              <p className="text-sm font-semibold text-slate-200 mt-0.5 font-mono">{result.cwe_id || 'CWE-N/A'}</p>
            </div>
          </div>

          {/* Description */}
          <div>
            <h4 className="text-xs font-mono text-slate-400 uppercase tracking-wider mb-1.5">Official NVD Description</h4>
            <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300 leading-relaxed">
              {result.description}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default CveSearchPage;
