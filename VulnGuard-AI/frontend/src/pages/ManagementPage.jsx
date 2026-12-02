import React, { useState } from 'react';
import { 
  Layers, 
  Search, 
  Trash2, 
  Eye, 
  Zap, 
  Filter, 
  ArrowUpDown, 
  X, 
  ShieldAlert,
  CheckCircle2
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import SeverityBadge from '../components/SeverityBadge';
import { useVuln } from '../context/VulnContext';

const ManagementPage = () => {
  const navigate = useNavigate();
  const { vulnerabilities, deleteVulnerability, updateStatus } = useVuln();

  // Search & Filter & Sort state
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortField, setSortField] = useState('cvss_score');
  const [sortAsc, setSortAsc] = useState(false);

  // Modal for View Details
  const [activeModalVuln, setActiveModalVuln] = useState(null);

  // Filter and sort logic
  const filteredVulns = vulnerabilities
    .filter(v => {
      const matchSearch = 
        v.cve_id.toLowerCase().includes(search.toLowerCase()) ||
        v.title.toLowerCase().includes(search.toLowerCase()) ||
        v.product.toLowerCase().includes(search.toLowerCase());
      
      const matchSev = severityFilter === 'ALL' || v.cvss_severity === severityFilter;
      const matchStat = statusFilter === 'ALL' || v.status === statusFilter;

      return matchSearch && matchSev && matchStat;
    })
    .sort((a, b) => {
      let valA = a[sortField];
      let valB = b[sortField];
      if (typeof valA === 'string') valA = valA.toLowerCase();
      if (typeof valB === 'string') valB = valB.toLowerCase();
      if (valA < valB) return sortAsc ? -1 : 1;
      if (valA > valB) return sortAsc ? 1 : -1;
      return 0;
    });

  const handleSort = (field) => {
    if (sortField === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const handleDelete = (id, cveId) => {
    deleteVulnerability(id);
    toast.success(`Removed ${cveId} from sample database`);
  };

  const handleAnalyze = (v) => {
    navigate('/prediction', { state: { text: v.description, cveId: v.cve_id } });
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Vulnerability Management
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Complete sample vulnerability inventory with live search, multi-attribute filtering, sorting, in-depth technical inspection, and AI severity routing.
        </p>
      </div>

      {/* Control Bar: Search, Filters, Sorting */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between">
        {/* Search Bar */}
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by CVE ID, title, or software..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-10 pr-4 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>

        {/* Severity Filter */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical Only</option>
            <option value="HIGH">High Only</option>
            <option value="MEDIUM">Medium Only</option>
            <option value="LOW">Low Only</option>
          </select>

          {/* Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Statuses</option>
            <option value="Open">Open</option>
            <option value="In Progress">In Progress</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
      </div>

      {/* Complete Sample Vulnerability Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/90 text-slate-400 border-b border-slate-800">
              <tr>
                <th 
                  onClick={() => handleSort('cve_id')} 
                  className="p-3.5 cursor-pointer hover:text-cyan-400 select-none whitespace-nowrap"
                >
                  <span className="flex items-center gap-1">
                    CVE ID <ArrowUpDown className="h-3 w-3" />
                  </span>
                </th>
                <th 
                  onClick={() => handleSort('title')} 
                  className="p-3.5 cursor-pointer hover:text-cyan-400 select-none"
                >
                  <span className="flex items-center gap-1 font-sans">
                    Vulnerability Name <ArrowUpDown className="h-3 w-3" />
                  </span>
                </th>
                <th 
                  onClick={() => handleSort('cvss_severity')} 
                  className="p-3.5 cursor-pointer hover:text-cyan-400 select-none whitespace-nowrap"
                >
                  <span className="flex items-center gap-1">
                    Severity <ArrowUpDown className="h-3 w-3" />
                  </span>
                </th>
                <th 
                  onClick={() => handleSort('cvss_score')} 
                  className="p-3.5 cursor-pointer hover:text-cyan-400 select-none whitespace-nowrap"
                >
                  <span className="flex items-center gap-1">
                    CVSS <ArrowUpDown className="h-3 w-3" />
                  </span>
                </th>
                <th 
                  onClick={() => handleSort('priority')} 
                  className="p-3.5 cursor-pointer hover:text-cyan-400 select-none whitespace-nowrap"
                >
                  <span className="flex items-center gap-1">
                    Priority <ArrowUpDown className="h-3 w-3" />
                  </span>
                </th>
                <th className="p-3.5 whitespace-nowrap">Status</th>
                <th className="p-3.5 text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {filteredVulns.map(v => (
                <tr key={v.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="p-3.5 font-mono text-cyan-400 font-bold whitespace-nowrap">{v.cve_id}</td>
                  <td className="p-3.5 text-slate-200">
                    <p className="font-semibold text-xs text-slate-100">{v.title}</p>
                    <p className="text-[11px] text-slate-500 font-mono mt-0.5">{v.product} • {v.vendor}</p>
                  </td>
                  <td className="p-3.5 whitespace-nowrap">
                    <SeverityBadge severity={v.cvss_severity} size="sm" />
                  </td>
                  <td className="p-3.5 font-mono font-bold text-slate-200 whitespace-nowrap">
                    {v.cvss_score.toFixed(1)}
                  </td>
                  <td className="p-3.5 font-mono font-bold whitespace-nowrap">
                    <span className={`px-2 py-0.5 rounded text-[11px] border ${
                      v.priority === 'P1' ? 'text-red-400 bg-red-500/10 border-red-500/30' :
                      v.priority === 'P2' ? 'text-orange-400 bg-orange-500/10 border-orange-500/30' :
                      v.priority === 'P3' ? 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30' :
                      'text-blue-400 bg-blue-500/10 border-blue-500/30'
                    }`}>
                      {v.priority}
                    </span>
                  </td>
                  <td className="p-3.5 whitespace-nowrap">
                    <select
                      value={v.status}
                      onChange={(e) => updateStatus(v.id, e.target.value)}
                      className="bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 rounded px-2 py-1 focus:outline-none focus:border-cyan-500 cursor-pointer"
                    >
                      <option value="Open">Open</option>
                      <option value="In Progress">In Progress</option>
                      <option value="Resolved">Resolved</option>
                    </select>
                  </td>
                  <td className="p-3.5 text-right whitespace-nowrap space-x-1.5 font-mono">
                    {/* View Details */}
                    <button
                      onClick={() => setActiveModalVuln(v)}
                      title="View Details"
                      className="p-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-cyan-400 hover:bg-slate-700 transition-colors cursor-pointer"
                    >
                      <Eye className="h-3.5 w-3.5" />
                    </button>

                    {/* Analyze */}
                    <button
                      onClick={() => handleAnalyze(v)}
                      title="Analyze with AI Model"
                      className="p-1.5 rounded-lg bg-purple-500/10 text-purple-400 hover:bg-purple-500/20 transition-colors cursor-pointer"
                    >
                      <Zap className="h-3.5 w-3.5" />
                    </button>

                    {/* Delete sample records */}
                    <button
                      onClick={() => handleDelete(v.id, v.cve_id)}
                      title="Delete Sample Record"
                      className="p-1.5 rounded-lg bg-red-500/10 text-red-400 hover:bg-red-500/20 transition-colors cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}

              {filteredVulns.length === 0 && (
                <tr>
                  <td colSpan="7" className="p-8 text-center text-slate-500 font-mono text-xs">
                    No sample vulnerability entries matching search query or active filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Footer count */}
        <div className="p-3.5 bg-slate-950/60 border-t border-slate-800/80 text-[11px] text-slate-400 font-mono flex justify-between items-center">
          <span>Showing {filteredVulns.length} of {vulnerabilities.length} active sample records</span>
          <span className="text-slate-500">Demo Session State (Persistent in LocalStorage)</span>
        </div>
      </div>

      {/* View Details Modal */}
      {activeModalVuln && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
          <div className="bg-[#0f172a] border border-cyan-500/30 rounded-2xl max-w-2xl w-full p-6 space-y-5 shadow-2xl relative">
            <button
              onClick={() => setActiveModalVuln(null)}
              className="absolute right-4 top-4 p-1.5 rounded-lg bg-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>

            <div className="border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 mb-1">
                <span className="font-mono text-lg font-bold text-cyan-400">{activeModalVuln.cve_id}</span>
                <SeverityBadge severity={activeModalVuln.cvss_severity} size="sm" />
                <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">
                  {activeModalVuln.priority}
                </span>
              </div>
              <h3 className="text-sm font-bold text-slate-100">{activeModalVuln.title}</h3>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                {activeModalVuln.vendor} — {activeModalVuln.product} ({activeModalVuln.affected_versions})
              </p>
            </div>

            {/* Metrics */}
            <div className="grid grid-cols-3 gap-3 text-xs font-mono">
              <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                <span className="text-[10px] text-slate-500 uppercase">CVSS Score</span>
                <p className="font-bold text-slate-200 mt-0.5">{activeModalVuln.cvss_score.toFixed(1)}</p>
              </div>
              <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                <span className="text-[10px] text-slate-500 uppercase">Attack Vector</span>
                <p className="font-bold text-slate-200 mt-0.5">{activeModalVuln.attack_vector}</p>
              </div>
              <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                <span className="text-[10px] text-slate-500 uppercase">CWE Weakness</span>
                <p className="font-bold text-slate-200 mt-0.5">{activeModalVuln.cwe_id}</p>
              </div>
            </div>

            {/* Description */}
            <div>
              <span className="text-[10px] font-mono uppercase text-slate-400 block mb-1">Description</span>
              <div className="p-3.5 bg-slate-950 rounded-lg border border-slate-800 text-xs text-slate-300 leading-relaxed font-sans max-h-40 overflow-y-auto">
                {activeModalVuln.description}
              </div>
            </div>

            {/* Remediation */}
            <div>
              <span className="text-[10px] font-mono uppercase text-cyan-400 font-bold block mb-1">Remediation Steps</span>
              <ul className="list-disc list-inside text-xs text-slate-300 space-y-1">
                {Array.isArray(activeModalVuln.remediation) ? (
                  activeModalVuln.remediation.map((r, i) => <li key={i}>{r}</li>)
                ) : (
                  <li>{activeModalVuln.remediation}</li>
                )}
              </ul>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => {
                  handleAnalyze(activeModalVuln);
                  setActiveModalVuln(null);
                }}
                className="px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-mono text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5"
              >
                <Zap className="h-3.5 w-3.5" />
                Analyze with AI Model
              </button>
              <button
                onClick={() => setActiveModalVuln(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-xs transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default ManagementPage;
