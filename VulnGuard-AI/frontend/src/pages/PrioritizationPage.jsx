import React, { useState } from 'react';
import { 
  AlertTriangle, 
  Flame, 
  ShieldAlert, 
  BarChart3, 
  Filter,
  CheckCircle2,
  TrendingUp,
  Sliders
} from 'lucide-react';
import { Bar } from 'react-chartjs-2';
import SeverityBadge from '../components/SeverityBadge';
import { useVuln } from '../context/VulnContext';

const PrioritizationPage = () => {
  const { vulnerabilities, updateStatus } = useVuln();
  const [severityFilter, setSeverityFilter] = useState('ALL');

  // Compute prioritized and ranked vulnerabilities sorted by risk_score descending
  const sortedVulns = [...vulnerabilities].sort((a, b) => b.risk_score - a.risk_score);

  const filteredVulns = sortedVulns.filter(v => {
    if (severityFilter === 'ALL') return true;
    return v.cvss_severity === severityFilter;
  });

  // Priority counts
  const p1Count = vulnerabilities.filter(v => v.priority === 'P1').length;
  const p2Count = vulnerabilities.filter(v => v.priority === 'P2').length;
  const p3Count = vulnerabilities.filter(v => v.priority === 'P3').length;
  const p4Count = vulnerabilities.filter(v => v.priority === 'P4').length;

  // Chart data for priority tiers
  const priorityChartData = {
    labels: ['P1 - Immediate', 'P2 - High', 'P3 - Medium', 'P4 - Low'],
    datasets: [
      {
        label: 'Vulnerability Count',
        data: [p1Count, p2Count, p3Count, p4Count],
        backgroundColor: [
          'rgba(239, 68, 68, 0.85)',
          'rgba(249, 115, 22, 0.85)',
          'rgba(234, 179, 8, 0.85)',
          'rgba(59, 130, 246, 0.85)'
        ],
        borderRadius: 6
      }
    ]
  };

  const chartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false }
    },
    scales: {
      x: { ticks: { color: '#64748b', font: { size: 10 } }, grid: { display: false } },
      y: { ticks: { color: '#64748b', font: { size: 10 } }, grid: { color: 'rgba(51, 65, 85, 0.2)' } }
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-xs px-2 py-0.5 rounded bg-orange-500/10 text-orange-400 border border-orange-500/30 font-mono font-bold">
            MODULE 3
          </span>
          <h1 className="text-xl font-bold text-white tracking-tight">
            Vulnerability Prioritization Framework
          </h1>
        </div>
        <p className="text-xs text-slate-400 mt-1">
          Algorithmic multi-factor ranking combining CVSS impact, EPSS exploit likelihood, CISA KEV active exploitation, and environmental asset criticality.
        </p>
      </div>

      {/* Priority Level Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-xl bg-red-950/20 border border-red-500/30 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-red-400 font-mono font-bold uppercase">P1 – IMMEDIATE</span>
            <Flame className="h-4 w-4 text-red-400" />
          </div>
          <p className="text-2xl font-extrabold text-red-400 font-mono">{p1Count}</p>
          <p className="text-[10px] text-slate-400">Risk Score ≥ 0.85 or KEV weaponized</p>
        </div>

        <div className="p-4 rounded-xl bg-orange-950/20 border border-orange-500/30 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-orange-400 font-mono font-bold uppercase">P2 – HIGH</span>
            <AlertTriangle className="h-4 w-4 text-orange-400" />
          </div>
          <p className="text-2xl font-extrabold text-orange-400 font-mono">{p2Count}</p>
          <p className="text-[10px] text-slate-400">Risk Score 0.70 – 0.84</p>
        </div>

        <div className="p-4 rounded-xl bg-yellow-950/20 border border-yellow-500/30 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-yellow-400 font-mono font-bold uppercase">P3 – MEDIUM</span>
            <BarChart3 className="h-4 w-4 text-yellow-400" />
          </div>
          <p className="text-2xl font-extrabold text-yellow-400 font-mono">{p3Count}</p>
          <p className="text-[10px] text-slate-400">Risk Score 0.40 – 0.69</p>
        </div>

        <div className="p-4 rounded-xl bg-blue-950/20 border border-blue-500/30 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-blue-400 font-mono font-bold uppercase">P4 – LOW</span>
            <CheckCircle2 className="h-4 w-4 text-blue-400" />
          </div>
          <p className="text-2xl font-extrabold text-blue-400 font-mono">{p4Count}</p>
          <p className="text-[10px] text-slate-400">Risk Score &lt; 0.40</p>
        </div>
      </div>

      {/* Visual Risk Distribution Chart */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
              Sample Risk-Ranking Distribution (P1 - P4 Tiers)
            </h3>
            <p className="text-[11px] text-slate-400">Triage prioritization counts across active sample disclosures</p>
          </div>

          {/* Severity Filters: Critical, High, Medium, Low */}
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
            <span className="text-[11px] text-slate-500 mr-1 flex items-center gap-1">
              <Filter className="h-3 w-3" /> Filter:
            </span>
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(f => (
              <button
                key={f}
                onClick={() => setSeverityFilter(f)}
                className={`px-2.5 py-1 rounded-md text-[11px] border transition-all cursor-pointer ${
                  severityFilter === f
                    ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50 font-bold'
                    : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                {f}
              </button>
            ))}
          </div>
        </div>

        <div className="h-48">
          <Bar data={priorityChartData} options={chartOptions} />
        </div>
      </div>

      {/* Sample Vulnerability Ranking Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/90 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3.5">Rank</th>
                <th className="p-3.5">CVE ID</th>
                <th className="p-3.5 font-sans">Vulnerability</th>
                <th className="p-3.5">Severity</th>
                <th className="p-3.5">CVSS Score</th>
                <th className="p-3.5">Risk Score</th>
                <th className="p-3.5">Priority</th>
                <th className="p-3.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {filteredVulns.map((v, idx) => (
                <tr key={v.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="p-3.5 font-mono text-slate-400 font-bold">#{idx + 1}</td>
                  <td className="p-3.5 font-mono text-cyan-400 font-bold whitespace-nowrap">{v.cve_id}</td>
                  <td className="p-3.5 text-slate-200 max-w-xs">
                    <p className="font-semibold text-xs truncate">{v.title}</p>
                    <p className="text-[11px] text-slate-500 font-mono truncate">{v.product}</p>
                  </td>
                  <td className="p-3.5 whitespace-nowrap">
                    <SeverityBadge severity={v.cvss_severity} size="sm" />
                  </td>
                  <td className="p-3.5 font-mono font-bold text-slate-200 whitespace-nowrap">
                    {v.cvss_score.toFixed(1)}
                  </td>
                  <td className="p-3.5 font-mono font-bold whitespace-nowrap">
                    <div className="flex items-center gap-2">
                      <div className="w-16 h-2 rounded-full bg-slate-950 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            v.risk_score >= 0.85 ? 'bg-red-500' :
                            v.risk_score >= 0.70 ? 'bg-orange-500' :
                            v.risk_score >= 0.40 ? 'bg-yellow-500' : 'bg-blue-500'
                          }`}
                          style={{ width: `${Math.round(v.risk_score * 100)}%` }}
                        />
                      </div>
                      <span className="text-slate-100">{Math.round(v.risk_score * 100)}%</span>
                    </div>
                  </td>
                  <td className="p-3.5 font-mono font-bold whitespace-nowrap">
                    <span className={`px-2 py-0.5 rounded text-[11px] border ${
                      v.priority === 'P1' ? 'text-red-400 bg-red-500/10 border-red-500/30 font-bold' :
                      v.priority === 'P2' ? 'text-orange-400 bg-orange-500/10 border-orange-500/30 font-bold' :
                      v.priority === 'P3' ? 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30' :
                      'text-blue-400 bg-blue-500/10 border-blue-500/30'
                    }`}>
                      {v.priority} {v.priority === 'P1' ? '– Immediate' : v.priority === 'P2' ? '– High' : v.priority === 'P3' ? '– Medium' : '– Low'}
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
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default PrioritizationPage;
