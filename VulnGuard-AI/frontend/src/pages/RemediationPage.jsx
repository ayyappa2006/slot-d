import React, { useState } from 'react';
import { 
  CheckCircle2, 
  ShieldCheck, 
  AlertTriangle, 
  Cpu, 
  Lock, 
  Network, 
  Eye, 
  Sliders,
  Flame,
  ArrowRight
} from 'lucide-react';
import toast from 'react-hot-toast';
import SeverityBadge from '../components/SeverityBadge';
import { useVuln } from '../context/VulnContext';

const RemediationPage = () => {
  const { vulnerabilities, updateStatus } = useVuln();
  const [selectedId, setSelectedId] = useState(vulnerabilities[0]?.id || 1);

  const selectedVuln = vulnerabilities.find(v => v.id === selectedId) || vulnerabilities[0];

  // Standard category recommendations map
  const defaultStandardActions = [
    { title: "Apply security patches", icon: Cpu, desc: "Deploy official vendor security patches and hotfixes across production clusters." },
    { title: "Upgrade vulnerable software", icon: ShieldCheck, desc: "Upgrade target dependencies and microservices to the latest verified stable version." },
    { title: "Restrict network access", icon: Network, desc: "Implement firewall rules and ingress filtering to block untrusted external traffic." },
    { title: "Disable unnecessary services", icon: Lock, desc: "Deactivate legacy or redundant protocols and endpoints to reduce attack surface." },
    { title: "Monitor suspicious activity", icon: Eye, desc: "Configure SIEM alerts and EDR anomaly rules for indicator of compromise (IoC) detection." },
    { title: "Verify security configurations", icon: Sliders, desc: "Audit server security posture against CIS benchmarks and least-privilege standards." },
  ];

  const handleMarkResolved = () => {
    updateStatus(selectedVuln.id, 'Resolved');
    toast.success(`Marked ${selectedVuln.cve_id} as Resolved!`);
  };

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Page Header */}
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Remediation Recommendations & Defensive Hardening
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Technical countermeasure guidance, patch governance, and security controls mapped to specific vulnerability profiles.
        </p>
      </div>

      {/* Vulnerability Selector Dropdown */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-2">
        <label className="block text-xs font-mono uppercase text-slate-300">
          Select Vulnerability to Inspect Prescribed Mitigations:
        </label>
        <select
          value={selectedId}
          onChange={(e) => setSelectedId(parseInt(e.target.value))}
          className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 cursor-pointer"
        >
          {vulnerabilities.map(v => (
            <option key={v.id} value={v.id}>
              {v.cve_id} — {v.title} [{v.cvss_severity} • {v.priority}]
            </option>
          ))}
        </select>
      </div>

      {/* Selected Vulnerability Overview Card */}
      {selectedVuln && (
        <div className="bg-slate-900/80 border border-cyan-500/30 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
            <div>
              <div className="flex items-center gap-2.5 mb-1">
                <span className="font-mono text-xl font-bold text-cyan-400">{selectedVuln.cve_id}</span>
                <SeverityBadge severity={selectedVuln.cvss_severity} size="sm" />
                <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                  Priority: {selectedVuln.priority}
                </span>
                <span className={`text-xs font-mono px-2 py-0.5 rounded ${
                  selectedVuln.status === 'Resolved' ? 'bg-emerald-500/20 text-emerald-400' :
                  selectedVuln.status === 'In Progress' ? 'bg-yellow-500/20 text-yellow-400' :
                  'bg-red-500/20 text-red-400'
                }`}>
                  Status: {selectedVuln.status}
                </span>
              </div>
              <h3 className="text-sm font-semibold text-slate-200">{selectedVuln.title}</h3>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Target: {selectedVuln.vendor} {selectedVuln.product} • Vector: {selectedVuln.attack_vector}
              </p>
            </div>

            <button
              onClick={handleMarkResolved}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-black font-bold font-mono text-xs uppercase tracking-wider transition-all cursor-pointer whitespace-nowrap"
            >
              <CheckCircle2 className="h-4 w-4" />
              Mark as Resolved
            </button>
          </div>

          {/* Specific Remediation Steps for this Vulnerability */}
          <div>
            <h4 className="text-xs font-mono uppercase text-cyan-400 font-bold mb-3 flex items-center gap-1.5">
              <ShieldCheck className="h-4 w-4" /> Specific Countermeasures for {selectedVuln.cve_id}
            </h4>

            <div className="space-y-2">
              {Array.isArray(selectedVuln.remediation) ? (
                selectedVuln.remediation.map((step, idx) => (
                  <div key={idx} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800/80 text-xs text-slate-200 flex items-start gap-3">
                    <span className="h-5 w-5 rounded-full bg-cyan-500/20 text-cyan-400 border border-cyan-500/40 flex items-center justify-center font-mono text-[11px] font-bold flex-shrink-0 mt-0.5">
                      {idx + 1}
                    </span>
                    <p className="leading-relaxed">{step}</p>
                  </div>
                ))
              ) : (
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800/80 text-xs text-slate-200">
                  {selectedVuln.remediation}
                </div>
              )}
            </div>
          </div>

          {/* General Security Hardening Guidance (All 6 Required Action Types) */}
          <div className="pt-4 border-t border-slate-800/80">
            <h4 className="text-xs font-mono uppercase text-slate-300 font-bold mb-3">
              Standard Defensive Hardening Checklist
            </h4>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {defaultStandardActions.map((action, i) => {
                const Icon = action.icon;
                return (
                  <div key={i} className="p-3.5 rounded-lg bg-slate-950/70 border border-slate-800 text-xs space-y-1.5">
                    <div className="flex items-center gap-2 text-cyan-400 font-semibold font-mono text-xs">
                      <Icon className="h-4 w-4 text-cyan-400" />
                      <span>{action.title}</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed font-sans">{action.desc}</p>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default RemediationPage;
