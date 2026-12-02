import React from 'react';
import { 
  ShieldAlert, 
  AlertTriangle, 
  Flame, 
  Activity, 
  CheckCircle2, 
  Zap, 
  Sparkles,
  ArrowRight,
  TrendingUp,
  Clock
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { Doughnut, Bar } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  BarElement,
  Title,
} from 'chart.js';

import StatCard from '../components/StatCard';
import SeverityBadge from '../components/SeverityBadge';
import { useVuln } from '../context/VulnContext';

ChartJS.register(
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  BarElement,
  Title
);

const DashboardPage = () => {
  const { stats, vulnerabilities, activity } = useVuln();

  // Severity Distribution Pie Chart Data (Requested: Critical 185, High 420, Medium 385, Low 260)
  const severityChartData = {
    labels: ['Critical (185)', 'High (420)', 'Medium (385)', 'Low (260)'],
    datasets: [
      {
        data: [stats.critical, stats.high, stats.medium, stats.low],
        backgroundColor: [
          'rgba(239, 68, 68, 0.9)',    // Red
          'rgba(249, 115, 22, 0.9)',   // Orange
          'rgba(234, 179, 8, 0.9)',    // Yellow
          'rgba(16, 185, 129, 0.9)',   // Emerald Green
        ],
        borderColor: '#0f172a',
        borderWidth: 2,
      },
    ],
  };

  // Vulnerability Analysis Bar Chart (Comparing Ingested vs AI Analyzed)
  const analysisBarData = {
    labels: ['Critical Tier', 'High Tier', 'Medium Tier', 'Low Tier', 'Total Monitored'],
    datasets: [
      {
        label: 'Total Ingested',
        data: [stats.critical, stats.high, stats.medium, stats.low, stats.total],
        backgroundColor: 'rgba(59, 130, 246, 0.75)', // Blue
        borderRadius: 6,
      },
      {
        label: 'AI Analyzed & Scored',
        data: [180, 395, 275, 130, stats.analyzed],
        backgroundColor: 'rgba(6, 182, 212, 0.85)', // Cyan
        borderRadius: 6,
      },
    ],
  };

  const barOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        labels: {
          color: '#94a3b8',
          font: { family: 'Inter', size: 11 },
        },
      },
      tooltip: {
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        borderWidth: 1,
      }
    },
    scales: {
      x: {
        ticks: { color: '#64748b', font: { size: 10 } },
        grid: { color: 'rgba(51, 65, 85, 0.2)' },
      },
      y: {
        ticks: { color: '#64748b', font: { size: 10 } },
        grid: { color: 'rgba(51, 65, 85, 0.2)' },
      },
    },
  };

  // Top 5 Critical Vulnerabilities
  const topCritical = vulnerabilities
    .filter(v => v.cvss_severity === 'CRITICAL' || v.cvss_score >= 9.0)
    .slice(0, 5);

  // Recent 5 Ingested
  const recentVulns = vulnerabilities.slice(0, 5);

  return (
    <div className="space-y-6">
      {/* Demo Prototype Banner */}
      <div className="p-4 rounded-xl bg-gradient-to-r from-cyan-950/50 via-slate-900 to-purple-950/50 border border-cyan-500/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-[0_0_20px_rgba(6,182,212,0.1)]">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/20 text-cyan-400">
            <Sparkles className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              VulnGuard AI — Interactive Capstone Prototype
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 font-mono">
                SAMPLE SIMULATION
              </span>
            </h2>
            <p className="text-xs text-slate-400">
              Simulating Module 1 (Data Collection), Module 2 (AI Severity Prediction), and Module 3 (Risk Prioritization & Reporting).
            </p>
          </div>
        </div>

        <Link
          to="/prediction"
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs font-mono uppercase tracking-wider transition-colors shadow-sm cursor-pointer whitespace-nowrap"
        >
          <Zap className="h-3.5 w-3.5" />
          Test AI Prediction
        </Link>
      </div>

      {/* 6 Required Statistics Cards */}
      <div>
        <p className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2.5">
          CURRENT TELEMETRY SUMMARY
        </p>
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
          <StatCard
            title="Total Vulnerabilities"
            value={stats.total.toLocaleString()}
            icon={ShieldAlert}
            color="cyan"
            subtitle="Repository sample"
          />
          <StatCard
            title="Critical Severity"
            value={stats.critical.toLocaleString()}
            icon={Flame}
            color="red"
            subtitle="Immediate action"
          />
          <StatCard
            title="High Severity"
            value={stats.high.toLocaleString()}
            icon={AlertTriangle}
            color="orange"
            subtitle="72-hour triage"
          />
          <StatCard
            title="Medium Severity"
            value={stats.medium.toLocaleString()}
            icon={Activity}
            color="yellow"
            subtitle="Standard cycle"
          />
          <StatCard
            title="Low Severity"
            value={stats.low.toLocaleString()}
            icon={CheckCircle2}
            color="emerald"
            subtitle="Low priority queue"
          />
          <StatCard
            title="Analyzed"
            value={stats.analyzed.toLocaleString()}
            icon={Zap}
            color="purple"
            subtitle="ML evaluated"
          />
        </div>
      </div>

      {/* 2 Main Visualizations: Severity Pie Chart & Analysis Bar Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Severity Distribution Pie Chart (5 Cols) */}
        <div className="lg:col-span-5 bg-slate-900/80 border border-slate-800 rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
                Severity Distribution
              </h3>
              <p className="text-[11px] text-slate-400">Class breakdown across 1,250 monitored disclosures</p>
            </div>
            <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">PIE CHART</span>
          </div>

          <div className="flex-1 min-h-[240px] flex items-center justify-center">
            <Doughnut
              data={severityChartData}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                  legend: {
                    position: 'bottom',
                    labels: { color: '#94a3b8', font: { size: 11 } }
                  }
                }
              }}
            />
          </div>
        </div>

        {/* Vulnerability Analysis Bar Chart (7 Cols) */}
        <div className="lg:col-span-7 bg-slate-900/80 border border-slate-800 rounded-xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
                Vulnerability Analysis Comparison
              </h3>
              <p className="text-[11px] text-slate-400">Ingested repository entries versus AI ML analyzed targets</p>
            </div>
            <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">BAR CHART</span>
          </div>

          <div className="flex-1 min-h-[240px]">
            <Bar data={analysisBarData} options={barOptions} />
          </div>
        </div>
      </div>

      {/* Two Tables: Top Critical & Recent Vulnerabilities */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Top Critical Vulnerabilities (6 Cols) */}
        <div className="lg:col-span-6 bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <h3 className="text-xs font-bold text-red-400 uppercase tracking-wider font-mono flex items-center gap-2">
              <Flame className="h-4 w-4" /> Top Critical Vulnerabilities
            </h3>
            <Link to="/prioritization" className="text-[11px] text-cyan-400 hover:underline flex items-center gap-1 font-mono">
              View Priority Matrix <ArrowRight className="h-3 w-3" />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/80 text-slate-400">
                <tr>
                  <th className="p-2.5 rounded-l">CVE ID</th>
                  <th className="p-2.5">Affected System</th>
                  <th className="p-2.5">CVSS</th>
                  <th className="p-2.5">Priority</th>
                  <th className="p-2.5 rounded-r">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {topCritical.map(v => (
                  <tr key={v.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="p-2.5 font-mono text-cyan-400 font-bold whitespace-nowrap">{v.cve_id}</td>
                    <td className="p-2.5 text-slate-300 truncate max-w-[150px]">{v.product}</td>
                    <td className="p-2.5 font-mono text-slate-200 font-bold">{v.cvss_score.toFixed(1)}</td>
                    <td className="p-2.5 font-mono text-red-400 font-bold">{v.priority}</td>
                    <td className="p-2.5"><SeverityBadge severity={v.cvss_severity} size="sm" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Vulnerabilities Table (6 Cols) */}
        <div className="lg:col-span-6 bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-cyan-400" /> Recent Ingested Vulnerabilities
            </h3>
            <Link to="/management" className="text-[11px] text-cyan-400 hover:underline flex items-center gap-1 font-mono">
              All Records <ArrowRight className="h-3 w-3" />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/80 text-slate-400">
                <tr>
                  <th className="p-2.5 rounded-l">CVE ID</th>
                  <th className="p-2.5">Vulnerability Title</th>
                  <th className="p-2.5">Date</th>
                  <th className="p-2.5 rounded-r">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {recentVulns.map(v => (
                  <tr key={v.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="p-2.5 font-mono text-cyan-400 font-bold whitespace-nowrap">{v.cve_id}</td>
                    <td className="p-2.5 text-slate-300 truncate max-w-[170px]">{v.title}</td>
                    <td className="p-2.5 font-mono text-slate-400 text-[11px] whitespace-nowrap">{v.published_date}</td>
                    <td className="p-2.5"><SeverityBadge severity={v.cvss_severity} size="sm" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Recent Activity Section */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
        <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2 mb-4">
          <Clock className="h-4 w-4 text-purple-400" /> Recent Security Operations Activity
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {activity.slice(0, 5).map(item => (
            <div key={item.id} className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80 text-xs space-y-1">
              <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono">
                <span>{item.time}</span>
                <span className="text-cyan-400 uppercase">{item.type}</span>
              </div>
              <p className="font-semibold text-slate-200 truncate">{item.action}</p>
              <p className="text-[11px] text-slate-400 font-mono truncate">{item.target}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default DashboardPage;
