import React from 'react';
import { 
  ShieldAlert, 
  BrainCircuit, 
  Layers, 
  Cpu, 
  Code2, 
  Database, 
  FileCheck, 
  Sparkles,
  CheckCircle2,
  Terminal
} from 'lucide-react';

const AboutPage = () => {
  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          About VulnGuard AI
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Final-Year B.Tech Computer Science and Engineering Capstone Project.
        </p>
      </div>

      {/* Main Capstone Overview Card */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-6 shadow-xl">
        {/* Project Title Banner */}
        <div className="p-4 rounded-xl bg-gradient-to-r from-cyan-950/40 via-slate-950 to-purple-950/40 border border-cyan-500/30 space-y-1.5">
          <span className="text-[10px] font-mono uppercase tracking-widest text-cyan-400 font-bold block">
            OFFICIAL CAPSTONE PROJECT TITLE
          </span>
          <h2 className="text-lg font-bold text-white">
            Intelligent Vulnerability Severity Prediction and Automated Security Assessment Framework
          </h2>
          <p className="text-xs font-mono text-purple-300">Application Name: VulnGuard AI</p>
        </div>

        {/* Project Description */}
        <div className="space-y-2">
          <h3 className="text-xs font-mono uppercase text-slate-300 font-bold flex items-center gap-2">
            <Terminal className="h-4 w-4 text-cyan-400" /> Project Description
          </h3>
          <p className="text-xs text-slate-300 leading-relaxed p-4 bg-slate-950 rounded-lg border border-slate-800">
            This project collects vulnerability information from public security sources, preprocesses the collected data, predicts vulnerability severity using Machine Learning, prioritizes security risks, and generates remediation reports.
          </p>
        </div>

        {/* 3 Core Project Modules */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono uppercase text-slate-300 font-bold flex items-center gap-2">
            <Layers className="h-4 w-4 text-purple-400" /> Project Modules
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Module 1 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
              <div className="flex items-center gap-2">
                <span className="h-6 w-6 rounded-md bg-cyan-500/20 text-cyan-400 font-mono text-xs font-bold flex items-center justify-center">
                  1
                </span>
                <h4 className="text-xs font-bold text-slate-200">Vulnerability Data Collection</h4>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Connects to the NIST National Vulnerability Database (NVD API v2.0), FIRST.org EPSS exploit metrics, CISA Known Exploited Vulnerabilities (KEV) catalog, and CSV imports.
              </p>
            </div>

            {/* Module 2 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
              <div className="flex items-center gap-2">
                <span className="h-6 w-6 rounded-md bg-purple-500/20 text-purple-400 font-mono text-xs font-bold flex items-center justify-center">
                  2
                </span>
                <h4 className="text-xs font-bold text-slate-200">Severity Prediction</h4>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Applies Machine Learning text classification (TF-IDF vectorizer + Logistic Regression / Random Forest) to predict severity (LOW, MEDIUM, HIGH, CRITICAL) without CVSS target leakage.
              </p>
            </div>

            {/* Module 3 */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
              <div className="flex items-center gap-2">
                <span className="h-6 w-6 rounded-md bg-orange-500/20 text-orange-400 font-mono text-xs font-bold flex items-center justify-center">
                  3
                </span>
                <h4 className="text-xs font-bold text-slate-200">Prioritization & Reports</h4>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Computes multi-factor risk scores (P1 Immediate through P4 Low priority tiers), maps Top 25 CWE remediation countermeasures, and compiles exportable PDF, CSV, and Excel assessment reports.
              </p>
            </div>
          </div>
        </div>

        {/* Technologies Stack */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono uppercase text-slate-300 font-bold flex items-center gap-2">
            <Cpu className="h-4 w-4 text-cyan-400" /> Technologies Used
          </h3>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            {[
              { name: "Python", category: "Backend Core", color: "text-blue-400" },
              { name: "Flask", category: "REST API Framework", color: "text-slate-200" },
              { name: "Machine Learning", category: "TF-IDF + Classifiers", color: "text-purple-400" },
              { name: "React.js", category: "Frontend Dashboard", color: "text-cyan-400" },
              { name: "Database", category: "Relational ORM Storage", color: "text-emerald-400" },
            ].map(tech => (
              <div key={tech.name} className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-center space-y-0.5">
                <p className={`font-mono font-bold text-xs ${tech.color}`}>{tech.name}</p>
                <p className="text-[10px] text-slate-500">{tech.category}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Capstone Reviewer Note */}
        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800/80 text-xs text-slate-400 space-y-1">
          <div className="flex items-center gap-1.5 text-cyan-400 font-mono font-bold text-xs">
            <CheckCircle2 className="h-4 w-4" /> Capstone Presentation Ready
          </div>
          <p className="leading-relaxed text-[11px]">
            This frontend prototype allows full interactive demonstration of all three modules, complete with realistic sample data, live charts, simulated ML severity inference, and downloadable security reports.
          </p>
        </div>
      </div>
    </div>
  );
};

export default AboutPage;
