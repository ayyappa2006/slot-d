import React from 'react';
import { HelpCircle, Terminal, BookOpen, ShieldCheck } from 'lucide-react';

const HelpPage = () => {
  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Documentation & Operating Manual
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Quick start instructions and system workflows for VulnGuard AI operators.
        </p>
      </div>

      <div className="space-y-4">
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
          <h3 className="text-xs font-bold text-cyan-400 uppercase font-mono mb-2 flex items-center gap-2">
            <BookOpen className="h-4 w-4" /> 1. Threat Data Ingestion
          </h3>
          <p className="text-xs text-slate-300 leading-relaxed">
            Navigate to <strong>Fetch Feeds</strong> to query live records from NIST NVD API v2.0. Vulnerabilities are automatically enriched with exploit prediction probability from FIRST.org (EPSS) and tagged against known actively exploited vulnerabilities from CISA KEV.
          </p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
          <h3 className="text-xs font-bold text-cyan-400 uppercase font-mono mb-2 flex items-center gap-2">
            <Terminal className="h-4 w-4" /> 2. AI Severity Classification
          </h3>
          <p className="text-xs text-slate-300 leading-relaxed">
            Use the <strong>AI Severity Prediction</strong> tab to classify vulnerability text into LOW, MEDIUM, HIGH, or CRITICAL. The classifier relies entirely on lexical markers and n-grams without using CVSS scores as inputs to avoid data leakage.
          </p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5">
          <h3 className="text-xs font-bold text-cyan-400 uppercase font-mono mb-2 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4" /> 3. Prioritization & Reports
          </h3>
          <p className="text-xs text-slate-300 leading-relaxed">
            The <strong>Risk Prioritization (P1-P4)</strong> matrix computes multi-factor urgency based on CVSS (30%), EPSS (25%), ML Inference (25%), CISA KEV presence (+15%), and Asset Criticality (5%). Then visit <strong>Generate Assessment</strong> to produce formal PDF, Excel, or CSV documentation.
          </p>
        </div>
      </div>
    </div>
  );
};

export default HelpPage;
