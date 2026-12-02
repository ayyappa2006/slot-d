import React, { useState } from 'react';
import { useLocation } from 'react-router-dom';
import { 
  BrainCircuit, 
  Zap, 
  Sparkles, 
  AlertTriangle, 
  CheckCircle2, 
  ShieldCheck, 
  Flame, 
  Info,
  Clock
} from 'lucide-react';
import toast from 'react-hot-toast';
import SeverityBadge from '../components/SeverityBadge';
import { useVuln } from '../context/VulnContext';

const PredictionPage = () => {
  const location = useLocation();
  const { vulnerabilities, predictSeverity, predictions } = useVuln();

  // Three input methods
  const [selectedVulnId, setSelectedVulnId] = useState('');
  const [cveId, setCveId] = useState(location.state?.cveId || '');
  const [description, setDescription] = useState(
    location.state?.text ||
    "A remote code execution vulnerability in the authentication subsystem allows unauthenticated remote attackers to send crafted serialized payload packets and execute arbitrary system shell commands with root privileges."
  );

  const [isPredicting, setIsPredicting] = useState(false);
  const [predictionResult, setPredictionResult] = useState(null);

  // Handle dropdown selection
  const handleSelectVuln = (e) => {
    const id = parseInt(e.target.value);
    setSelectedVulnId(e.target.value);
    const found = vulnerabilities.find(v => v.id === id);
    if (found) {
      setCveId(found.cve_id);
      setDescription(found.description);
    }
  };

  // Handle PREDICT SEVERITY button click
  const handlePredict = (e) => {
    e.preventDefault();
    if (!description.trim()) {
      toast.error('Please enter a vulnerability description');
      return;
    }

    setIsPredicting(true);
    setTimeout(() => {
      setIsPredicting(false);
      const res = predictSeverity(description, cveId);
      setPredictionResult(res);
      toast.success(`Severity Predicted: ${res.predicted_severity} (${(res.confidence * 100).toFixed(1)}% Confidence)`);
    }, 600);
  };

  const probs = predictionResult?.probabilities || {
    CRITICAL: 0.945,
    HIGH: 0.035,
    MEDIUM: 0.012,
    LOW: 0.008
  };

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Page Header */}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-xs px-2 py-0.5 rounded bg-purple-500/10 text-purple-400 border border-purple-500/30 font-mono font-bold">
            MODULE 2
          </span>
          <h1 className="text-xl font-bold text-white tracking-tight">
            AI Vulnerability Severity Prediction
          </h1>
        </div>
        <p className="text-xs text-slate-400 mt-1">
          Machine Learning severity classification framework utilizing natural language description tokens.
        </p>
      </div>

      {/* Demo Disclaimer Alert */}
      <div className="p-3.5 rounded-xl bg-purple-950/20 border border-purple-500/30 flex items-start gap-3 text-xs">
        <Sparkles className="h-5 w-5 text-purple-400 flex-shrink-0 mt-0.5" />
        <div>
          <span className="font-bold text-purple-300 font-mono uppercase block mb-0.5">
            Simulated Prototype Inference Engine
          </span>
          <p className="text-slate-300 text-[11px] leading-relaxed">
            This module simulates how the final trained scikit-learn model (TF-IDF vectorizer + Logistic Regression / Random Forest) analyzes unstructured technical descriptions to classify risk into LOW, MEDIUM, HIGH, and CRITICAL categories without CVSS score leakage.
          </p>
        </div>
      </div>

      {/* Input Selection Form */}
      <form onSubmit={handlePredict} className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-4">
        {/* Method 1: Select an existing sample vulnerability */}
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 mb-1">
            Method 1: Select Existing Sample Vulnerability
          </label>
          <select
            value={selectedVulnId}
            onChange={handleSelectVuln}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono cursor-pointer"
          >
            <option value="">-- Choose from Sample Dataset --</option>
            {vulnerabilities.map(v => (
              <option key={v.id} value={v.id}>
                {v.cve_id} — {v.title} [{v.cvss_severity}]
              </option>
            ))}
          </select>
        </div>

        {/* Method 2: Enter CVE ID */}
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 mb-1">
            Method 2: Enter Specific CVE Identifier (Optional)
          </label>
          <input
            type="text"
            value={cveId}
            onChange={(e) => setCveId(e.target.value)}
            placeholder="e.g. CVE-2021-44228"
            className="w-full sm:w-1/2 bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          />
        </div>

        {/* Method 3: Paste Custom Vulnerability Description */}
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 mb-1">
            Method 3: Vulnerability Technical Description (Input Feature) *
          </label>
          <textarea
            required
            rows={4}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Paste vulnerability description, mechanics, affected memory boundaries, or network vectors..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 leading-relaxed focus:outline-none focus:border-cyan-500 font-sans"
          />
        </div>

        {/* Action Button: PREDICT SEVERITY */}
        <button
          type="submit"
          disabled={isPredicting}
          className="w-full py-3.5 rounded-xl bg-gradient-to-r from-cyan-500 via-blue-600 to-purple-600 hover:opacity-95 text-black font-extrabold text-xs tracking-wider uppercase transition-all shadow-[0_0_25px_rgba(6,182,212,0.4)] disabled:opacity-50 flex items-center justify-center gap-2 cursor-pointer font-mono"
        >
          <Zap className="h-4 w-4 fill-current" />
          {isPredicting ? 'Executing AI Inference Pipeline...' : 'PREDICT SEVERITY'}
        </button>
      </form>

      {/* Prediction Output Results Panel */}
      {predictionResult && (
        <div className="bg-slate-900/90 border border-cyan-500/40 rounded-xl p-6 space-y-6 shadow-2xl">
          {/* Header row with Severity & Confidence */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
            <div>
              <span className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                Predicted Severity Classification
              </span>
              <div className="flex items-center gap-3">
                <SeverityBadge severity={predictionResult.predicted_severity} size="lg" />
                <span className="text-sm font-mono text-slate-300">
                  Confidence: <span className="text-cyan-400 font-bold">{(predictionResult.confidence * 100).toFixed(1)}%</span>
                </span>
              </div>
            </div>

            <div className="text-right">
              <span className="text-[10px] font-mono text-slate-500 uppercase block">Model Architecture</span>
              <span className="text-xs font-semibold text-purple-400 font-mono">
                {predictionResult.model_name}
              </span>
            </div>
          </div>

          {/* Graphical Confidence & Probability Breakdown */}
          <div>
            <h4 className="text-xs font-mono text-slate-300 uppercase tracking-wider mb-3">
              Class Probability Distribution
            </h4>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              {[
                { label: 'CRITICAL', prob: probs.CRITICAL, color: 'text-red-400', bar: 'bg-red-500', border: 'border-red-500/30' },
                { label: 'HIGH', prob: probs.HIGH, color: 'text-orange-400', bar: 'bg-orange-500', border: 'border-orange-500/30' },
                { label: 'MEDIUM', prob: probs.MEDIUM, color: 'text-yellow-400', bar: 'bg-yellow-500', border: 'border-yellow-500/30' },
                { label: 'LOW', prob: probs.LOW, color: 'text-emerald-400', bar: 'bg-emerald-500', border: 'border-emerald-500/30' },
              ].map(c => (
                <div key={c.label} className={`p-3 rounded-lg bg-slate-950 border ${c.border} space-y-2`}>
                  <div className="flex justify-between items-center text-xs font-mono">
                    <span className={`font-bold ${c.color}`}>{c.label}</span>
                    <span className="text-slate-300 font-bold">{((c.prob || 0) * 100).toFixed(1)}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-900 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${c.bar}`}
                      style={{ width: `${Math.max((c.prob || 0) * 100, 3)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Analyzed Description Echo */}
          <div>
            <span className="text-[11px] font-mono uppercase text-slate-400 mb-1 block">
              Evaluated Vulnerability Description
            </span>
            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300 font-sans leading-relaxed">
              {predictionResult.input_text}
            </div>
          </div>

          {/* Risk Explanation */}
          <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
            <span className="text-[10px] font-mono uppercase text-cyan-400 font-bold flex items-center gap-1.5">
              <Info className="h-3.5 w-3.5" /> AI Risk Context Explanation
            </span>
            <p className="text-slate-300 leading-relaxed">{predictionResult.risk_explanation}</p>
          </div>

          {/* Recommended Security Actions */}
          <div className="p-4 rounded-lg bg-cyan-950/20 border border-cyan-500/20 text-xs space-y-2">
            <span className="text-[10px] font-mono uppercase text-cyan-400 font-bold flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5" /> Recommended Remediation Actions
            </span>
            <ul className="list-disc list-inside space-y-1 text-slate-300 leading-relaxed">
              {predictionResult.remediation_advice.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* Previous Simulated Inferences Log */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
          <Clock className="h-4 w-4 text-purple-400" /> Recent Prediction Logs
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/80 text-slate-400">
              <tr>
                <th className="p-2.5">Identifier</th>
                <th className="p-2.5">Excerpt</th>
                <th className="p-2.5">Severity</th>
                <th className="p-2.5">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {predictions.slice(0, 4).map(p => (
                <tr key={p.id} className="hover:bg-slate-800/30">
                  <td className="p-2.5 font-mono text-cyan-400 font-bold">{p.cve_id}</td>
                  <td className="p-2.5 text-slate-300 truncate max-w-xs">{p.input_text}</td>
                  <td className="p-2.5"><SeverityBadge severity={p.predicted_severity} size="sm" /></td>
                  <td className="p-2.5 font-mono text-slate-200">{(p.confidence * 100).toFixed(1)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default PredictionPage;
