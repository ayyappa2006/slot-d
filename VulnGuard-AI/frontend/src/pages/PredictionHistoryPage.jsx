import React, { useEffect, useState } from 'react';
import { History, Eye } from 'lucide-react';
import toast from 'react-hot-toast';
import { mlService } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import { LoadingSpinner, EmptyState } from '../components/UiState';

const PredictionHistoryPage = () => {
  const [predictions, setPredictions] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchHistory = async () => {
      try {
        const res = await mlService.getPredictions({ per_page: 50 });
        if (res.success) {
          setPredictions(res.data || []);
        }
      } catch (err) {
        toast.error('Failed to load history: ' + err.message);
      } finally {
        setLoading(false);
      }
    };
    fetchHistory();
  }, []);

  if (loading) return <LoadingSpinner text="Retrieving inference logs..." />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          AI Severity Prediction Audit Trail
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Historical record of all machine learning inference runs, calculated probabilities, and confidence scores.
        </p>
      </div>

      <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
        {predictions.length === 0 ? (
          <EmptyState title="No Predictions Logged" message="Run a prediction in the AI Severity Prediction tab to generate logs." icon={History} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 text-slate-400 font-mono border-b border-slate-800">
                <tr>
                  <th className="p-3.5">Timestamp</th>
                  <th className="p-3.5">CVE Identifier</th>
                  <th className="p-3.5">Input Description Excerpt</th>
                  <th className="p-3.5">Predicted Severity</th>
                  <th className="p-3.5">Confidence</th>
                  <th className="p-3.5">Model Engine</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {predictions.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="p-3.5 text-slate-400 text-[11px] whitespace-nowrap">
                      {p.created_at ? p.created_at.substring(0, 19).replace('T', ' ') : 'Just now'}
                    </td>
                    <td className="p-3.5 text-cyan-400 font-bold">{p.cve_id || 'Custom Input'}</td>
                    <td className="p-3.5 text-slate-300 font-sans truncate max-w-xs">{p.input_text || p.description}</td>
                    <td className="p-3.5">
                      <SeverityBadge severity={p.predicted_severity} size="sm" />
                    </td>
                    <td className="p-3.5 text-slate-200">
                      {p.confidence ? `${(p.confidence * 100).toFixed(1)}%` : 'N/A'}
                    </td>
                    <td className="p-3.5 text-slate-400 text-[11px]">{p.model_name || 'LogisticRegression'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default PredictionHistoryPage;
