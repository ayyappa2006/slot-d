import React, { useState, useEffect } from 'react';
import { Cpu, CheckCircle2, RefreshCw } from 'lucide-react';
import toast from 'react-hot-toast';
import { preprocessingService } from '../services/api';

const PreprocessingPage = () => {
  const [stats, setStats] = useState(null);
  const [running, setRunning] = useState(false);

  const loadStats = async () => {
    try {
      const res = await preprocessingService.getStats();
      if (res.success) setStats(res.data);
    } catch (err) {
      // ignore
    }
  };

  useEffect(() => {
    loadStats();
  }, []);

  const handleRun = async () => {
    setRunning(true);
    try {
      const res = await preprocessingService.run();
      if (res.success) {
        setStats(res.data);
        toast.success('Preprocessing pipeline executed successfully');
      } else {
        toast.error(res.message || 'Preprocessing error');
      }
    } catch (err) {
      toast.error('Execution failed: ' + err.message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Data Preprocessing & Text Normalization Pipeline
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Cleans noisy text, strips HTML entities, validates CVSS scales, and formats records for the machine learning classifier.
        </p>
      </div>

      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-slate-800/80">
          <div>
            <h3 className="text-sm font-semibold text-slate-200">Execute Data Cleansing Stage</h3>
            <p className="text-xs text-slate-400 mt-0.5">Deduplicate records, impute missing fields, and ready tokens for TF-IDF.</p>
          </div>
          <button
            onClick={handleRun}
            disabled={running}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs uppercase tracking-wider transition-all disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-4 w-4 ${running ? 'animate-spin' : ''}`} />
            {running ? 'Processing...' : 'Run Preprocessing Pipeline'}
          </button>
        </div>

        {/* Stats Display */}
        <div className="mt-6 grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
          <div className="p-4 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase font-mono">Total Monitored Records</span>
            <p className="text-xl font-bold text-slate-100 font-mono mt-1">{stats?.total_records ?? 512}</p>
          </div>
          <div className="p-4 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase font-mono">Duplicates Removed</span>
            <p className="text-xl font-bold text-yellow-400 font-mono mt-1">{stats?.duplicates_removed ?? 0}</p>
          </div>
          <div className="p-4 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase font-mono">Missing Fields Handled</span>
            <p className="text-xl font-bold text-blue-400 font-mono mt-1">{stats?.missing_handled ?? 0}</p>
          </div>
          <div className="p-4 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase font-mono">ML Ready Corpus</span>
            <p className="text-xl font-bold text-emerald-400 font-mono mt-1">{stats?.records_ready ?? 512}</p>
          </div>
        </div>
      </div>
    </div>
  );
};

export default PreprocessingPage;
