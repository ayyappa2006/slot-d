import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Sparkles, Terminal, LogOut } from 'lucide-react';
import toast from 'react-hot-toast';
import { useVuln } from '../context/VulnContext';

const Header = () => {
  const navigate = useNavigate();
  const { currentUser, logout, resetToDefaults } = useVuln();

  const handleLogout = () => {
    logout();
    toast.success('Signed out of demo console');
    navigate('/login');
  };

  const handleReset = () => {
    resetToDefaults();
    toast.success('Sample dataset restored to initial state');
  };

  return (
    <header className="h-16 bg-[#0c1222]/95 backdrop-blur-md border-b border-slate-800/80 px-6 flex items-center justify-between sticky top-0 z-20">
      {/* Title & Telemetry Pills */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 font-mono">
          <Terminal className="h-3.5 w-3.5 text-cyan-400" />
          <span className="hidden sm:inline text-slate-400">MODE:</span>
          <span className="text-cyan-400 font-semibold">INTERACTIVE_SAMPLE_PROTOTYPE</span>
        </div>

        <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-purple-500/10 border border-purple-500/30 text-purple-300 text-xs font-mono">
          <Sparkles className="h-3 w-3 text-purple-400" />
          <span>Simulated ML Inference Engine</span>
        </div>
      </div>

      {/* Operator controls */}
      <div className="flex items-center gap-4">
        {/* Reset sample data button */}
        <button
          onClick={handleReset}
          className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 text-[11px] font-mono text-slate-300 border border-slate-700 transition-colors cursor-pointer"
          title="Restore original 20 sample CVEs"
        >
          Reset Demo Data
        </button>

        <div className="h-5 w-px bg-slate-800 hidden sm:block" />

        {/* User Identity Pill */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2.5">
            <div className="h-8 w-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 font-bold text-xs uppercase">
              {currentUser.username?.[0] || 'A'}
            </div>
            <div className="hidden sm:block text-left">
              <p className="text-xs font-semibold text-slate-200">{currentUser.username}</p>
              <p className="text-[10px] text-cyan-400/90 font-mono">Capstone Evaluator</p>
            </div>
          </div>

          <button
            onClick={handleLogout}
            className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 hover:text-red-400 hover:border-red-500/30 transition-colors cursor-pointer"
            title="Logout"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </header>
  );
};

export default Header;
