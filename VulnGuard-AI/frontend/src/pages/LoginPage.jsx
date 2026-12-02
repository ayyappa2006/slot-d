import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert, Lock, Mail, ArrowRight, Sparkles, CheckCircle2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { useVuln } from '../context/VulnContext';

const LoginPage = () => {
  const navigate = useNavigate();
  const { login } = useVuln();
  const [email, setEmail] = useState('evaluator@capstone.edu');
  const [password, setPassword] = useState('demo123');

  const handleLogin = (e) => {
    e.preventDefault();
    login({ username: email.split('@')[0] || 'Evaluator', email, role: 'Security Evaluator' });
    toast.success('Authorized to VulnGuard AI Security Console');
    navigate('/');
  };

  const handleDemoLogin = () => {
    login({ username: 'Evaluator_Lead', email: 'evaluator@capstone.edu', role: 'Lead Capstone Reviewer' });
    toast.success('Instant Demo Access Granted! Welcome to VulnGuard AI.');
    navigate('/');
  };

  return (
    <div className="min-h-screen bg-[#070b14] flex items-center justify-center p-4 relative overflow-hidden font-sans">
      {/* Background glow effects */}
      <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-1/4 right-1/4 w-96 h-96 bg-purple-600/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute top-1/2 right-1/3 w-80 h-80 bg-blue-600/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md relative z-10">
        {/* Application Logo & Title */}
        <div className="text-center mb-8">
          <div className="inline-flex p-3.5 rounded-2xl bg-gradient-to-tr from-cyan-500 via-blue-600 to-purple-600 text-black shadow-[0_0_30px_rgba(6,182,212,0.45)] mb-4">
            <ShieldAlert className="h-9 w-9 stroke-[2.3]" />
          </div>
          <div className="flex items-center justify-center gap-2">
            <h1 className="text-3xl font-extrabold text-white tracking-tight">VulnGuard</h1>
            <span className="text-sm px-2 py-0.5 rounded-md bg-cyan-500/20 text-cyan-400 border border-cyan-500/40 font-mono font-bold">
              AI
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1.5 uppercase tracking-widest font-mono">
            Intelligent Vulnerability Severity Prediction & Security Assessment
          </p>
          <div className="mt-3 inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-slate-900 border border-slate-800 text-[11px] text-cyan-400/90 font-mono">
            <Sparkles className="h-3.5 w-3.5" /> Final-Year Capstone Demo Prototype
          </div>
        </div>

        {/* Login Card */}
        <div className="bg-slate-900/85 backdrop-blur-xl border border-slate-800/90 rounded-2xl p-8 shadow-2xl space-y-6">
          <div>
            <h2 className="text-lg font-bold text-slate-100">Security Analyst Sign In</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Access the interactive vulnerability assessment dashboard.
            </p>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5 uppercase font-mono">
                Email Address
              </label>
              <div className="relative">
                <Mail className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@domain.com"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition-colors"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5 uppercase font-mono">
                Password
              </label>
              <div className="relative">
                <Lock className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition-colors"
                />
              </div>
            </div>

            <button
              type="submit"
              className="w-full bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-black font-bold py-2.5 px-4 rounded-xl flex items-center justify-center gap-2 text-sm shadow-[0_0_20px_rgba(6,182,212,0.3)] transition-all cursor-pointer"
            >
              Sign In
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>

          {/* Quick Demo Login Option */}
          <div className="relative">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-slate-800"></div>
            </div>
            <div className="relative flex justify-center text-xs uppercase font-mono">
              <span className="bg-[#111827] px-3 text-slate-500">Evaluation Mode</span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleDemoLogin}
            className="w-full py-2.5 px-4 rounded-xl bg-purple-600/20 hover:bg-purple-600/30 text-purple-300 hover:text-white border border-purple-500/40 hover:border-purple-500 font-bold text-xs uppercase tracking-wider flex items-center justify-center gap-2 transition-all cursor-pointer shadow-[0_0_15px_rgba(139,92,246,0.2)]"
          >
            <Sparkles className="h-4 w-4 text-purple-400" />
            Instant Demo Login (1-Click Access)
          </button>

          <div className="p-3 rounded-xl bg-slate-950 border border-slate-800/80 text-xs space-y-1">
            <p className="text-[11px] font-mono text-cyan-400 font-bold flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5" /> SAMPLE PROTOTYPE ACTIVE
            </p>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              No backend or credentials required. Click "Instant Demo Login" to test all interactive pages and features.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LoginPage;
