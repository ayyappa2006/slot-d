import React from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import { 
  ShieldAlert, 
  LayoutDashboard, 
  DownloadCloud, 
  BrainCircuit, 
  Layers, 
  AlertTriangle, 
  CheckCircle2, 
  FileText, 
  Info, 
  Settings, 
  LogOut,
  Sparkles
} from 'lucide-react';
import toast from 'react-hot-toast';
import { useVuln } from '../context/VulnContext';

const Sidebar = () => {
  const navigate = useNavigate();
  const { logout } = useVuln();

  const navItems = [
    { name: '1. Dashboard', path: '/', icon: LayoutDashboard },
    { name: '2. Vulnerability Collection', path: '/collection', icon: DownloadCloud },
    { name: '3. AI Severity Prediction', path: '/prediction', icon: BrainCircuit },
    { name: '4. Vulnerability Management', path: '/management', icon: Layers },
    { name: '5. Risk Prioritization', path: '/prioritization', icon: AlertTriangle },
    { name: '6. Remediation', path: '/remediation', icon: CheckCircle2 },
    { name: '7. Report Generation', path: '/reports', icon: FileText },
    { name: '8. About Project', path: '/about', icon: Info },
    { name: '9. Settings', path: '/settings', icon: Settings },
  ];

  const handleLogout = () => {
    logout();
    toast.success('Logged out from demo session');
    navigate('/login');
  };

  return (
    <aside className="w-68 flex-shrink-0 bg-[#0c1222] border-r border-slate-800/90 flex flex-col h-screen sticky top-0 overflow-y-auto z-30 select-none">
      {/* Brand Header */}
      <div className="p-5 border-b border-slate-800/80 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-gradient-to-tr from-cyan-500 to-blue-600 text-black shadow-[0_0_18px_rgba(6,182,212,0.45)]">
            <ShieldAlert className="h-6 w-6 stroke-[2.3]" />
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <h1 className="font-extrabold text-base tracking-wide text-white">VulnGuard</h1>
              <span className="text-[10px] px-1.5 py-0.2 rounded bg-cyan-500/20 text-cyan-400 border border-cyan-500/40 font-mono font-bold">AI</span>
            </div>
            <p className="text-[10px] text-slate-400 tracking-wider font-mono">Security Framework</p>
          </div>
        </div>
      </div>

      {/* Demo Prototype Indicator Banner */}
      <div className="mx-4 mt-4 p-2.5 rounded-lg bg-gradient-to-r from-cyan-950/40 via-blue-950/30 to-purple-950/40 border border-cyan-500/20 flex items-center gap-2">
        <Sparkles className="h-4 w-4 text-cyan-400 flex-shrink-0" />
        <span className="text-[11px] text-cyan-300/90 font-medium leading-tight">
          Capstone Demo Prototype
        </span>
      </div>

      {/* Main Navigation (Items 1 through 9) */}
      <nav className="p-4 space-y-1.5 flex-1">
        <p className="px-3 text-[10px] font-mono tracking-widest text-slate-500 uppercase mb-2">
          SYSTEM MODULES
        </p>
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-medium transition-all duration-200 group ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/40 shadow-[0_0_15px_rgba(6,182,212,0.18)] font-semibold'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`
              }
            >
              <Icon className="h-4 w-4 transition-transform group-hover:scale-110 flex-shrink-0" />
              <span className="truncate">{item.name}</span>
            </NavLink>
          );
        })}

        {/* 10. Logout Button */}
        <div className="pt-2">
          <button
            onClick={handleLogout}
            className="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-medium text-red-400/90 hover:text-red-300 hover:bg-red-500/10 border border-transparent hover:border-red-500/20 transition-all cursor-pointer"
          >
            <LogOut className="h-4 w-4 flex-shrink-0" />
            <span>10. Logout</span>
          </button>
        </div>
      </nav>

      {/* Footer System Status */}
      <div className="p-4 border-t border-slate-800/80 bg-slate-950/50">
        <div className="flex items-center justify-between text-xs">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-emerald-400 animate-ping" />
            <span className="text-slate-400 font-mono text-[11px]">DEMO ACTIVE</span>
          </div>
          <span className="text-[10px] text-cyan-400 font-mono font-semibold">B.Tech CSE</span>
        </div>
      </div>
    </aside>
  );
};

export default Sidebar;
