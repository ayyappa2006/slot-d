import React from 'react';

const StatCard = ({ title, value, icon: Icon, color = 'cyan', subtitle, trend }) => {
  const colorMap = {
    cyan: {
      border: 'border-cyan-500/20 hover:border-cyan-500/50',
      text: 'text-cyan-400',
      bgIcon: 'bg-cyan-500/10 text-cyan-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(6,182,212,0.2)]',
    },
    red: {
      border: 'border-red-500/20 hover:border-red-500/50',
      text: 'text-red-400',
      bgIcon: 'bg-red-500/10 text-red-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(239,68,68,0.2)]',
    },
    orange: {
      border: 'border-orange-500/20 hover:border-orange-500/50',
      text: 'text-orange-400',
      bgIcon: 'bg-orange-500/10 text-orange-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(249,115,22,0.2)]',
    },
    yellow: {
      border: 'border-yellow-500/20 hover:border-yellow-500/50',
      text: 'text-yellow-400',
      bgIcon: 'bg-yellow-500/10 text-yellow-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(234,179,8,0.2)]',
    },
    emerald: {
      border: 'border-emerald-500/20 hover:border-emerald-500/50',
      text: 'text-emerald-400',
      bgIcon: 'bg-emerald-500/10 text-emerald-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(16,185,129,0.2)]',
    },
    purple: {
      border: 'border-purple-500/20 hover:border-purple-500/50',
      text: 'text-purple-400',
      bgIcon: 'bg-purple-500/10 text-purple-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(139,92,246,0.2)]',
    },
    blue: {
      border: 'border-blue-500/20 hover:border-blue-500/50',
      text: 'text-blue-400',
      bgIcon: 'bg-blue-500/10 text-blue-400',
      glow: 'group-hover:shadow-[0_0_25px_rgba(59,130,246,0.2)]',
    },
  };

  const scheme = colorMap[color] || colorMap.cyan;

  return (
    <div className={`group relative overflow-hidden rounded-xl bg-slate-900/80 p-5 backdrop-blur-md border ${scheme.border} transition-all duration-300 ${scheme.glow}`}>
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
        {Icon && (
          <div className={`rounded-lg p-2.5 ${scheme.bgIcon} transition-transform group-hover:scale-110`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
      <div className="mt-3 flex items-baseline gap-2">
        <span className={`text-3xl font-extrabold tracking-tight ${scheme.text}`}>{value}</span>
        {trend && <span className="text-xs text-slate-400">{trend}</span>}
      </div>
      {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
      <div className={`absolute bottom-0 left-0 right-0 h-0.5 bg-gradient-to-r from-transparent via-${color}-500/40 to-transparent opacity-0 group-hover:opacity-100 transition-opacity`} />
    </div>
  );
};

export default StatCard;
