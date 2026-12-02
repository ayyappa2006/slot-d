import React from 'react';

export const LoadingSpinner = ({ text = 'Loading cyber telemetry...' }) => (
  <div className="flex flex-col items-center justify-center p-12 text-center">
    <div className="relative">
      <div className="h-12 w-12 rounded-full border-2 border-cyan-500/20 border-t-cyan-400 animate-spin" />
      <div className="absolute inset-0 flex items-center justify-center">
        <div className="h-4 w-4 rounded-full bg-cyan-400/30 animate-pulse" />
      </div>
    </div>
    {text && <p className="mt-4 text-xs font-mono text-cyan-400/80 tracking-wider uppercase animate-pulse">{text}</p>}
  </div>
);

export const EmptyState = ({ title = 'No records found', message = 'No data matching current criteria.', icon: Icon, action }) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-12 text-center">
    {Icon && (
      <div className="mb-4 rounded-full bg-slate-800/60 p-4 text-slate-500">
        <Icon className="h-8 w-8" />
      </div>
    )}
    <h3 className="text-sm font-semibold text-slate-300">{title}</h3>
    <p className="mt-1 max-w-sm text-xs text-slate-500">{message}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);
