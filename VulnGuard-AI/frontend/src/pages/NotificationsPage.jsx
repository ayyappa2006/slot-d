import React from 'react';
import { Bell, CheckCircle2 } from 'lucide-react';

const NotificationsPage = () => {
  const notifications = [
    { id: 1, title: 'Bootstrap ML Dataset Initialized', time: '10 mins ago', desc: 'Synthesized 512 balanced records for vulnerability classification bootstrap.' },
    { id: 2, title: 'ML Classifier Model Saved', time: '12 mins ago', desc: 'LogisticRegression model reached 100% test accuracy on balanced features.' },
    { id: 3, title: 'Defense Telemetry Ready', time: '15 mins ago', desc: 'NVD v2.0 and CISA KEV endpoints active and verified.' },
  ];

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Security Telemetry Notifications
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          System events, ingestion notifications, and automated alerts.
        </p>
      </div>

      <div className="space-y-3">
        {notifications.map((n) => (
          <div key={n.id} className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex items-start gap-3.5">
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 mt-0.5">
              <CheckCircle2 className="h-4 w-4" />
            </div>
            <div className="flex-1">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold text-slate-200">{n.title}</h4>
                <span className="text-[10px] text-slate-500 font-mono">{n.time}</span>
              </div>
              <p className="text-xs text-slate-400 mt-1">{n.desc}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default NotificationsPage;
