import React, { useState } from 'react';
import { User, Shield, Save } from 'lucide-react';
import toast from 'react-hot-toast';

const ProfilePage = () => {
  const rawUser = localStorage.getItem('vulnguard_user');
  const initial = rawUser ? JSON.parse(rawUser) : { username: 'admin', email: 'admin@vulnguard.security', full_name: 'Lead Security Operator' };
  const [profile, setProfile] = useState(initial);

  const handleSave = (e) => {
    e.preventDefault();
    localStorage.setItem('vulnguard_user', JSON.stringify(profile));
    toast.success('Analyst profile preferences updated');
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Security Analyst Profile
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Authorized operator credentials and notification preferences.
        </p>
      </div>

      <form onSubmit={handleSave} className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-4">
        <div>
          <label className="block text-xs font-mono uppercase text-slate-400 mb-1">Username</label>
          <input
            type="text"
            disabled
            value={profile.username || 'admin'}
            className="w-full bg-slate-950/50 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-400 font-mono"
          />
        </div>

        <div>
          <label className="block text-xs font-mono uppercase text-slate-400 mb-1">Full Operator Name</label>
          <input
            type="text"
            value={profile.full_name || ''}
            onChange={(e) => setProfile({ ...profile, full_name: e.target.value })}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div>
          <label className="block text-xs font-mono uppercase text-slate-400 mb-1">Email Coordinates</label>
          <input
            type="email"
            value={profile.email || ''}
            onChange={(e) => setProfile({ ...profile, email: e.target.value })}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <button
          type="submit"
          className="inline-flex items-center gap-2 px-5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs uppercase tracking-wider transition-all cursor-pointer"
        >
          <Save className="h-4 w-4" /> Save Profile
        </button>
      </form>
    </div>
  );
};

export default ProfilePage;
