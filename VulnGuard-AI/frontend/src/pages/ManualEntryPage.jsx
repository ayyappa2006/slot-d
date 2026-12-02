import React, { useState } from 'react';
import { FilePlus, Save } from 'lucide-react';
import toast from 'react-hot-toast';
import { vulnService } from '../services/api';

const ManualEntryPage = () => {
  const [formData, setFormData] = useState({
    title: '',
    description: '',
    vendor: '',
    product: '',
    affected_versions: '',
    cvss_score: 7.5,
    cwe_id: 'CWE-89',
    attack_vector: 'NETWORK',
    notes: '',
  });
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await vulnService.createManual(formData);
      if (res.success) {
        toast.success('Custom vulnerability finding stored in database');
        setFormData({
          title: '',
          description: '',
          vendor: '',
          product: '',
          affected_versions: '',
          cvss_score: 5.0,
          cwe_id: '',
          attack_vector: 'NETWORK',
          notes: '',
        });
      } else {
        toast.error(res.message || 'Submission failed');
      }
    } catch (err) {
      toast.error('Error saving: ' + err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Manual Finding Registration
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Record zero-day discoveries, internal pentest findings, or private vulnerability disclosures.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">Vulnerability Title / Name</label>
          <input
            type="text"
            required
            value={formData.title}
            onChange={(e) => setFormData({ ...formData, title: e.target.value })}
            placeholder="e.g. Unauthenticated Remote Command Injection in Gateway Service"
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">Affected Vendor</label>
            <input
              type="text"
              value={formData.vendor}
              onChange={(e) => setFormData({ ...formData, vendor: e.target.value })}
              placeholder="e.g. Apache, Cisco, Internal"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">Product / Module</label>
            <input
              type="text"
              value={formData.product}
              onChange={(e) => setFormData({ ...formData, product: e.target.value })}
              placeholder="e.g. AuthServer Core"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">
              CVSS Base Score ({formData.cvss_score})
            </label>
            <input
              type="range"
              min="0.0"
              max="10.0"
              step="0.1"
              value={formData.cvss_score}
              onChange={(e) => setFormData({ ...formData, cvss_score: parseFloat(e.target.value) })}
              className="w-full accent-cyan-400 cursor-pointer mt-2"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">CWE Identifier</label>
            <input
              type="text"
              value={formData.cwe_id}
              onChange={(e) => setFormData({ ...formData, cwe_id: e.target.value })}
              placeholder="CWE-89, CWE-79..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">Attack Vector</label>
            <select
              value={formData.attack_vector}
              onChange={(e) => setFormData({ ...formData, attack_vector: e.target.value })}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              <option value="NETWORK">NETWORK (Remote)</option>
              <option value="ADJACENT_NETWORK">ADJACENT NETWORK</option>
              <option value="LOCAL">LOCAL (Host access)</option>
              <option value="PHYSICAL">PHYSICAL</option>
            </select>
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 uppercase font-mono mb-1">
            Technical Vulnerability Description
          </label>
          <textarea
            required
            rows={4}
            value={formData.description}
            onChange={(e) => setFormData({ ...formData, description: e.target.value })}
            placeholder="Detailed description of the vulnerability mechanism, trigger parameters, and system impact..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs uppercase tracking-wider transition-all cursor-pointer disabled:opacity-50"
        >
          <Save className="h-4 w-4" />
          {submitting ? 'Committing...' : 'Save Finding to Database'}
        </button>
      </form>
    </div>
  );
};

export default ManualEntryPage;
