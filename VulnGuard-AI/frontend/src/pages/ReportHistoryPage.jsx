import React, { useEffect, useState } from 'react';
import { Download, Trash2, FileText } from 'lucide-react';
import toast from 'react-hot-toast';
import { reportService } from '../services/api';
import { LoadingSpinner, EmptyState } from '../components/UiState';

const ReportHistoryPage = () => {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);

  const fetchReports = async () => {
    try {
      const res = await reportService.getReports();
      if (res.success) {
        setReports(res.data || []);
      }
    } catch (err) {
      toast.error('Failed to load reports archive: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchReports();
  }, []);

  const handleDelete = async (id) => {
    if (!window.confirm('Delete this report?')) return;
    try {
      const res = await reportService.delete(id);
      if (res.success) {
        toast.success('Report removed');
        setReports(reports.filter((r) => r.id !== id));
      }
    } catch (err) {
      toast.error('Delete failed');
    }
  };

  if (loading) return <LoadingSpinner text="Retrieving generated reports archive..." />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Generated Security Assessment Archive
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Historical repository of compiled PDF, Excel, and CSV security audits.
        </p>
      </div>

      <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
        {reports.length === 0 ? (
          <EmptyState title="No Reports Found" message="Generate a report from the Security Assessment Generator." icon={FileText} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-3.5">Report Title</th>
                  <th className="p-3.5">Format</th>
                  <th className="p-3.5">Type</th>
                  <th className="p-3.5">Generated On</th>
                  <th className="p-3.5">Size</th>
                  <th className="p-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {reports.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="p-3.5 font-bold text-slate-200 font-sans">{r.title}</td>
                    <td className="p-3.5">
                      <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 font-bold uppercase text-[10px]">
                        .{r.file_format}
                      </span>
                    </td>
                    <td className="p-3.5 text-slate-400">{r.report_type}</td>
                    <td className="p-3.5 text-slate-400 text-[11px]">
                      {r.created_at ? r.created_at.substring(0, 19).replace('T', ' ') : 'N/A'}
                    </td>
                    <td className="p-3.5 text-slate-400">
                      {r.file_size ? `${(r.file_size / 1024).toFixed(1)} KB` : 'N/A'}
                    </td>
                    <td className="p-3.5 text-right space-x-2">
                      <a
                        href={reportService.getDownloadUrl(r.id)}
                        download
                        className="inline-block p-1.5 rounded bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20 transition-colors"
                        title="Download"
                      >
                        <Download className="h-3.5 w-3.5" />
                      </a>
                      <button
                        onClick={() => handleDelete(r.id)}
                        className="p-1.5 rounded bg-red-500/10 text-red-400 hover:bg-red-500/20 transition-colors cursor-pointer"
                        title="Delete"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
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

export default ReportHistoryPage;
