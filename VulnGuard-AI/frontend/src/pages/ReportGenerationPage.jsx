import React, { useState } from 'react';
import { FileText, Download, CheckCircle2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { reportService } from '../services/api';

const ReportGenerationPage = () => {
  const [reportType, setReportType] = useState('full_assessment');
  const [format, setFormat] = useState('pdf');
  const [generating, setGenerating] = useState(false);
  const [generatedReport, setGeneratedReport] = useState(null);

  const handleGenerate = async (e) => {
    e.preventDefault();
    setGenerating(true);
    setGeneratedReport(null);
    try {
      const res = await reportService.generate({
        report_type: reportType,
        format: format,
      });
      if (res.success) {
        setGeneratedReport(res.data);
        toast.success(`${format.toUpperCase()} Security Report successfully generated!`);
      } else {
        toast.error(res.message || 'Report generation failed');
      }
    } catch (err) {
      toast.error('Error generating report: ' + err.message);
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Security Assessment Report Generator
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Generate formal enterprise cybersecurity assessment reports in PDF, Microsoft Excel (.xlsx), or CSV format.
        </p>
      </div>

      <form onSubmit={handleGenerate} className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-6">
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 font-bold mb-2">
            Assessment Report Scope
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {[
              { id: 'full_assessment', name: 'Comprehensive Full Assessment', desc: 'All active vulnerabilities with multi-factor risk scores' },
              { id: 'severity_summary', name: 'Executive Severity Summary', desc: 'High-level severity breakdown and metrics overview' },
              { id: 'priority', name: 'P1-P4 Prioritization Matrix', desc: 'Ranked triage schedule for remediation teams' },
              { id: 'remediation', name: 'Remediation Action Plan', desc: 'Technical guidance, CWE mitigation steps, and SLA targets' },
            ].map((t) => (
              <label
                key={t.id}
                className={`p-4 rounded-lg border cursor-pointer transition-all flex flex-col justify-between ${
                  reportType === t.id
                    ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-300'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-bold text-slate-200">{t.name}</span>
                  <input
                    type="radio"
                    name="reportType"
                    value={t.id}
                    checked={reportType === t.id}
                    onChange={(e) => setReportType(e.target.value)}
                    className="accent-cyan-400"
                  />
                </div>
                <p className="text-[11px] text-slate-400">{t.desc}</p>
              </label>
            ))}
          </div>
        </div>

        {/* Format Selection */}
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 font-bold mb-2">
            Export Format
          </label>
          <div className="flex gap-4">
            {['pdf', 'excel', 'csv'].map((fmt) => (
              <label
                key={fmt}
                className={`px-5 py-3 rounded-lg border cursor-pointer font-mono font-bold text-xs uppercase flex items-center gap-2 ${
                  format === fmt
                    ? 'bg-cyan-500/15 border-cyan-500 text-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.2)]'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <input
                  type="radio"
                  name="format"
                  value={fmt}
                  checked={format === fmt}
                  onChange={(e) => setFormat(e.target.value)}
                  className="hidden"
                />
                <span>.{fmt === 'excel' ? 'xlsx' : fmt}</span>
              </label>
            ))}
          </div>
        </div>

        <button
          type="submit"
          disabled={generating}
          className="w-full sm:w-auto px-6 py-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-extrabold text-xs uppercase tracking-wider transition-all disabled:opacity-50 cursor-pointer flex items-center justify-center gap-2"
        >
          <FileText className="h-4 w-4" />
          {generating ? 'Compiling Security Assessment...' : 'Generate Downloadable Report'}
        </button>
      </form>

      {/* Download Action Box */}
      {generatedReport && (
        <div className="bg-slate-900/80 border border-emerald-500/30 rounded-xl p-6 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-3 rounded-lg bg-emerald-500/10 text-emerald-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <div>
              <p className="text-xs font-bold text-slate-100">{generatedReport.title || 'Security Report'}</p>
              <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                Ready for download • Format: {generatedReport.file_format?.toUpperCase()} • Size: {(generatedReport.file_size / 1024).toFixed(1)} KB
              </p>
            </div>
          </div>
          <a
            href={reportService.getDownloadUrl(generatedReport.id)}
            download
            className="px-5 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-black font-bold text-xs uppercase tracking-wider inline-flex items-center gap-2 transition-all cursor-pointer"
          >
            <Download className="h-4 w-4" />
            Download File
          </a>
        </div>
      )}
    </div>
  );
};

export default ReportGenerationPage;
