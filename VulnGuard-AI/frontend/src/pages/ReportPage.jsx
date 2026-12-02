import React, { useState } from 'react';
import { 
  FileText, 
  Download, 
  CheckCircle2, 
  FileSpreadsheet, 
  Printer, 
  Layers, 
  Flame, 
  Clock,
  Sparkles,
  Eye,
  X
} from 'lucide-react';
import toast from 'react-hot-toast';
import { useVuln } from '../context/VulnContext';

const ReportPage = () => {
  const { vulnerabilities, reports, addReport, stats } = useVuln();

  // Selected options
  const [reportType, setReportType] = useState('complete');
  const [selectedVulnId, setSelectedVulnId] = useState(vulnerabilities[0]?.id || 1);
  const [format, setFormat] = useState('pdf');
  const [isGenerating, setIsGenerating] = useState(false);
  const [lastGenerated, setLastGenerated] = useState(null);
  const [downloadUrl, setDownloadUrl] = useState(null);
  const [downloadFilename, setDownloadFilename] = useState('');

  // Print / Preview Modal State
  const [previewReport, setPreviewReport] = useState(null);

  // Helper to build report content
  const buildReportData = (type, targetVuln, fileFormat) => {
    let title = "Complete Security Assessment Report";
    let recordsCount = vulnerabilities.length;
    let rows = vulnerabilities;

    if (type === 'individual') {
      title = `Vulnerability Profile: ${targetVuln.cve_id}`;
      recordsCount = 1;
      rows = [targetVuln];
    } else if (type === 'severity_summary') {
      title = "Executive Severity Distribution Summary";
      recordsCount = stats.total;
    } else if (type === 'prioritized') {
      title = "P1-P4 Risk Prioritized Triage Schedule";
      rows = [...vulnerabilities].sort((a, b) => b.risk_score - a.risk_score);
      recordsCount = rows.length;
    }

    const reportMeta = {
      id: `RPT-${Date.now().toString().slice(-6)}`,
      title,
      type,
      format: fileFormat,
      date: new Date().toISOString(),
      size: fileFormat === 'pdf' ? '128 KB' : fileFormat === 'xlsx' ? '54 KB' : '22 KB',
      records: recordsCount,
      rows,
      targetVuln
    };

    return reportMeta;
  };

  // Generate File Blob and URL
  const createDownloadBlob = (reportMeta) => {
    let content = "";
    let mimeType = "text/plain";
    let ext = reportMeta.format;
    let filename = `${reportMeta.title.replace(/[^a-zA-Z0-9]/g, '_')}_${reportMeta.id}.${ext}`;

    if (reportMeta.format === 'csv') {
      mimeType = "text/csv;charset=utf-8;";
      // Add UTF-8 BOM so Excel opens it with correct formatting
      content = "\uFEFFCVE_ID,Title,Vendor,Product,CVSS_Score,Severity,Priority,Status,Attack_Vector,CWE_ID,Description\n";
      reportMeta.rows.forEach(v => {
        const cleanDesc = (v.description || '').replace(/"/g, '""').replace(/(\r\n|\n|\r)/gm, ' ');
        content += `"${v.cve_id}","${v.title}","${v.vendor}","${v.product}",${v.cvss_score},"${v.cvss_severity}","${v.priority}","${v.status}","${v.attack_vector}","${v.cwe_id}","${cleanDesc}"\n`;
      });
    } else if (reportMeta.format === 'xlsx' || reportMeta.format === 'excel') {
      mimeType = "application/vnd.ms-excel;charset=utf-8;";
      content = "\uFEFFCVE ID\tVulnerability Title\tVendor\tProduct\tCVSS Score\tSeverity\tPriority\tStatus\tVector\tDescription\n";
      reportMeta.rows.forEach(v => {
        const cleanDesc = (v.description || '').replace(/(\r\n|\n|\r)/gm, ' ');
        content += `${v.cve_id}\t${v.title}\t${v.vendor}\t${v.product}\t${v.cvss_score}\t${v.cvss_severity}\t${v.priority}\t${v.status}\t${v.attack_vector}\t${cleanDesc}\n`;
      });
    } else {
      // PDF / Formatted Assessment Document (HTML printable/downloadable format)
      mimeType = "text/html;charset=utf-8;";
      filename = `${reportMeta.title.replace(/[^a-zA-Z0-9]/g, '_')}_${reportMeta.id}.html`;
      content = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${reportMeta.title} - VulnGuard AI</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 30px; color: #1e293b; background: #fff; }
    .header { border-bottom: 3px solid #0284c7; padding-bottom: 15px; margin-bottom: 25px; }
    h1 { margin: 0; color: #0f172a; font-size: 24px; }
    .subtitle { color: #64748b; font-size: 13px; margin-top: 5px; }
    .meta-box { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 15px; margin-bottom: 25px; display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; font-size: 12px; }
    .meta-item b { display: block; color: #475569; font-size: 10px; text-transform: uppercase; }
    table { width: 100%; border-collapse: collapse; margin-top: 15px; font-size: 11px; }
    th { background: #0f172a; color: #fff; text-align: left; padding: 10px; font-size: 11px; }
    td { padding: 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    tr:nth-child(even) { background: #f8fafc; }
    .badge-critical { color: #dc2626; font-weight: bold; }
    .badge-high { color: #ea580c; font-weight: bold; }
    .badge-medium { color: #d97706; font-weight: bold; }
    .badge-low { color: #16a34a; font-weight: bold; }
    .footer { margin-top: 40px; border-top: 1px solid #cbd5e1; padding-top: 15px; font-size: 11px; color: #94a3b8; text-align: center; }
    @media print { body { margin: 15px; } button { display: none; } }
  </style>
</head>
<body>
  <div class="header">
    <h1>VulnGuard AI — Security Assessment Report</h1>
    <div class="subtitle">Intelligent Vulnerability Severity Prediction and Automated Security Assessment Framework</div>
  </div>

  <div class="meta-box">
    <div class="meta-item"><b>Report Title</b> ${reportMeta.title}</div>
    <div class="meta-item"><b>Report ID</b> ${reportMeta.id}</div>
    <div class="meta-item"><b>Date Generated</b> ${new Date().toLocaleDateString()}</div>
    <div class="meta-item"><b>Total Records</b> ${reportMeta.records}</div>
  </div>

  <h3>Executive Telemetry Summary</h3>
  <p style="font-size: 12px; color: #475569;">
    Monitored Vulnerabilities: <b>${stats.total}</b> | 
    Critical (P1): <b style="color:#dc2626;">${stats.critical}</b> | 
    High (P2): <b style="color:#ea580c;">${stats.high}</b> | 
    Medium (P3): <b style="color:#d97706;">${stats.medium}</b> | 
    Low (P4): <b style="color:#16a34a;">${stats.low}</b>
  </p>

  <h3>Audit Findings & Vulnerability Profiles</h3>
  <table>
    <thead>
      <tr>
        <th>CVE ID</th>
        <th>Vulnerability Title</th>
        <th>Product</th>
        <th>CVSS</th>
        <th>Severity</th>
        <th>Priority</th>
        <th>Remediation Action</th>
      </tr>
    </thead>
    <tbody>
      ${reportMeta.rows.map(v => `
        <tr>
          <td><b>${v.cve_id}</b></td>
          <td>${v.title}</td>
          <td>${v.product}</td>
          <td><b>${v.cvss_score.toFixed(1)}</b></td>
          <td class="badge-${(v.cvss_severity || 'medium').toLowerCase()}">${v.cvss_severity}</td>
          <td><b>${v.priority}</b></td>
          <td style="font-size:10px; color:#475569;">${Array.isArray(v.remediation) ? v.remediation[0] : v.remediation}</td>
        </tr>
      `).join('')}
    </tbody>
  </table>

  <div class="footer">
    Generated by VulnGuard AI Platform • Confidential Cybersecurity Assessment • Capstone Prototype
  </div>
</body>
</html>`;
    }

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    return { blob, url, filename };
  };

  // Handle Form Submit (Generate & Download)
  const handleGenerate = (e) => {
    e.preventDefault();
    setIsGenerating(true);

    setTimeout(() => {
      setIsGenerating(false);

      const targetVuln = vulnerabilities.find(v => v.id === selectedVulnId) || vulnerabilities[0];
      const reportMeta = buildReportData(reportType, targetVuln, format);

      // Create blob & URL
      const { url, filename } = createDownloadBlob(reportMeta);

      // Update state
      addReport(reportMeta);
      setLastGenerated(reportMeta);
      setDownloadUrl(url);
      setDownloadFilename(filename);

      // Direct download trigger
      const link = document.createElement("a");
      link.href = url;
      link.setAttribute("download", filename);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);

      toast.success(`${format.toUpperCase()} Report downloaded successfully!`);
    }, 600);
  };

  // Open formatted Print/PDF Preview modal
  const handleOpenPreview = (report) => {
    setPreviewReport(report || lastGenerated);
  };

  // Print current preview
  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Page Header */}
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
          Security Assessment Report Generation
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Compile and export formal cybersecurity audit reports in PDF, Microsoft Excel (.xlsx), or CSV format.
        </p>
      </div>

      {/* Generation Configuration Card */}
      <form onSubmit={handleGenerate} className="bg-slate-900/80 border border-slate-800 rounded-xl p-6 space-y-6">
        {/* Step 1: Report Scope */}
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 font-bold mb-3">
            1. Select Report Type & Scope
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            {[
              {
                id: 'individual',
                name: 'Individual Vulnerability Report',
                desc: 'Detailed single-vulnerability profile with CWE analysis, attack vector metrics, and step-by-step remediation.'
              },
              {
                id: 'complete',
                name: 'Complete Assessment Report',
                desc: 'Comprehensive inventory of all tracked vulnerabilities, CVSS scores, and threat status across the infrastructure.'
              },
              {
                id: 'severity_summary',
                name: 'Severity Summary Report',
                desc: 'Executive telemetry breakdown highlighting distribution across Critical, High, Medium, and Low risk tiers.'
              },
              {
                id: 'prioritized',
                name: 'Prioritized Vulnerability Report',
                desc: 'Triage schedule ranked by multi-factor algorithmic risk scores (P1 Immediate through P4 Low priority).'
              },
            ].map(t => (
              <label
                key={t.id}
                className={`p-4 rounded-xl border cursor-pointer transition-all flex flex-col justify-between ${
                  reportType === t.id
                    ? 'bg-cyan-500/10 border-cyan-500/50 text-cyan-300 shadow-[0_0_15px_rgba(6,182,212,0.15)]'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between mb-1.5">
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
                <p className="text-[11px] text-slate-400 leading-relaxed">{t.desc}</p>
              </label>
            ))}
          </div>
        </div>

        {/* Step 1.5: If individual, select vulnerability */}
        {reportType === 'individual' && (
          <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <label className="block text-xs font-mono uppercase text-cyan-400 font-bold">
              Select Target Vulnerability for Individual Report:
            </label>
            <select
              value={selectedVulnId}
              onChange={(e) => setSelectedVulnId(parseInt(e.target.value))}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3.5 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              {vulnerabilities.map(v => (
                <option key={v.id} value={v.id}>
                  {v.cve_id} — {v.title} [{v.cvss_severity}]
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Step 2: Format Selection */}
        <div>
          <label className="block text-xs font-mono uppercase text-slate-300 font-bold mb-3">
            2. Choose Download Format
          </label>
          <div className="flex flex-wrap gap-4">
            {[
              { id: 'pdf', label: 'PDF Document (.pdf / HTML)', icon: Printer },
              { id: 'csv', label: 'CSV Spreadsheet (.csv)', icon: FileText },
              { id: 'xlsx', label: 'Microsoft Excel (.xlsx)', icon: FileSpreadsheet },
            ].map(fmt => {
              const Icon = fmt.icon;
              return (
                <label
                  key={fmt.id}
                  className={`px-5 py-3 rounded-xl border cursor-pointer font-mono font-bold text-xs uppercase flex items-center gap-2.5 transition-all ${
                    format === fmt.id
                      ? 'bg-cyan-500/15 border-cyan-400 text-cyan-300 shadow-[0_0_15px_rgba(6,182,212,0.2)]'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <input
                    type="radio"
                    name="format"
                    value={fmt.id}
                    checked={format === fmt.id}
                    onChange={(e) => setFormat(e.target.value)}
                    className="hidden"
                  />
                  <Icon className="h-4 w-4" />
                  <span>{fmt.label}</span>
                </label>
              );
            })}
          </div>
        </div>

        {/* Generate Button */}
        <button
          type="submit"
          disabled={isGenerating}
          className="px-6 py-3.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-black font-extrabold text-xs uppercase tracking-wider font-mono transition-all disabled:opacity-50 cursor-pointer flex items-center gap-2 shadow-[0_0_20px_rgba(6,182,212,0.3)]"
        >
          <Download className="h-4 w-4" />
          {isGenerating ? 'Compiling Security Assessment...' : 'Generate & Download Report'}
        </button>
      </form>

      {/* Instant Download Action Box (Visible whenever report is generated) */}
      {lastGenerated && (
        <div className="bg-slate-900/90 border border-emerald-500/40 rounded-xl p-6 shadow-xl space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <div className="p-3 rounded-xl bg-emerald-500/20 text-emerald-400">
                <CheckCircle2 className="h-7 w-7" />
              </div>
              <div>
                <h4 className="text-sm font-bold text-white">{lastGenerated.title}</h4>
                <p className="text-xs font-mono text-slate-400 mt-0.5">
                  Report ID: <span className="text-cyan-400 font-bold">{lastGenerated.id}</span> • Format: <span className="uppercase text-slate-200">.{lastGenerated.format}</span> • Records: {lastGenerated.records}
                </p>
              </div>
            </div>

            {/* Clickable Action Buttons */}
            <div className="flex flex-wrap items-center gap-2.5">
              {downloadUrl && (
                <a
                  href={downloadUrl}
                  download={downloadFilename}
                  className="px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-black font-bold font-mono text-xs uppercase tracking-wider inline-flex items-center gap-2 shadow-[0_0_15px_rgba(16,185,129,0.3)] cursor-pointer transition-all"
                >
                  <Download className="h-4 w-4" /> Download File Now
                </a>
              )}

              <button
                type="button"
                onClick={() => handleOpenPreview(lastGenerated)}
                className="px-4 py-2.5 rounded-xl bg-purple-600/30 hover:bg-purple-600/40 text-purple-300 border border-purple-500/40 font-bold font-mono text-xs uppercase tracking-wider inline-flex items-center gap-2 cursor-pointer transition-all"
              >
                <Eye className="h-4 w-4" /> Preview & Print
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Generated Report History Archive */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
          <Clock className="h-4 w-4 text-purple-400" /> Generated Report Archive
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="p-3">Report ID</th>
                <th className="p-3 font-sans">Report Title</th>
                <th className="p-3">Format</th>
                <th className="p-3">Type</th>
                <th className="p-3">Records</th>
                <th className="p-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {reports.map(r => (
                <tr key={r.id} className="hover:bg-slate-800/30">
                  <td className="p-3 font-mono text-cyan-400 font-bold">{r.id}</td>
                  <td className="p-3 text-slate-200 font-semibold">{r.title}</td>
                  <td className="p-3 font-mono">
                    <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 text-[10px] font-bold uppercase">
                      .{r.format}
                    </span>
                  </td>
                  <td className="p-3 text-slate-400 text-xs">{r.type}</td>
                  <td className="p-3 font-mono text-slate-300 text-xs">{r.records || vulnerabilities.length}</td>
                  <td className="p-3 text-right font-mono space-x-2">
                    <button
                      onClick={() => {
                        const target = vulnerabilities.find(v => v.id === selectedVulnId) || vulnerabilities[0];
                        const meta = buildReportData(r.type, target, r.format);
                        const { url, filename } = createDownloadBlob(meta);
                        const link = document.createElement("a");
                        link.href = url;
                        link.setAttribute("download", filename);
                        document.body.appendChild(link);
                        link.click();
                        document.body.removeChild(link);
                        toast.success(`Downloaded ${filename}`);
                      }}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 text-xs cursor-pointer"
                    >
                      <Download className="h-3.5 w-3.5" /> Download
                    </button>

                    <button
                      onClick={() => {
                        const target = vulnerabilities.find(v => v.id === selectedVulnId) || vulnerabilities[0];
                        const meta = buildReportData(r.type, target, r.format);
                        handleOpenPreview(meta);
                      }}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-purple-500/10 hover:bg-purple-500/20 text-purple-300 text-xs cursor-pointer"
                    >
                      <Printer className="h-3.5 w-3.5" /> Print
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Print / Preview Modal */}
      {previewReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-slate-900 border border-cyan-500/30 rounded-2xl max-w-3xl w-full p-6 space-y-5 shadow-2xl relative max-h-[90vh] overflow-y-auto">
            <button
              onClick={() => setPreviewReport(null)}
              className="absolute right-4 top-4 p-1.5 rounded-lg bg-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>

            <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <FileText className="h-5 w-5 text-cyan-400" />
                  {previewReport.title}
                </h3>
                <p className="text-xs font-mono text-slate-400">
                  ID: {previewReport.id} • Generated On: {new Date(previewReport.date).toLocaleString()}
                </p>
              </div>

              <button
                onClick={handlePrint}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-bold font-mono text-xs uppercase tracking-wider flex items-center gap-1.5 cursor-pointer shadow-md"
              >
                <Printer className="h-4 w-4" />
                Print / Save as PDF
              </button>
            </div>

            {/* Document Content View */}
            <div className="p-6 bg-slate-950 rounded-xl border border-slate-800 space-y-4 font-mono text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-slate-300">
                <div className="p-2.5 bg-slate-900 rounded">
                  <span className="text-[10px] text-slate-500 uppercase block">Total Disclosures</span>
                  <span className="text-sm font-bold text-white">{stats.total}</span>
                </div>
                <div className="p-2.5 bg-slate-900 rounded">
                  <span className="text-[10px] text-red-400 uppercase block">Critical Tier (P1)</span>
                  <span className="text-sm font-bold text-red-400">{stats.critical}</span>
                </div>
                <div className="p-2.5 bg-slate-900 rounded">
                  <span className="text-[10px] text-orange-400 uppercase block">High Tier (P2)</span>
                  <span className="text-sm font-bold text-orange-400">{stats.high}</span>
                </div>
                <div className="p-2.5 bg-slate-900 rounded">
                  <span className="text-[10px] text-yellow-400 uppercase block">Medium Tier (P3)</span>
                  <span className="text-sm font-bold text-yellow-400">{stats.medium}</span>
                </div>
              </div>

              {/* Sample Table Preview */}
              <div className="border border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-slate-900 text-slate-400">
                    <tr>
                      <th className="p-2">CVE ID</th>
                      <th className="p-2">Software</th>
                      <th className="p-2">CVSS</th>
                      <th className="p-2">Severity</th>
                      <th className="p-2">Priority</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {(previewReport.rows || vulnerabilities).slice(0, 8).map(v => (
                      <tr key={v.id}>
                        <td className="p-2 text-cyan-400 font-bold">{v.cve_id}</td>
                        <td className="p-2 text-slate-300">{v.product}</td>
                        <td className="p-2 font-bold text-slate-200">{v.cvss_score.toFixed(1)}</td>
                        <td className="p-2 text-slate-200">{v.cvss_severity}</td>
                        <td className="p-2 text-slate-200">{v.priority}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                onClick={() => setPreviewReport(null)}
                className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-xs cursor-pointer"
              >
                Close Preview
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default ReportPage;
