import React, { useState } from 'react';
import { UploadCloud, FileSpreadsheet, CheckCircle2, Download } from 'lucide-react';
import toast from 'react-hot-toast';
import { vulnService } from '../services/api';

const CsvUploadPage = () => {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [result, setResult] = useState(null);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) {
      toast.error('Select a CSV file first');
      return;
    }
    const formData = new FormData();
    formData.append('file', file);

    setUploading(true);
    setResult(null);
    try {
      const res = await vulnService.uploadCsv(formData);
      if (res.success) {
        setResult(res.data || res);
        toast.success('CSV dataset successfully imported');
      } else {
        toast.error(res.message || 'Dataset upload failed');
      }
    } catch (err) {
      toast.error('Import failed: ' + err.message);
    } finally {
      setUploading(false);
    }
  };

  const downloadSampleTemplate = () => {
    const csvContent = "data:text/csv;charset=utf-8," + 
      "cve_id,title,description,vendor,product,cvss_score,cwe_id,attack_vector\n" +
      "CVE-2023-99999,Sample Buffer Overflow,Buffer overflow in memory manager allows remote code execution,VendorX,ProductY,9.8,CWE-119,NETWORK\n" +
      "CVE-2023-99998,Sample XSS Finding,Stored cross-site scripting allows session hijack,VendorA,WebUI,6.1,CWE-79,NETWORK\n";
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "vulnguard_sample_template.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            Bulk Dataset Ingestion (CSV)
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Import existing enterprise vulnerability scan exports or benchmark security datasets.
          </p>
        </div>
        <button
          onClick={downloadSampleTemplate}
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-cyan-400 hover:border-cyan-500/40 transition-colors"
        >
          <Download className="h-3.5 w-3.5" />
          Download Sample CSV Template
        </button>
      </div>

      <form onSubmit={handleUpload} className="bg-slate-900/80 border border-slate-800 rounded-xl p-8 text-center space-y-4">
        <div className="border-2 border-dashed border-slate-800 hover:border-cyan-500/40 rounded-xl p-8 transition-colors flex flex-col items-center justify-center">
          <UploadCloud className="h-12 w-12 text-slate-500 mb-3" />
          <p className="text-sm font-semibold text-slate-200">Drag & Drop or Choose CSV File</p>
          <p className="text-xs text-slate-500 mt-1">Columns supported: cve_id, description, vendor, product, cvss_score, cwe_id</p>
          <input
            type="file"
            accept=".csv"
            onChange={(e) => setFile(e.target.files[0])}
            className="mt-4 text-xs text-slate-400 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-slate-800 file:text-cyan-400 hover:file:bg-slate-700 cursor-pointer"
          />
        </div>

        {file && (
          <div className="flex items-center justify-between p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs">
            <span className="font-mono text-cyan-400">{file.name}</span>
            <span className="text-slate-500">{(file.size / 1024).toFixed(1)} KB</span>
          </div>
        )}

        <button
          type="submit"
          disabled={uploading || !file}
          className="w-full sm:w-auto px-6 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-black font-bold text-xs uppercase tracking-wider transition-all disabled:opacity-50 cursor-pointer"
        >
          {uploading ? 'Processing Dataset...' : 'Import Dataset'}
        </button>
      </form>

      {/* Result statistics */}
      {result && (
        <div className="bg-slate-900/80 border border-cyan-500/30 rounded-xl p-6">
          <h3 className="text-sm font-semibold text-cyan-400 flex items-center gap-2 mb-3">
            <CheckCircle2 className="h-4 w-4" /> Dataset Ingestion Results
          </h3>
          <div className="grid grid-cols-3 gap-4 text-xs">
            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-[10px] text-slate-500 uppercase font-mono">Imported Successfully</span>
              <p className="text-lg font-bold text-emerald-400 font-mono mt-0.5">{result.imported ?? result.saved ?? 0}</p>
            </div>
            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-[10px] text-slate-500 uppercase font-mono">Duplicates Skipped</span>
              <p className="text-lg font-bold text-yellow-400 font-mono mt-0.5">{result.skipped ?? result.duplicates ?? 0}</p>
            </div>
            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-[10px] text-slate-500 uppercase font-mono">Failed Records</span>
              <p className="text-lg font-bold text-red-400 font-mono mt-0.5">{result.failed ?? 0}</p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default CsvUploadPage;
