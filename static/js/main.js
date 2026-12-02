/**
 * VulnGuard AI - Client-side Interactive Engine
 * Handles AJAX requests, Charts, Automated Assessment, and Real-time Predictions
 */

document.addEventListener('DOMContentLoaded', () => {
    // 1. Initialize Tooltips & Popovers
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(tooltipTriggerEl => new bootstrap.Tooltip(tooltipTriggerEl));

    // 2. Setup Chart.js Defaults if present
    initCharts();

    // 3. Setup Assessment Runner
    setupAssessmentWorkflow();

    // 4. Setup Severity Prediction Form
    setupPredictionForm();

    // 5. Setup NVD Fetch & CSV Import
    setupDataCollection();
});

// Toast Helper
function showCyberToast(title, message, isSuccess = true) {
    const toastEl = document.getElementById('cyberToast');
    if (!toastEl) return;
    
    const titleEl = document.getElementById('toastTitle');
    const msgEl = document.getElementById('toastMessage');
    const headerEl = toastEl.querySelector('.toast-header');

    if (titleEl) titleEl.innerText = title;
    if (msgEl) msgEl.innerText = message;
    
    if (headerEl) {
        headerEl.className = isSuccess 
            ? 'toast-header bg-dark text-cyan border-bottom border-secondary' 
            : 'toast-header bg-dark text-danger border-bottom border-secondary';
    }

    const toast = new bootstrap.Toast(toastEl, { delay: 4500 });
    toast.show();
}

// ----------------------------------------------------
// Automated Security Assessment Workflow
// ----------------------------------------------------
function setupAssessmentWorkflow() {
    const triggerButtons = document.querySelectorAll('.btn-run-assessment');
    const modalEl = document.getElementById('assessmentModal');
    if (!modalEl || triggerButtons.length === 0) return;

    const modal = new bootstrap.Modal(modalEl);
    const startBtn = document.getElementById('btnStartAssessment');
    const progressContainer = document.getElementById('assessmentProgressContainer');
    const progressBar = document.getElementById('assessmentProgressBar');
    const statusText = document.getElementById('assessmentStatusText');
    const resultsContainer = document.getElementById('assessmentResultsContainer');

    triggerButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            modal.show();
        });
    });

    if (startBtn) {
        startBtn.addEventListener('click', async () => {
            startBtn.disabled = true;
            progressContainer.classList.remove('d-none');
            resultsContainer.classList.add('d-none');
            progressBar.style.width = '15%';
            statusText.innerText = "Step 1/5: Loading and validating vulnerability dataset...";

            await delay(600);
            progressBar.style.width = '35%';
            statusText.innerText = "Step 2/5: Normalizing text, handling missing values, and deduplicating...";

            await delay(700);
            progressBar.style.width = '60%';
            statusText.innerText = "Step 3/5: Running Random Forest ML inference and calculating severity...";

            try {
                const response = await fetch('/api/run-assessment', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await response.json();

                if (data.status === 'success') {
                    progressBar.style.width = '85%';
                    statusText.innerText = "Step 4/5: Prioritizing risks and mapping remediation SLAs...";
                    await delay(500);

                    progressBar.style.width = '100%';
                    statusText.innerText = "Step 5/5: Generating Executive PDF & CSV reports via ReportLab...";
                    await delay(600);

                    // Show Results
                    progressContainer.classList.add('d-none');
                    resultsContainer.classList.remove('d-none');

                    document.getElementById('resRunId').innerText = data.data.run_id;
                    document.getElementById('resTotal').innerText = data.data.total_assessed;
                    document.getElementById('resCritical').innerText = data.data.critical_count;
                    document.getElementById('resHigh').innerText = data.data.high_count;
                    document.getElementById('resMedium').innerText = data.data.medium_count;
                    document.getElementById('resLow').innerText = data.data.low_count;

                    const pdfBtn = document.getElementById('btnDownloadPdfResult');
                    const csvBtn = document.getElementById('btnDownloadCsvResult');
                    if (pdfBtn) pdfBtn.href = data.data.pdf_url;
                    if (csvBtn) csvBtn.href = data.data.csv_url;

                    showCyberToast("Assessment Complete", `Evaluated ${data.data.total_assessed} vulnerabilities. Reports generated.`);
                } else {
                    statusText.innerText = "Assessment Error: " + (data.message || 'Unknown error');
                    progressBar.classList.add('bg-danger');
                }
            } catch (err) {
                statusText.innerText = "Network or execution error: " + err.message;
                progressBar.classList.add('bg-danger');
            } finally {
                startBtn.disabled = false;
            }
        });
    }
}

function delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// ----------------------------------------------------
// Interactive Severity Prediction
// ----------------------------------------------------
function setupPredictionForm() {
    const form = document.getElementById('predictionForm');
    const resultCard = document.getElementById('predictionResultCard');
    if (!form || !resultCard) return;

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const descInput = document.getElementById('predDescription');
        const systemInput = document.getElementById('predSystem');
        const cveInput = document.getElementById('predCve');
        const submitBtn = document.getElementById('btnPredictSeverity');

        const description = descInput.value.trim();
        const affected_system = systemInput.value.trim();
        const cve_id = cveInput.value.trim();

        if (!description) {
            alert('Please provide a vulnerability description.');
            return;
        }

        submitBtn.disabled = true;
        submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Evaluating with ML Model...';

        try {
            const resp = await fetch('/api/predict', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ description, affected_system, cve_id })
            });
            const data = await resp.json();

            if (data.status === 'success') {
                const res = data.data;
                resultCard.classList.remove('d-none');

                // Update Severity Badge & Color
                const badge = document.getElementById('resSeverityBadge');
                badge.className = 'badge-severity badge-' + res.predicted_severity.toLowerCase();
                badge.innerText = res.predicted_severity.toUpperCase();

                // Confidence
                document.getElementById('resConfidence').innerText = res.confidence + '%';
                
                // Priority & SLA
                document.getElementById('resPriority').innerText = res.priority;

                // Remediation
                document.getElementById('resRemediation').innerText = res.remediation;

                // Probability Bars
                const p = res.probabilities;
                setProbBar('probCriticalBar', 'probCriticalVal', p.Critical);
                setProbBar('probHighBar', 'probHighVal', p.High);
                setProbBar('probMediumBar', 'probMediumVal', p.Medium);
                setProbBar('probLowBar', 'probLowVal', p.Low);

                resultCard.scrollIntoView({ behavior: 'smooth' });
                showCyberToast("Severity Classified", `Prediction: ${res.predicted_severity} (${res.confidence}% confidence)`);
            } else {
                alert("Prediction Error: " + (data.error || 'Failed to predict'));
            }
        } catch (err) {
            alert("Connection error: " + err.message);
        } finally {
            submitBtn.disabled = false;
            submitBtn.innerHTML = '<i class="bi bi-shield-check me-2"></i>PREDICT SEVERITY';
        }
    });

    // Preset Sample Buttons
    document.querySelectorAll('.btn-load-sample').forEach(btn => {
        btn.addEventListener('click', () => {
            const cve = btn.getAttribute('data-cve');
            const system = btn.getAttribute('data-system');
            const desc = btn.getAttribute('data-desc');

            if (document.getElementById('predCve')) document.getElementById('predCve').value = cve;
            if (document.getElementById('predSystem')) document.getElementById('predSystem').value = system;
            if (document.getElementById('predDescription')) document.getElementById('predDescription').value = desc;

            showCyberToast("Sample Loaded", `Loaded sample: ${cve}`);
        });
    });
}

function setProbBar(barId, valId, val) {
    const bar = document.getElementById(barId);
    const valText = document.getElementById(valId);
    const pct = Math.round((val || 0) * 100);
    if (bar) bar.style.width = pct + '%';
    if (valText) valText.innerText = pct + '%';
}

// ----------------------------------------------------
// Data Collection: NVD Fetch & CSV Import
// ----------------------------------------------------
function setupDataCollection() {
    // 1. NVD API Fetch Form
    const nvdForm = document.getElementById('nvdFetchForm');
    if (nvdForm) {
        nvdForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const keyword = document.getElementById('nvdKeyword').value.trim() || 'apache';
            const limit = document.getElementById('nvdLimit').value || 5;
            const btn = document.getElementById('btnNvdFetch');

            btn.disabled = true;
            btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Querying NVD API...';

            try {
                const resp = await fetch('/api/nvd/fetch', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ keyword, limit })
                });
                const data = await resp.json();

                if (data.status === 'success') {
                    showCyberToast("NVD Ingestion Complete", `Collected ${data.count} CVE records from ${data.source}.`);
                    setTimeout(() => window.location.reload(), 1500);
                } else {
                    alert("Error fetching NVD data: " + data.message);
                }
            } catch (err) {
                alert("Fetch error: " + err.message);
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<i class="bi bi-cloud-arrow-down me-2"></i>Fetch NVD Records';
            }
        });
    }

    // 2. CSV Upload Form
    const csvForm = document.getElementById('csvUploadForm');
    if (csvForm) {
        csvForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fileInput = document.getElementById('csvFileInput');
            if (!fileInput.files || fileInput.files.length === 0) {
                alert("Please select a CSV file to upload.");
                return;
            }

            const formData = new FormData();
            formData.append('file', fileInput.files[0]);

            const btn = document.getElementById('btnCsvUpload');
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Validating & Importing...';

            try {
                const resp = await fetch('/api/upload-csv', {
                    method: 'POST',
                    body: formData
                });
                const data = await resp.json();

                if (data.status === 'success') {
                    showCyberToast("CSV Imported", data.message);
                    setTimeout(() => window.location.reload(), 1500);
                } else {
                    alert("Upload error: " + data.message);
                }
            } catch (err) {
                alert("Upload error: " + err.message);
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<i class="bi bi-file-earmark-arrow-up me-2"></i>Upload and Process CSV';
            }
        });
    }

    // 3. Load Offline Demo Dataset Button
    const btnLoadDemo = document.getElementById('btnLoadDemo');
    if (btnLoadDemo) {
        btnLoadDemo.addEventListener('click', async () => {
            btnLoadDemo.disabled = true;
            btnLoadDemo.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Loading Dataset...';

            try {
                const resp = await fetch('/api/load-demo', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await resp.json();

                if (data.status === 'success') {
                    showCyberToast("Demo Dataset Loaded", "Pre-loaded 140 balanced vulnerability records.");
                    setTimeout(() => window.location.reload(), 1200);
                } else {
                    alert("Error loading demo dataset: " + data.message);
                }
            } catch (err) {
                alert("Network error: " + err.message);
            } finally {
                btnLoadDemo.disabled = false;
                btnLoadDemo.innerHTML = '<i class="bi bi-database-fill-check me-2"></i>Load Offline Demo Dataset';
            }
        });
    }
}

// ----------------------------------------------------
// Chart.js Visualizations
// ----------------------------------------------------
function initCharts() {
    // 1. Severity Distribution Doughnut Chart
    const sevCanvas = document.getElementById('severityDoughnutChart');
    if (sevCanvas && window.severityData) {
        new Chart(sevCanvas, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    data: [
                        window.severityData.critical || 0,
                        window.severityData.high || 0,
                        window.severityData.medium || 0,
                        window.severityData.low || 0
                    ],
                    backgroundColor: ['#ef4444', '#f97316', '#f59e0b', '#10b981'],
                    borderColor: '#0d152a',
                    borderWidth: 3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#94a3b8', font: { size: 12 } }
                    }
                },
                cutout: '68%'
            }
        });
    }

    // 2. Vulnerability Categories Bar Chart
    const catCanvas = document.getElementById('categoryBarChart');
    if (catCanvas && window.categoryData) {
        new Chart(catCanvas, {
            type: 'bar',
            data: {
                labels: window.categoryData.labels || [],
                datasets: [{
                    label: 'Vulnerabilities',
                    data: window.categoryData.values || [],
                    backgroundColor: 'rgba(0, 242, 254, 0.4)',
                    borderColor: '#00f2fe',
                    borderWidth: 1.5,
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: {
                        ticks: { color: '#94a3b8', font: { size: 11 } },
                        grid: { display: false }
                    },
                    y: {
                        ticks: { color: '#94a3b8', stepSize: 5 },
                        grid: { color: 'rgba(30, 46, 84, 0.6)' }
                    }
                }
            }
        });
    }
}
