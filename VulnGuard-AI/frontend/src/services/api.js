import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor to attach JWT token
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('vulnguard_token');
    if (token) {
      config.headers['Authorization'] = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor for auth errors
api.interceptors.response.use(
  (response) => response.data,
  (error) => {
    if (error.response && error.response.status === 401) {
      // Clear token on unauthorized if not on login page
      if (!window.location.pathname.includes('/login') && !window.location.pathname.includes('/register')) {
        localStorage.removeItem('vulnguard_token');
        localStorage.removeItem('vulnguard_user');
        window.location.href = '/login';
      }
    }
    const message = error.response?.data?.message || error.message || 'An error occurred';
    return Promise.reject(new Error(message));
  }
);

// Auth endpoints
export const authService = {
  login: (credentials) => api.post('/auth/login', credentials),
  register: (userData) => api.post('/auth/register', userData),
  logout: () => api.post('/auth/logout'),
  getProfile: () => api.get('/auth/profile'),
  updateProfile: (data) => api.put('/auth/profile', data),
  forgotPassword: (email) => api.post('/auth/forgot-password', { email }),
};

// Dashboard endpoints
export const dashboardService = {
  getStats: () => api.get('/dashboard/stats'),
  getCharts: () => api.get('/dashboard/charts'),
};

// Vulnerabilities endpoints
export const vulnService = {
  getVulnerabilities: (params) => api.get('/vulnerabilities', { params }),
  getVulnerability: (id) => api.get(`/vulnerabilities/${id}`),
  searchCve: (cveId) => api.get(`/vulnerabilities/search?cve_id=${encodeURIComponent(cveId)}`),
  fetchLatest: (limit = 20) => api.post('/vulnerabilities/fetch', { limit }),
  createManual: (vulnData) => api.post('/vulnerabilities/manual', vulnData),
  update: (id, vulnData) => api.put(`/vulnerabilities/${id}`, vulnData),
  delete: (id) => api.delete(`/vulnerabilities/${id}`),
  uploadCsv: (formData) => api.post('/vulnerabilities/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  }),
  getSources: () => api.get('/vulnerabilities/sources'),
};

// Preprocessing endpoints
export const preprocessingService = {
  run: () => api.post('/preprocessing/run'),
  getStats: () => api.get('/preprocessing/stats'),
};

// Prediction / ML endpoints
export const mlService = {
  predict: (payload) => api.post('/predict', payload),
  getPredictions: (params) => api.get('/predictions', { params }),
  getPrediction: (id) => api.get(`/predictions/${id}`),
  getMetrics: () => api.get('/model/metrics'),
  trainModel: () => api.post('/ml/train'),
};

// Prioritization endpoints
export const priorityService = {
  getPriorities: (params) => api.get('/priorities', { params }),
  getSummary: () => api.get('/priorities/summary'),
  updateAssetCriticality: (id, assetCriticality) => 
    api.put(`/priorities/${id}/asset`, { asset_criticality: assetCriticality }),
};

// Remediation endpoints
export const remediationService = {
  getRemediation: (id) => api.get(`/vulnerabilities/${id}`),
  updateStatus: (id, status, notes = '') => 
    api.put(`/vulnerabilities/${id}`, { remediation_status: status, remediation_notes: notes }),
};

// Reports endpoints
export const reportService = {
  getReports: (params) => api.get('/reports', { params }),
  generate: (payload) => api.post('/reports/generate', payload),
  delete: (id) => api.delete(`/reports/${id}`),
  getDownloadUrl: (id) => `/api/reports/${id}/download`,
};

export default api;
