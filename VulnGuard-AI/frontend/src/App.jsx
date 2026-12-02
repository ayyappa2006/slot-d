import React from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';

import { VulnProvider } from './context/VulnContext';
import DashboardLayout from './layouts/DashboardLayout';
import ProtectedRoute from './components/ProtectedRoute';

import LoginPage from './pages/LoginPage';
import DashboardPage from './pages/DashboardPage';
import CollectionPage from './pages/CollectionPage';
import PredictionPage from './pages/PredictionPage';
import ManagementPage from './pages/ManagementPage';
import PrioritizationPage from './pages/PrioritizationPage';
import RemediationPage from './pages/RemediationPage';
import ReportPage from './pages/ReportPage';
import AboutPage from './pages/AboutPage';
import SettingsPage from './pages/SettingsPage';

function App() {
  return (
    <VulnProvider>
      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: '#0f172a',
            color: '#f8fafc',
            border: '1px solid #1e293b',
            fontFamily: 'Inter, sans-serif',
            fontSize: '12px',
          },
        }}
      />
      <Routes>
        {/* Public Login Route */}
        <Route path="/login" element={<LoginPage />} />

        {/* Protected Dashboard Shell with 10 Modules */}
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <DashboardLayout />
            </ProtectedRoute>
          }
        >
          {/* 1. Dashboard */}
          <Route index element={<DashboardPage />} />

          {/* 2. Vulnerability Collection (Module 1) */}
          <Route path="collection" element={<CollectionPage />} />

          {/* 3. AI Severity Prediction (Module 2) */}
          <Route path="prediction" element={<PredictionPage />} />

          {/* 4. Vulnerability Management */}
          <Route path="management" element={<ManagementPage />} />

          {/* 5. Risk Prioritization (Module 3) */}
          <Route path="prioritization" element={<PrioritizationPage />} />

          {/* 6. Remediation */}
          <Route path="remediation" element={<RemediationPage />} />

          {/* 7. Report Generation */}
          <Route path="reports" element={<ReportPage />} />

          {/* 8. About Project */}
          <Route path="about" element={<AboutPage />} />

          {/* 9. Settings */}
          <Route path="settings" element={<SettingsPage />} />
        </Route>

        {/* Catch-all redirect */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </VulnProvider>
  );
}

export default App;
