import React from 'react';
import { Navigate } from 'react-router-dom';
import { useVuln } from '../context/VulnContext';

const ProtectedRoute = ({ children }) => {
  const { isAuthenticated } = useVuln();
  
  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  return children;
};

export default ProtectedRoute;
