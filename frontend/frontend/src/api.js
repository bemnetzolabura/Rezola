// Single place for API configuration. Override with VITE_API_URL in frontend/.env
export const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';

export const apiFetch = (path, options = {}) =>
  fetch(`${API_URL}${path}`, { credentials: 'include', ...options });
