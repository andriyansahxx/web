// API Base URL
const API_URL = window.location.origin;

// Get token from localStorage
function getToken() {
    return localStorage.getItem('token');
}

// Set token in localStorage
function setToken(token) {
    localStorage.setItem('token', token);
}

// Remove token from localStorage
function clearToken() {
    localStorage.removeItem('token');
}

// Get current user from localStorage
function getCurrentUser() {
    const user = localStorage.getItem('currentUser');
    return user ? JSON.parse(user) : null;
}

// Set current user in localStorage
function setCurrentUser(user) {
    localStorage.setItem('currentUser', JSON.stringify(user));
}

// Clear current user
function clearCurrentUser() {
    localStorage.removeItem('currentUser');
}

// API fetch wrapper with auth
async function apiFetch(endpoint, options = {}) {
    const token = getToken();
    const headers = {
        'Content-Type': 'application/json',
        ...options.headers,
    };

    if (token) {
        headers['Authorization'] = `Bearer ${token}`;
    }

    const response = await fetch(`${API_URL}${endpoint}`, {
        ...options,
        headers,
    });

    if (response.status === 401) {
        clearToken();
        clearCurrentUser();
        window.location.href = '/index.html';
        throw new Error('Unauthorized');
    }

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || 'Request failed');
    }

    return data;
}

// Check if user is authenticated
function isAuthenticated() {
    return !!getToken();
}

// Redirect if not authenticated
function requireAuth() {
    if (!isAuthenticated()) {
        window.location.href = '/index.html';
        return false;
    }
    return true;
}

// Check if user has active access
async function checkAccess() {
    try {
        const user = await apiFetch('/api/auth/me');
        setCurrentUser(user);

        if (user.accessStatus !== 'ACTIVE') {
            window.location.href = '/purchase.html';
            return false;
        }
        return true;
    } catch (error) {
        showAlert('error', error.message);
        return false;
    }
}

// Show alert message
function showAlert(type, message, duration = 5000) {
    const alert = document.getElementById('alert');
    if (!alert) return;

    alert.className = `alert alert-${type} show`;
    alert.textContent = message;

    if (duration > 0) {
        setTimeout(() => {
            alert.classList.remove('show');
        }, duration);
    }
}

// Hide alert
function hideAlert() {
    const alert = document.getElementById('alert');
    if (alert) {
        alert.classList.remove('show');
    }
}

// Show loading state
function showLoading(button) {
    if (!button) return;
    button.disabled = true;
    button.dataset.originalText = button.innerHTML;
    button.innerHTML = '<span class="spinner"></span> Loading...';
}

// Hide loading state
function hideLoading(button) {
    if (!button) return;
    button.disabled = false;
    if (button.dataset.originalText) {
        button.innerHTML = button.dataset.originalText;
    }
}

// Format currency (Rupiah)
function formatRupiah(amount) {
    return `Rp${Number(amount).toLocaleString('id-ID')}`;
}

// Format date
function formatDate(dateString) {
    if (!dateString) return '-';
    return new Date(dateString).toLocaleDateString('id-ID', {
        year: 'numeric',
        month: 'short',
        day: 'numeric'
    });
}

// Hamburger menu toggle
function toggleMenu() {
    const menu = document.getElementById('navbarMenu');
    const hamburger = document.querySelector('.hamburger');

    if (menu && hamburger) {
        menu.classList.toggle('active');
        hamburger.classList.toggle('active');
    }
}

// Close menu when clicking outside
document.addEventListener('click', (e) => {
    const menu = document.getElementById('navbarMenu');
    const hamburger = document.querySelector('.hamburger');
    const navbar = document.querySelector('.navbar');

    if (menu && hamburger && navbar) {
        if (!navbar.contains(e.target) && menu.classList.contains('active')) {
            menu.classList.remove('active');
            hamburger.classList.remove('active');
        }
    }
});

// Close menu when link is clicked
document.addEventListener('DOMContentLoaded', () => {
    const links = document.querySelectorAll('.navbar-link');
    links.forEach(link => {
        link.addEventListener('click', () => {
            const menu = document.getElementById('navbarMenu');
            const hamburger = document.querySelector('.hamburger');
            if (menu && hamburger) {
                menu.classList.remove('active');
                hamburger.classList.remove('active');
            }
        });
    });
});

// Logout function
function logout() {
    clearToken();
    clearCurrentUser();
    window.location.href = '/index.html';
}

// Modal utilities
function showModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.add('show');
    }
}

function hideModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.remove('show');
    }
}

// Close modal when clicking outside
document.addEventListener('click', (e) => {
    if (e.target.classList.contains('modal')) {
        e.target.classList.remove('show');
    }
});

// Form validation
function validateEmail(email) {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
}

function validatePassword(password) {
    return password.length >= 6;
}

// File upload helper
async function uploadFile(endpoint, file, fieldName = 'file') {
    const token = getToken();
    const formData = new FormData();
    formData.append(fieldName, file);

    const response = await fetch(`${API_URL}${endpoint}`, {
        method: 'POST',
        headers: {
            'Authorization': `Bearer ${token}`
        },
        body: formData
    });

    if (!response.ok) {
        const data = await response.json();
        throw new Error(data.error || 'Upload failed');
    }

    return await response.json();
}

// Debounce helper
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

//  Confirm dialog
function confirmDialog(message) {
    return window.confirm(message);
}

// Copy to clipboard
async function copyToClipboard(text) {
    try {
        await navigator.clipboard.writeText(text);
        showAlert('success', 'Copied to clipboard!', 2000);
    } catch (error) {
        showAlert('error', 'Failed to copy');
    }
}
