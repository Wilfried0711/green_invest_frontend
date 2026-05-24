/**
 * gi-auth.js — Green Invest · Module d'authentification partagé
 * À inclure dans login.html, register.html, setup.html, index.html, users.html
 */

const GI_API = (function () {

  // ── Configuration ──────────────────────────────────
  const BASE_URL = 'http://localhost:8000/api';   // ← Changez en production

  // ── Storage helpers ────────────────────────────────
  const storage = {
    setTokens(access, refresh) {
      localStorage.setItem('gi_access',  access);
      localStorage.setItem('gi_refresh', refresh);
    },
    getAccess()  { return localStorage.getItem('gi_access'); },
    getRefresh() { return localStorage.getItem('gi_refresh'); },
    setUser(user){ localStorage.setItem('gi_user', JSON.stringify(user)); },
    getUser()    {
      try { return JSON.parse(localStorage.getItem('gi_user')); }
      catch(e) { return null; }
    },
    clear() {
      localStorage.removeItem('gi_access');
      localStorage.removeItem('gi_refresh');
      localStorage.removeItem('gi_user');
      localStorage.removeItem('gi_session');
    },
    isLoggedIn() {
      try {
        var s = JSON.parse(localStorage.getItem('gi_session') || 'null');
        return !!(s && s.role);
      } catch(e) { return false; }
    },
  };

  // ── Fetch wrapper avec auto-refresh ────────────────
  async function request(method, endpoint, body = null, retry = true) {
    const headers = { 'Content-Type': 'application/json' };
    const token = storage.getAccess();
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const options = { method, headers };
    if (body) options.body = JSON.stringify(body);

    let res = await fetch(`${BASE_URL}${endpoint}`, options);

    // Token expiré → essayer de le rafraîchir
    if (res.status === 401 && retry) {
      const refreshed = await refreshToken();
      if (refreshed) return request(method, endpoint, body, false);
      storage.clear();
      window.location.href = 'login.html';
      return null;
    }

    return res;
  }

  async function refreshToken() {
    const refresh = storage.getRefresh();
    if (!refresh) return false;
    try {
      const res = await fetch(`${BASE_URL}/auth/refresh/`, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ refresh }),
      });
      if (!res.ok) return false;
      const data = await res.json();
      storage.setTokens(data.access, data.refresh || refresh);
      return true;
    } catch (e) {
      return false;
    }
  }

  // ── API Methods ────────────────────────────────────
  const api = {

    // Vérifie si le super admin existe
    async checkSetup() {
      const res = await fetch(`${BASE_URL}/auth/setup/`);
      const data = await res.json();
      return data.superadmin_exists;
    },

    // Créer le super admin
    async setupSuperAdmin(payload) {
      const res = await fetch(`${BASE_URL}/auth/setup/`, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(payload),
      });
      return { ok: res.ok, data: await res.json() };
    },

    // Connexion
    async login(username, password) {
      const res = await fetch(`${BASE_URL}/auth/login/`, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (res.ok) {
        storage.setTokens(data.tokens.access, data.tokens.refresh);
        storage.setUser(data.user);
      }
      return { ok: res.ok, data };
    },

    // Déconnexion
    async logout() {
      const refresh = storage.getRefresh();
      try {
        await request('POST', '/auth/logout/', { refresh });
      } catch(e) {}
      storage.clear();
      window.location.href = 'login.html';
    },

    // Inscription
    async register(payload) {
      const res = await fetch(`${BASE_URL}/auth/register/`, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify(payload),
      });
      const data = await res.json();
      if (res.ok) {
        storage.setTokens(data.tokens.access, data.tokens.refresh);
        storage.setUser(data.user);
      }
      return { ok: res.ok, data };
    },

    // Profil courant
    async me() {
      const res = await request('GET', '/auth/me/');
      if (!res) return null;
      const data = await res.json();
      if (res.ok) storage.setUser(data);
      return res.ok ? data : null;
    },

    // ── Gestion utilisateurs (admin) ────────────────
    async getUsers(params = {}) {
      const qs = new URLSearchParams(params).toString();
      const res = await request('GET', `/users/${qs ? '?' + qs : ''}`);
      return res ? await res.json() : [];
    },

    async getUserStats() {
      const res = await request('GET', '/users/stats/');
      return res ? await res.json() : {};
    },

    async createUser(payload) {
      const res = await request('POST', '/users/', payload);
      return { ok: res.ok, data: await res.json() };
    },

    async updateUser(id, payload) {
      const res = await request('PATCH', `/users/${id}/`, payload);
      return { ok: res.ok, data: await res.json() };
    },

    async deleteUser(id) {
      const res = await request('DELETE', `/users/${id}/`);
      return { ok: res.ok };
    },
  };

  // ── Auth Guard ─────────────────────────────────────
  const guard = {

    /**
     * Appeler en haut de chaque page protégée.
     * Redirige vers login.html si non connecté.
     * @param {string[]} allowedRoles — laisser vide pour tous les rôles
     */
    require(allowedRoles = []) {
      if (!storage.isLoggedIn()) {
        window.location.href = 'login.html';
        return null;
      }
      const user = storage.getUser();
      if (allowedRoles.length && !allowedRoles.includes(user.role)) {
        alert('Accès non autorisé.');
        window.location.href = 'index.html';
        return null;
      }
      return user;
    },

    /** Redirige vers dashboard si déjà connecté (pour login/register) */
    redirectIfLogged() {
      if (storage.isLoggedIn()) window.location.href = 'index.html';
    },

    /** Rôles */
    ROLES: {
      SUPERADMIN:    'superadmin',
      ADMIN:         'admin',
      ANALYSTE:      'analyste',
      INVESTISSEUR:  'investisseur',
    },

    ROLE_LABELS: {
      superadmin:   { label: 'Administrateur principal', color: '#9b59b6', bg: 'rgba(155,89,182,.2)' },
      admin:        { label: 'Administrateur',       color: '#3498db', bg: 'rgba(52,152,219,.2)' },
      analyste:     { label: 'Analyste',    color: '#2ecc71', bg: 'rgba(46,204,113,.15)' },
      investisseur: { label: 'Investisseur',color: '#f39c12', bg: 'rgba(243,156,18,.15)' },
    },

    getRoleInfo(role) {
      return this.ROLE_LABELS[role] || { label: role, color: '#ccc', bg: '#1a2a3a' };
    },
  };

  return { api, storage, guard };
})();

// Raccourcis globaux
const GI  = GI_API.api;
const GI_GUARD   = GI_API.guard;
const GI_STORAGE = GI_API.storage;
