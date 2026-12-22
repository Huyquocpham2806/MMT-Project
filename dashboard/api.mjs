// Shared session & read-only child-view HTTP clients (CONTRACT v1.0 + F-13).

function readMeta(document, name) {
  return document?.querySelector?.(`meta[name="${name}"]`)?.content?.trim() || '';
}

function readCookie(document, key) {
  const prefix = `${key}=`;
  const part = (document?.cookie || '').split('; ').find(v => v.startsWith(prefix));
  return part ? decodeURIComponent(part.slice(prefix.length)) : '';
}

export function createApi({ fetcher = globalThis.fetch, document = globalThis.document } = {}) {
  // Keep server-issued CSRF token in JS memory only (never localStorage or URL query).
  let memoryCsrf = '';

  function resolveCsrf() {
    // Support <meta>, double-submit cookie, and JSON csrf_token from /auth/login or /auth/me.
    return readMeta(document, 'csrf-token') || readCookie(document, 'csrf_token') || memoryCsrf;
  }

  async function api(path, method = 'GET', body) {
    const headers = { Accept: 'application/json' };
    if (method !== 'GET') {
      // Require CSRF for every cookie-authenticated write, including DELETE and logout.
      const token = resolveCsrf();
      if (!token) throw new Error('Thiếu CSRF token. Hãy đăng nhập lại.');
      headers['X-CSRF-Token'] = token;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
    }
    const response = await fetcher(path, {
      method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok) throw new Error(`Máy chủ trả mã ${response.status}`);
    if (response.status === 204) return null;
    // Mutation acceptance is based on HTTP status, not a guessed response envelope.
    return method === 'GET' ? response.json() : null;
  }

  api.setCsrfToken = token => {
    memoryCsrf = typeof token === 'string' ? token.trim() : '';
  };
  api.clearCsrfToken = () => {
    memoryCsrf = '';
  };
  api.syncCsrf = async () => {
    // Hydrate CSRF token from GET /auth/me when the server does not emit a JS-readable cookie.
    if (resolveCsrf()) return true;
    try {
      const response = await fetcher('/auth/me', {
        method: 'GET',
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
      });
      if (!response.ok || response.status === 204) return false;
      const data = await response.json();
      if (typeof data?.csrf_token === 'string' && data.csrf_token.trim()) {
        memoryCsrf = data.csrf_token.trim();
        return true;
      }
    } catch {
      // Keep write actions blocked if CSRF cannot be confirmed.
    }
    return false;
  };
  return api;
}

export function extractSafeChildToken({
  search = '', hash = '', history = globalThis.history, location = globalThis.location,
} = {}) {
  // Security (F-12/F-13/PRIVACY): never accept tokens from URL query strings because
  // query parameters leak into server logs, proxy logs, history, and Referer headers.
  const query = new URLSearchParams(search);
  let rejectedQueryToken = false;
  for (const key of ['token', 'child_token', 'access_token']) {
    if (query.has(key)) {
      rejectedQueryToken = true;
      query.delete(key);
    }
  }
  const cleanSearch = query.toString();
  const basePath = location?.pathname || '';
  if (rejectedQueryToken) {
    try {
      history?.replaceState?.(null, '', `${basePath}${cleanSearch ? `?${cleanSearch}` : ''}`);
    } catch {
      // Ignore history errors in restricted test sandboxes.
    }
    return { token: '', rejectedQueryToken: true };
  }

  // URL fragments (#child_token=...) are never sent to the HTTP server or in Referer.
  // Extract into JS memory and immediately scrub the fragment from the address bar.
  const fragment = new URLSearchParams(String(hash || '').replace(/^#/, ''));
  const raw = (fragment.get('child_token') || '').trim();
  const token = raw && !/\s/.test(raw) ? raw : '';
  if (fragment.has('child_token')) {
    fragment.delete('child_token');
    const restHash = fragment.toString();
    try {
      history?.replaceState?.(
        null, '', `${basePath}${cleanSearch ? `?${cleanSearch}` : ''}${restHash ? `#${restHash}` : ''}`,
      );
    } catch {
      // Ignore history errors in restricted test sandboxes.
    }
  }
  return { token, rejectedQueryToken: false };
}

export function createChildApi({
  fetcher = globalThis.fetch, document = globalThis.document, token = '',
} = {}) {
  // Security (F-13): isolate /child-view from the parent's cookie session by enforcing
  // GET-only requests, /child-view/ path prefix, credentials:'omit', and in-memory Bearer token.
  let memoryToken = typeof token === 'string' && !/\s/.test(token.trim()) ? token.trim() : '';

  function resolveToken() {
    const meta = readMeta(document, 'ogk-child-token');
    return memoryToken || (meta && !/\s/.test(meta) ? meta : '');
  }

  async function childApi(path, method = 'GET') {
    if (method !== 'GET') {
      throw new Error('Màn hình trẻ chỉ có quyền xem (read-only).');
    }
    if (typeof path !== 'string' || !path.startsWith('/child-view/')) {
      throw new Error('Màn hình trẻ chỉ được truy cập dữ liệu chỉ-đọc của em.');
    }
    const headers = { Accept: 'application/json' };
    const activeToken = resolveToken();
    if (activeToken) headers.Authorization = `Bearer ${activeToken}`;
    const response = await fetcher(path, {
      method: 'GET',
      headers,
      // Never attach the parent's ogk_session cookie on child-view requests (F-13).
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
    });
    if (!response.ok) throw new Error(`Máy chủ trả mã ${response.status}`);
    if (response.status === 204) return null;
    return response.json();
  }

  childApi.setToken = value => {
    const cleaned = typeof value === 'string' ? value.trim() : '';
    if (!cleaned || /\s/.test(cleaned)) {
      throw new Error('Mã xem chỉ-đọc không hợp lệ.');
    }
    memoryToken = cleaned;
  };
  childApi.clearToken = () => {
    memoryToken = '';
  };
  childApi.hasToken = () => Boolean(resolveToken());
  return childApi;
}

export const requestJson = createApi();
