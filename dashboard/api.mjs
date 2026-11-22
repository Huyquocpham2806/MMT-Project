// Shared cookie-session client, extracted from the L2 policy page.
export function createApi({ fetcher = globalThis.fetch, document = globalThis.document } = {}) {
  return async function api(path, method = 'GET', body) {
    const headers = { Accept: 'application/json' };
    if (method !== 'GET') {
      // Require CSRF for every cookie-authenticated write, including DELETE.
      const token = document.querySelector('meta[name="csrf-token"]')?.content ||
        document.cookie.split('; ').find(v => v.startsWith('csrf_token='))?.slice(11);
      if (!token) throw new Error('Thiếu CSRF token. Hãy đăng nhập lại.');
      headers['X-CSRF-Token'] = decodeURIComponent(token);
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
  };
}

export const requestJson = createApi();
