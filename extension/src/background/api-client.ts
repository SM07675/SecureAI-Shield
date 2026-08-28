/**
 * SecureAI Shield — Extension API Client
 */

const DEFAULT_API_URL = 'http://localhost:8000';

export async function checkUrlWithBackend(url: string, pageData?: any) {
  const settings = await chrome.storage.local.get(['apiUrl', 'authToken']);
  const apiUrl = settings.apiUrl || DEFAULT_API_URL;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 4000);

  try {
    const res = await fetch(`${apiUrl}/api/phishing/analyze/quick`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        url,
        page_data: pageData,
      }),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (res.ok) {
      return await res.json();
    }
    return null;
  } catch (err) {
    clearTimeout(timeoutId);
    return null;
  }
}
