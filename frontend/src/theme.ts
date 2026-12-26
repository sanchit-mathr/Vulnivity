export type AppTheme = 'dark' | 'light'

const THEME_KEY = 'vulnivity_theme'

export function normalizeTheme(value: unknown): AppTheme {
  return String(value ?? '').trim().toLowerCase() === 'light' ? 'light' : 'dark'
}

export function getStoredTheme(): AppTheme {
  try {
    return normalizeTheme(localStorage.getItem(THEME_KEY))
  } catch {
    return 'dark'
  }
}

export function applyTheme(theme: AppTheme): void {
  const resolved = normalizeTheme(theme)
  const root = document.documentElement
  root.classList.remove('dark', 'light')
  root.classList.add(resolved)
  root.dataset.theme = resolved
  root.style.colorScheme = resolved
  try {
    localStorage.setItem(THEME_KEY, resolved)
  } catch {
    // Ignore storage quota or private browsing errors
  }
  window.dispatchEvent(new CustomEvent('vulnivity-theme-changed', { detail: resolved }))
}
