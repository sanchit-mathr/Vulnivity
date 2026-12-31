import { useCallback, useEffect, useState } from 'react'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Layout from './components/layout/Layout'
import LoadingSpinner from './components/common/LoadingSpinner'
import Dashboard from './pages/Dashboard'
import Assessments from './pages/Assessments'
import NewAssessment from './pages/NewAssessment'
import AssessmentDetails from './pages/AssessmentDetails'
import Reconnaissance from './pages/Reconnaissance'
import Findings from './pages/Findings'
import FindingDetail from './pages/FindingDetail'
import NewFinding from './pages/NewFinding'
import Reports from './pages/Reports'
import Tools from './pages/Tools'
import Settings from './pages/Settings'
import Login from './pages/Login'
import AssessmentComparison from './pages/AssessmentComparison'
import { api } from './services/api'
import type { AuthStatus } from './types'
import { applyTheme, getStoredTheme, normalizeTheme } from './theme'

const LEGACY_TOKEN_KEY = 'vulnivity_token'

export default function App() {
  const [authLoading, setAuthLoading] = useState(true)
  const [authStatus, setAuthStatus] = useState<AuthStatus>({
    setup_required: false,
    authenticated: false,
    username: null,
    session: null,
  })

  const refreshAuthStatus = useCallback(async () => {
    try {
      const status = await api.get<AuthStatus>('/auth/status')
      setAuthStatus(status)
    } catch {
      setAuthStatus(prev => ({ ...prev, authenticated: false, session: null }))
    } finally {
      setAuthLoading(false)
    }
  }, [])

  useEffect(() => {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(LEGACY_TOKEN_KEY)
    }
    applyTheme(getStoredTheme())
    void refreshAuthStatus()
  }, [refreshAuthStatus])

  useEffect(() => {
    if (!authStatus.authenticated) return
    let active = true
    api
      .get<Record<string, { value: string }>>('/settings')
      .then((data) => {
        if (active && data.app_theme) {
          applyTheme(normalizeTheme(data.app_theme.value))
        }
      })
      .catch(() => {
        // Keep currently cached theme if settings cannot be fetched yet
      })
    return () => {
      active = false
    }
  }, [authStatus.authenticated])

  useEffect(() => {
    const expire = () => {
      setAuthStatus(prev => ({ ...prev, authenticated: false, session: null }))
      void refreshAuthStatus()
    }
    const refresh = () => {
      void refreshAuthStatus()
    }
    window.addEventListener('vulnivity-session-expired', expire)
    window.addEventListener('vulnivity-auth-refresh', refresh)
    return () => {
      window.removeEventListener('vulnivity-session-expired', expire)
      window.removeEventListener('vulnivity-auth-refresh', refresh)
    }
  }, [refreshAuthStatus])

  async function handleLogout() {
    try {
      await api.post('/auth/logout')
    } catch {
      // Clear local UI state even if session already expired
    }
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(LEGACY_TOKEN_KEY)
    }
    setAuthStatus(prev => ({ ...prev, authenticated: false, session: null }))
    await refreshAuthStatus()
  }

  if (authLoading) {
    return (
      <div className="min-h-screen bg-surface-900 flex items-center justify-center">
        <LoadingSpinner size={32} />
      </div>
    )
  }

  if (!authStatus.authenticated) {
    return (
      <Login
        setupRequired={authStatus.setup_required}
        onLogin={() => {
          void refreshAuthStatus()
        }}
      />
    )
  }

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout onLogout={handleLogout} />}>
          <Route index element={<Dashboard />} />
          <Route path="assessments" element={<Assessments />} />
          <Route path="assessments/new" element={<NewAssessment />} />
          <Route path="assessments/:id" element={<AssessmentDetails />} />
          <Route path="assessments/:id/recon" element={<Reconnaissance />} />
          <Route path="assessments/:id/attack-surface" element={<Reconnaissance />} />
          <Route path="assessments/compare" element={<AssessmentComparison />} />
          <Route path="findings" element={<Findings />} />
          <Route path="findings/new" element={<NewFinding />} />
          <Route path="findings/:id" element={<FindingDetail />} />
          <Route path="reports" element={<Reports />} />
          <Route path="tools" element={<Tools />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
