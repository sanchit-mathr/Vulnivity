import { useState, useEffect } from 'react'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Layout from './components/layout/Layout'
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
import { applyTheme, getStoredTheme, normalizeTheme } from './theme'

const TOKEN_KEY = 'vulnivity_token'

export default function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY))

  useEffect(() => {
    applyTheme(getStoredTheme())
  }, [])

  useEffect(() => {
    if (!token) return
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
  }, [token])

  useEffect(() => {
    const expire = () => setToken(null)
    window.addEventListener('vulnivity-session-expired', expire)
    return () => window.removeEventListener('vulnivity-session-expired', expire)
  }, [])

  function handleLogin(newToken: string) {
    localStorage.setItem(TOKEN_KEY, newToken)
    setToken(newToken)
  }

  function handleLogout() {
    localStorage.removeItem(TOKEN_KEY)
    setToken(null)
  }

  if (!token) {
    return <Login onLogin={handleLogin} />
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
