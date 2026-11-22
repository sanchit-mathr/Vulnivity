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

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="assessments" element={<Assessments />} />
          <Route path="assessments/new" element={<NewAssessment />} />
          <Route path="assessments/:id" element={<AssessmentDetails />} />
          <Route path="assessments/:id/recon" element={<Reconnaissance />} />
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
