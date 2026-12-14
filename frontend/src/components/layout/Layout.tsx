import ApplicationHealth from '../ApplicationHealth'
import { Outlet } from 'react-router-dom'
import Sidebar from '../navigation/Sidebar'

interface Props {
  onLogout?: () => void
}

export default function Layout({ onLogout }: Props) {
  return (
    <div className="flex h-screen bg-surface-900 overflow-hidden">
      <Sidebar onLogout={onLogout} />
      <main className="flex-1 overflow-y-auto">
        <div className="p-6">
          <div className="mb-3"><ApplicationHealth /></div>
          <Outlet />
        </div>
      </main>
    </div>
  )
}
