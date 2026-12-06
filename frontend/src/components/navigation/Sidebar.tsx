import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard,
  ClipboardList,
  Bug,
  FileText,
  Wrench,
  Settings,
  ShieldCheck,
  LogOut,
  GitCompare,
} from 'lucide-react'

const navItems = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/assessments', label: 'Assessments', icon: ClipboardList },
  { to: '/assessments/compare', label: 'Compare', icon: GitCompare },
  { to: '/findings', label: 'Findings', icon: Bug },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/tools', label: 'Tools', icon: Wrench },
  { to: '/settings', label: 'Settings', icon: Settings },
]

interface Props {
  onLogout?: () => void
}

export default function Sidebar({ onLogout }: Props) {
  return (
    <aside className="w-56 flex-shrink-0 bg-surface-800 border-r border-surface-600 flex flex-col">
      {/* Brand */}
      <div className="flex items-center gap-2 px-4 py-5 border-b border-surface-600">
        <ShieldCheck className="text-accent" size={22} />
        <span className="font-semibold text-white tracking-wide">Vulnivity</span>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-2 py-4 space-y-0.5">
        {navItems.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-accent/10 text-accent'
                  : 'text-gray-400 hover:text-gray-100 hover:bg-surface-700'
              }`
            }
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>

      {/* Footer */}
      <div className="px-4 py-3 border-t border-surface-600 space-y-2">
        {onLogout && (
          <button
            onClick={onLogout}
            className="flex items-center gap-2 text-xs text-gray-500 hover:text-gray-300 w-full"
          >
            <LogOut size={12} /> Sign out
          </button>
        )}
        <p className="text-xs text-gray-600">v0.4.0 · All phases</p>
      </div>
    </aside>
  )
}
