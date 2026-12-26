import ApplicationHealth from '../components/ApplicationHealth'
import { api } from '../services/api'
import { useState } from 'react'
import { ShieldCheck } from 'lucide-react'

interface Props {
  setupRequired?: boolean
  onLogin: () => void
}

export default function Login({ setupRequired = false, onLogin }: Props) {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    if (setupRequired) {
      if (password.length < 8) {
        setError('Password must be at least 8 characters long.')
        return
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.')
        return
      }
    }

    setLoading(true)
    try {
      if (setupRequired) {
        await api.post('/auth/setup', {
          password,
          confirm_password: confirmPassword,
        })
      } else {
        const form = new URLSearchParams()
        form.set('username', username)
        form.set('password', password)
        await api.post('/auth/token', form)
      }
      onLogin()
    } catch (err) {
      setError(err instanceof Error ? err.message : setupRequired ? 'Setup failed' : 'Login failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-surface-900 flex items-center justify-center">
      <div className="w-full max-w-sm">
        <div className="text-center mb-8">
          <div className="flex justify-center mb-3">
            <ShieldCheck size={40} className="text-accent" />
          </div>
          <h1 className="text-2xl font-bold text-white">Vulnivity</h1>
          <p className="text-sm text-gray-500 mt-1">
            {setupRequired ? 'First-time setup: create an admin password' : 'Sign in to continue'}
          </p>
          <div className="mt-2"><ApplicationHealth /></div>
        </div>

        <form onSubmit={submit} className="card space-y-4">
          <div>
            <label className="label">Username</label>
            <input
              className="input"
              value={setupRequired ? 'admin' : username}
              onChange={e => setUsername(e.target.value)}
              readOnly={setupRequired}
              autoComplete="username"
            />
          </div>
          <div>
            <label className="label">{setupRequired ? 'Create Admin Password' : 'Password'}</label>
            <input
              className="input"
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              autoComplete={setupRequired ? 'new-password' : 'current-password'}
              placeholder={setupRequired ? 'Minimum 8 characters' : 'Enter password'}
              minLength={setupRequired ? 8 : undefined}
              required
            />
          </div>
          {setupRequired && (
            <div>
              <label className="label">Confirm Password</label>
              <input
                className="input"
                type="password"
                value={confirmPassword}
                onChange={e => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                placeholder="Re-enter admin password"
                minLength={8}
                required
              />
            </div>
          )}
          {error && (
            <p role="alert" className="text-sm text-red-400">{error}</p>
          )}
          <button type="submit" className="btn-primary w-full" disabled={loading}>
            {loading
              ? (setupRequired ? 'Creating password…' : 'Signing in…')
              : (setupRequired ? 'Create Password & Sign In' : 'Sign in')}
          </button>
        </form>
        <p className="text-xs text-gray-600 text-center mt-4">
          Local-first security assessment platform
        </p>
      </div>
    </div>
  )
}
