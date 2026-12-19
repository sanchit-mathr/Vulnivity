import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './styles/globals.css'

class ApplicationBoundary extends React.Component<React.PropsWithChildren> {
  state = { failed: false, notices: [] as { message: string; requestId: string }[] }

  notify = (message: string, requestId = '') => {
    this.setState((state: typeof this.state) => ({
      notices: [{ message, requestId }, ...state.notices.filter(item => item.message !== message)].slice(0, 5),
    }))
  }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  onApiError = (event: Event) => {
    const { message, requestId } = (event as CustomEvent).detail
    this.notify(message, requestId)
  }

  onFailure = () => {
    this.notify('CLIENT-UNEXPECTED — An unexpected interface error occurred.')
  }

  componentDidMount() {
    window.addEventListener('vulnivity-error', this.onApiError)
    window.addEventListener('error', this.onFailure)
    window.addEventListener('unhandledrejection', this.onFailure)
  }

  componentWillUnmount() {
    window.removeEventListener('vulnivity-error', this.onApiError)
    window.removeEventListener('error', this.onFailure)
    window.removeEventListener('unhandledrejection', this.onFailure)
  }

  render() {
    const { failed, notices } = this.state
    const [current] = notices
    if (failed) return <div role="alert" className="p-6 text-red-400">
      CLIENT-RENDER — This page could not be displayed. <a href="/">Return to dashboard</a>
    </div>
    return <>
      {this.props.children}
      {current && <aside role="alert" className="fixed bottom-4 right-4 z-50 max-w-md rounded-lg border border-red-700 bg-gray-950 p-4 text-sm text-red-200 shadow-lg">
        <button className="float-right ml-4 underline" onClick={() => this.setState({ notices: notices.slice(1) })}>Dismiss{notices.length > 1 && ' (+' + (notices.length - 1) + ')'}</button>
        <p className="break-words">{current.message}</p>
        {current.requestId && <code className="mt-1 block select-all break-all text-xs">Request {current.requestId}</code>}
      </aside>}
    </>
  }
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ApplicationBoundary><App /></ApplicationBoundary>
  </React.StrictMode>,
)
