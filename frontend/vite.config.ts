import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

const config = loadEnv('development', '..', ['APP_HOST', 'APP_PORT', 'FRONTEND_PORT'])
const host = config.APP_HOST || '::1'
if (!['127.0.0.1', '::1'].includes(host)) throw new Error('APP_HOST must be loopback')
const backend = host === '::1' ? '[::1]' : host
const port = Number(config.APP_PORT || 8000)
const frontendPort = Number(config.FRONTEND_PORT || 5173)
if (![port, frontendPort].every(p => Number.isInteger(p) && p > 0 && p <= 65535) || port === frontendPort) {
  throw new Error('Invalid or conflicting APP_PORT and FRONTEND_PORT')
}

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: frontendPort,
    strictPort: true,
    hmr: {
      overlay: false,
    },
    proxy: {
      '/api': {
        target: 'http://' + backend + ':' + port,
        changeOrigin: true,
        ws: true,
      },
    },
  },
  resolve: {
    alias: {
      '@': '/src',
    },
  },
})
