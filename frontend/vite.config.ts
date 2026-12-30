import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  // The example on the Terraform page is the same file the scanner tests use.
  server: { port: 7501, host: '127.0.0.1', fs: { allow: ['..'] }, proxy: { '/api': 'http://127.0.0.1:7500' } },
  build: { sourcemap: false, assetsInlineLimit: 0, target: 'es2022' },
})
