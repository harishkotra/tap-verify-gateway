import { serve } from '@hono/node-server'
import app from './server.js'

const PORT = Number(process.env.PORT) || 3000

serve({ fetch: app.fetch, port: PORT }, (info) => {
  console.log(`TAP Verify Gateway listening on :${info.port}`)
  console.log(`Upstream: ${process.env.UPSTREAM_URL || 'http://localhost:8080'}`)
  console.log(`Pinned origin: ${process.env.PUBLIC_ORIGIN || 'https://app.visacli.sh'}`)
})