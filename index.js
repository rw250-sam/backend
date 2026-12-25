import 'dotenv/config'
import express from 'express'
import cors from 'cors'
import helmet from 'helmet'
import contact from './src/routes/contact.js'
import analytics from './src/routes/analytics.js'
import adminAccounts from './src/routes/adminAccounts.js'

const app = express()

app.get('/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    message: 'Form8 Studio backend is running',
  })
})

app.set('trust proxy', process.env.RENDER === 'true' ? 1 : false)
app.use(helmet())
const allowedOrigins = process.env.ALLOWED_ORIGINS
  ?.split(',')
  .map((origin) => origin.trim())
  .filter(Boolean)

if (!allowedOrigins?.length) {
  throw new Error('ALLOWED_ORIGINS must contain at least one allowed origin')
}

app.use(cors({ origin: allowedOrigins }))
app.use(express.json({ limit: '10kb' }))
app.use('/api/contact', contact)
app.use('/api/analytics', analytics)
app.use('/api/admin/accounts', adminAccounts)

app.get('/api/health', (req, res) => res.json({ ok: true }))

const port = Number(process.env.PORT || 5000)
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('PORT must be an integer between 1 and 65535')
}

const server = app.listen(port)

server.on('listening', () => {
  console.log(`API server listening on port ${port}`)
})

server.on('error', (error) => {
  if (error.code === 'EADDRINUSE') {
    console.error(
      `Port ${port} is already in use. Stop the other server process or set PORT to a free port.`,
    )
    process.exitCode = 1
    return
  }

  throw error
})