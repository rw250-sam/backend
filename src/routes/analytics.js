import { Router } from 'express'
import { rateLimit } from 'express-rate-limit'
import { analyticsEventSchema, approximateLocation, maskIpForGeoLookup } from '../analyticsPrivacy.js'
import { supabaseAdmin as db } from '../supabaseAdminClient.js'

const analyticsRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => `network:${maskIpForGeoLookup(req.ip) ?? 'unknown'}`,
  validate: { keyGeneratorIpFallback: false },
  message: { error: 'Too many analytics events. Try again later.' },
})

const RETENTION_DAYS = 90
const DAY_MS = 24 * 60 * 60 * 1000

async function removeExpiredEvents() {
  const cutoff = new Date(Date.now() - RETENTION_DAYS * DAY_MS).toISOString()
  try {
    const { error } = await db.from('analytics_events').delete().lt('created_at', cutoff)
    if (error) console.error('Analytics retention cleanup failed:', error.code ?? 'unknown')
  } catch {
    console.error('Analytics retention cleanup failed.')
  }
}

void removeExpiredEvents()
const cleanupTimer = setInterval(() => { void removeExpiredEvents() }, DAY_MS)
cleanupTimer.unref()

const router = Router()
router.post('/', analyticsRateLimit, async (req, res) => {
  const parsed = analyticsEventSchema.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'Invalid analytics event.' })

  const location = approximateLocation(req.ip)
  try {
    const { error } = await db.from('analytics_events').insert({
      visitor_id: parsed.data.visitor_id,
      event: parsed.data.event,
      path: parsed.data.path,
      label: parsed.data.label,
      city: location.city,
      country: location.country,
      consent_version: 1,
    })
    if (error) {
      console.error('Analytics event could not be saved:', error.code ?? 'unknown')
      return res.status(503).json({ error: 'Analytics event could not be saved.' })
    }
  } catch {
    console.error('Analytics event could not be saved.')
    return res.status(503).json({ error: 'Analytics event could not be saved.' })
  }

  return res.status(202).json({ ok: true })
})

export default router
