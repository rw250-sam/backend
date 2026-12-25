import { Router } from 'express'
import { rateLimit } from 'express-rate-limit'
import { z } from 'zod'
import { supabaseAdmin as db } from '../supabaseAdminClient.js'
const schema = z.object({
  name: z.string().trim().min(2).max(50),
  phone: z.string().trim().regex(/^\+?[0-9 ()-]{9,20}$/),
  email: z.email().max(100),
  message: z.string().trim().min(10).max(1000),
  type: z.enum(['Residential', 'Commercial', 'Hospitality']),
  website: z.string().max(0).optional(),
})

const router = Router()
router.post('/', rateLimit({ windowMs: 10 * 60 * 1000, limit: 5, message: { error: 'Too many messages' } }), async (req, res) => {
  const parsed = schema.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'Please check your details' })
  const { type, website, ...contact } = parsed.data
  if (website) return res.status(201).json({ ok: true })

  try {
    const { error } = await db.from('contacts').insert({ ...contact, project_type: type })
    if (error) {
      console.error('Supabase contact insert failed:', {
        code: error.code,
        message: error.message,
        hint: error.hint,
      })
      return res.status(500).json({ error: 'Could not save your message.' })
    }
    return res.status(201).json({ ok: true })
  } catch (error) {
    console.error('Unable to save contact enquiry:', {
      code: error.code ?? 'unknown',
      message: error.message ?? 'Unknown Supabase error.',
      hint: error.hint ?? null,
    })
    return res.status(500).json({ error: 'Could not save your message.' })
  }
})

export default router
