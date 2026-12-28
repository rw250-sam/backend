import { Router } from 'express'
import { rateLimit } from 'express-rate-limit'
import {
  accountEmailChangeSchema,
  adminInviteSchema,
  adminUserIdSchema,
  extractBearerToken,
} from '../adminAccountValidation.js'
import { supabaseAdmin } from '../supabaseAdminClient.js'
import { createPasswordVerificationClient } from '../supabaseAuthClient.js'

const router = Router()
let mutationQueue = Promise.resolve()

function serializeMutation(work) {
  const result = mutationQueue.then(work)
  mutationQueue = result.then(() => undefined, () => undefined)
  return result
}

function reportFailure(message, error) {
  console.error(message, { code: error?.code ?? 'unknown' })
}

async function requireAdmin(req, res, next) {
  const token = extractBearerToken(req.get('authorization'))
  if (!token) return res.status(401).json({ error: 'A valid Bearer token is required.' })

  try {
    const { data: authData, error: authError } = await supabaseAdmin.auth.getUser(token)
    if (authError || !authData.user) return res.status(401).json({ error: 'Your session is invalid or expired.' })

    const { data: adminRow, error: adminError } = await supabaseAdmin
      .from('admins')
      .select('user_id')
      .eq('user_id', authData.user.id)
      .maybeSingle()
    if (adminError) {
      reportFailure('Admin account authorization lookup failed.', adminError)
      return res.status(503).json({ error: 'Admin access could not be verified right now.' })
    }
    if (!adminRow) return res.status(403).json({ error: 'Admin access is required.' })

    req.adminUser = authData.user
    return next()
  } catch (error) {
    reportFailure('Admin account authorization failed.', error)
    return res.status(503).json({ error: 'Admin access could not be verified right now.' })
  }
}

router.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many account management requests. Try again later.' },
}))
router.use(requireAdmin)

router.patch('/email', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many password checks. Try again in 15 minutes.' },
}), async (req, res) => {
  const parsed = accountEmailChangeSchema.safeParse(req.body)
  if (!parsed.success) {
    return res.status(400).json({ error: 'Enter a valid new email and your current password.' })
  }
  if (!req.adminUser.email) {
    return res.status(409).json({ error: 'This account does not have an email address to verify against.' })
  }
  if (parsed.data.email === req.adminUser.email?.toLowerCase()) {
    return res.status(400).json({ error: 'Enter a different sign-in email address.' })
  }

  try {
    const verifier = createPasswordVerificationClient()
    const { data: verification, error: verificationError } = await verifier.auth.signInWithPassword({
      email: req.adminUser.email,
      password: parsed.data.current_password,
    })
    if (verificationError || verification.user?.id !== req.adminUser.id) {
      return res.status(401).json({ error: 'The current password is incorrect.' })
    }
    if (!verification.session) {
      return res.status(401).json({ error: 'Password verification did not complete. The email was not changed.' })
    }

    const { data, error } = await supabaseAdmin.auth.admin.updateUserById(req.adminUser.id, {
      email: parsed.data.email,
      email_confirm: true,
    })
    if (error) {
      if (isDuplicateEmailError(error)) {
        return res.status(409).json({ error: 'That email address is already in use.' })
      }
      reportFailure('Admin email update failed.', error)
      return res.status(503).json({ error: 'The email could not be updated right now.' })
    }
    if (!data.user) return res.status(503).json({ error: 'The email could not be updated right now.' })

    return res.json({
      user: {
        id: data.user.id,
        email: data.user.email ?? parsed.data.email,
        user_metadata: data.user.user_metadata ?? {},
      },
    })
  } catch (error) {
    reportFailure('Admin email update failed.', error)
    return res.status(503).json({ error: 'The email could not be updated right now.' })
  }
})

router.get('/', async (req, res) => {
  try {
    const { data: rows, error } = await supabaseAdmin.from('admins').select('user_id')
    if (error) {
      reportFailure('Admin account list query failed.', error)
      return res.status(503).json({ error: 'Admin accounts could not be loaded.' })
    }

    const admins = await Promise.all((rows ?? []).map(async ({ user_id }) => {
      const { data, error: userError } = await supabaseAdmin.auth.admin.getUserById(user_id)
      if (userError || !data.user) throw userError ?? new Error('Admin auth user is missing.')
      return {
        user_id: data.user.id,
        email: data.user.email ?? '',
        full_name: data.user.user_metadata?.full_name ?? '',
        created_at: data.user.created_at,
      }
    }))
    return res.json({ admins })
  } catch (error) {
    reportFailure('Admin account details could not be loaded.', error)
    return res.status(503).json({ error: 'Admin accounts could not be loaded.' })
  }
})

function isDuplicateEmailError(error) {
  const message = String(error?.message ?? '').toLowerCase()
  return error?.code === 'email_exists'
    || message.includes('already registered')
    || message.includes('already been registered')
    || message.includes('already exists')
}

router.post('/', async (req, res) => {
  const parsed = adminInviteSchema.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email and a temporary password of at least 4 characters.' })

  return serializeMutation(async () => {
    let createdUser
    try {
      const { data, error } = await supabaseAdmin.auth.admin.createUser({
        email: parsed.data.email,
        password: parsed.data.temporary_password,
        email_confirm: true,
      })
      if (error) {
        if (isDuplicateEmailError(error)) {
          return res.status(409).json({ error: 'An account with that email already exists. No account was changed.' })
        }
        reportFailure('Admin account creation failed.', error)
        return res.status(503).json({ error: 'The admin account could not be created.' })
      }
      if (!data.user) return res.status(503).json({ error: 'The admin account could not be created.' })
      createdUser = data.user

      let insertError
      try {
        ({ error: insertError } = await supabaseAdmin.from('admins').insert({ user_id: createdUser.id }))
      } catch (error) {
        insertError = error
      }
      if (insertError) {
        let rollbackError
        try {
          ({ error: rollbackError } = await supabaseAdmin.auth.admin.deleteUser(createdUser.id))
        } catch (error) {
          rollbackError = error
        }
        if (rollbackError) {
          console.error('Admin row insert failed and the new auth user could not be removed.', {
            insertCode: insertError.code ?? 'unknown',
            rollbackCode: rollbackError.code ?? 'unknown',
          })
          return res.status(503).json({
            error: 'Admin access could not be saved, and automatic cleanup failed. Contact the site owner.',
          })
        }
        reportFailure('Admin row insert failed; the newly created auth user was removed.', insertError)
        return res.status(503).json({ error: 'Admin access could not be saved. The new login was removed.' })
      }

      return res.status(201).json({
        admin: {
          user_id: createdUser.id,
          email: createdUser.email ?? parsed.data.email,
          full_name: createdUser.user_metadata?.full_name ?? '',
          created_at: createdUser.created_at,
        },
      })
    } catch (error) {
      reportFailure('Admin account creation failed.', error)
      return res.status(503).json({ error: 'The admin account could not be created.' })
    }
  })
})

router.delete('/:userId', async (req, res) => {
  const parsedId = adminUserIdSchema.safeParse(req.params.userId)
  if (!parsedId.success) return res.status(400).json({ error: 'Invalid admin user id.' })
  if (parsedId.data === req.adminUser.id) {
    return res.status(400).json({ error: 'You cannot remove your own admin access.' })
  }

  return serializeMutation(async () => {
    try {
      const { data: target, error: targetError } = await supabaseAdmin.from('admins')
        .select('user_id')
        .eq('user_id', parsedId.data)
        .maybeSingle()
      if (targetError) {
        reportFailure('Admin removal target lookup failed.', targetError)
        return res.status(503).json({ error: 'Admin access could not be removed.' })
      }
      if (!target) return res.status(404).json({ error: 'That user is not an administrator.' })

      const { count, error: countError } = await supabaseAdmin.from('admins')
        .select('user_id', { count: 'exact', head: true })
      if (countError || count === null) {
        reportFailure('Admin count query failed.', countError)
        return res.status(503).json({ error: 'The administrator count could not be verified.' })
      }
      if (count <= 1) return res.status(409).json({ error: 'The last administrator cannot be removed.' })

      const { data: removed, error: deleteError } = await supabaseAdmin.from('admins')
        .delete()
        .eq('user_id', parsedId.data)
        .select('user_id')
        .maybeSingle()
      if (deleteError) {
        reportFailure('Admin row removal failed.', deleteError)
        return res.status(503).json({ error: 'Admin access could not be removed.' })
      }
      if (!removed) return res.status(404).json({ error: 'That user is not an administrator.' })
      return res.status(204).end()
    } catch (error) {
      reportFailure('Admin row removal failed.', error)
      return res.status(503).json({ error: 'Admin access could not be removed.' })
    }
  })
})

export default router
