import { createClient } from '@supabase/supabase-js'

const supabaseUrl = process.env.SUPABASE_URL
const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY

if (!supabaseUrl) throw new Error('Missing required SUPABASE_URL in the Express server environment.')
if (!serviceRoleKey) {
  throw new Error('Missing required SUPABASE_SERVICE_ROLE_KEY in the Express server environment.')
}
if (serviceRoleKey.startsWith('sb_publishable_')) {
  throw new Error('SUPABASE_SERVICE_ROLE_KEY must be a secret key, not a publishable key.')
}

const isLegacyServiceRoleKey = () => {
  if (!serviceRoleKey.startsWith('eyJ')) return false
  try {
    const payload = JSON.parse(Buffer.from(serviceRoleKey.split('.')[1], 'base64url').toString('utf8'))
    return payload.role === 'service_role'
  } catch {
    return false
  }
}

if (!serviceRoleKey.startsWith('sb_secret_') && !isLegacyServiceRoleKey()) {
  throw new Error('SUPABASE_SERVICE_ROLE_KEY must be an sb_secret_ key or a legacy service_role key.')
}

export const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
  auth: { persistSession: false },
})
