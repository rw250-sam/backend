import { createClient } from '@supabase/supabase-js'

function isLegacyAnonKey(key) {
  if (!key.startsWith('eyJ')) return false
  try {
    const payload = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString('utf8'))
    return payload.role === 'anon'
  } catch {
    return false
  }
}

export function createPasswordVerificationClient() {
  const supabaseUrl = process.env.SUPABASE_URL
  const publishableKey = process.env.SUPABASE_ANON_KEY

  if (!supabaseUrl) throw new Error('Missing required SUPABASE_URL in the Express server environment.')
  if (!publishableKey) throw new Error('Missing required SUPABASE_ANON_KEY in the Express server environment.')
  if (!publishableKey.startsWith('sb_publishable_') && !isLegacyAnonKey(publishableKey)) {
    throw new Error('SUPABASE_ANON_KEY must be a publishable key or a legacy anon key.')
  }

  return createClient(supabaseUrl, publishableKey, {
    auth: {
      autoRefreshToken: false,
      detectSessionInUrl: false,
      persistSession: false,
    },
  })
}
