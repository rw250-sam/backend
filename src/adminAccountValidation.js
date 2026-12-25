import { z } from 'zod'

export const adminInviteSchema = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email().max(254)),
  temporary_password: z.string().min(12).max(128),
}).strict()

export const adminUserIdSchema = z.uuid()

export function extractBearerToken(header) {
  const match = /^Bearer\s+(\S+)$/i.exec(header ?? '')
  return match?.[1] ?? null
}
