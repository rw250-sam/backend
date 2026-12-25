import geoip from 'geoip-lite'
import ipaddr from 'ipaddr.js'
import { z } from 'zod'

const clickLabels = ['whatsapp', 'view_projects', 'contact', 'project_card']

export const analyticsEventSchema = z.object({
  visitor_id: z.uuid(),
  event: z.enum(['page_view', 'click']),
  path: z.string().trim().min(1).max(300).regex(/^\/(?!\/)/)
    .refine((path) => !path.includes('?') && !path.includes('#')),
  label: z.enum(clickLabels).nullable(),
}).strict().superRefine((event, context) => {
  if (/^\/admin(?:\/|$)/i.test(event.path)) {
    context.addIssue({ code: 'custom', path: ['path'], message: 'Admin routes are not tracked.' })
  }
  if (event.event === 'page_view' && event.label !== null) {
    context.addIssue({ code: 'custom', path: ['label'], message: 'Page views must not have a click label.' })
  }
  if (event.event === 'click' && event.label === null) {
    context.addIssue({ code: 'custom', path: ['label'], message: 'Clicks require a recognized label.' })
  }
})

export function maskIpForGeoLookup(ip) {
  if (typeof ip !== 'string') return null

  try {
    const address = ipaddr.process(ip)
    const bytes = address.toByteArray()
    if (address.kind() === 'ipv4') {
      bytes[3] = 0
      return bytes.join('.')
    }

    bytes.fill(0, 6)
    return new ipaddr.IPv6(bytes).toNormalizedString()
  } catch {
    return null
  }
}

export function approximateLocation(ip) {
  const maskedIp = maskIpForGeoLookup(ip)
  if (!maskedIp) return { city: null, country: null }

  const location = geoip.lookup(maskedIp)
  return {
    city: location?.city || null,
    country: location?.country || null,
  }
}
