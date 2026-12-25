import assert from 'node:assert/strict'
import test from 'node:test'
import { analyticsEventSchema, maskIpForGeoLookup } from './analyticsPrivacy.js'

test('masks IPv4 addresses before GeoIP lookup', () => {
  assert.equal(maskIpForGeoLookup('203.0.113.42'), '203.0.113.0')
  assert.equal(maskIpForGeoLookup('::ffff:192.0.2.42'), '192.0.2.0')
})

test('masks IPv6 addresses to a /48 network', () => {
  assert.equal(maskIpForGeoLookup('2001:4860:1234:abcd::1'), '2001:4860:1234:0:0:0:0:0')
})

test('returns no lookup address for invalid IP values', () => {
  assert.equal(maskIpForGeoLookup('not-an-ip'), null)
  assert.equal(maskIpForGeoLookup(null), null)
})

test('accepts only approved page views and click events', () => {
  const visitor_id = '9c858901-8a57-4791-81fe-4c455b099bc9'
  assert.equal(analyticsEventSchema.safeParse({
    visitor_id, event: 'page_view', path: '/projects', label: null,
  }).success, true)
  assert.equal(analyticsEventSchema.safeParse({
    visitor_id, event: 'click', path: '/contact', label: 'whatsapp',
  }).success, true)
})

test('rejects form contents, query strings, and unsupported clicks', () => {
  const base = { visitor_id: '9c858901-8a57-4791-81fe-4c455b099bc9', event: 'click', path: '/contact', label: 'contact' }
  assert.equal(analyticsEventSchema.safeParse({ ...base, message: 'private form content' }).success, false)
  assert.equal(analyticsEventSchema.safeParse({ ...base, path: '/contact?email=private' }).success, false)
  assert.equal(analyticsEventSchema.safeParse({ ...base, label: 'submit_form' }).success, false)
  assert.equal(analyticsEventSchema.safeParse({ ...base, path: '/admin' }).success, false)
})
