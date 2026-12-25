import assert from 'node:assert/strict'
import test from 'node:test'
import { adminInviteSchema, adminUserIdSchema, extractBearerToken } from './adminAccountValidation.js'

test('extracts only a well-formed bearer token', () => {
  assert.equal(extractBearerToken('Bearer eyJhbGciOi.test-token'), 'eyJhbGciOi.test-token')
  assert.equal(extractBearerToken('bearer token-value'), 'token-value')
  assert.equal(extractBearerToken('Basic token-value'), null)
  assert.equal(extractBearerToken('Bearer token one'), null)
  assert.equal(extractBearerToken(undefined), null)
})

test('normalizes and validates admin invitation input', () => {
  const parsed = adminInviteSchema.safeParse({
    email: '  ADMIN@EXAMPLE.COM ',
    temporary_password: 'a-temporary-password',
  })
  assert.equal(parsed.success, true)
  if (parsed.success) assert.equal(parsed.data.email, 'admin@example.com')
})

test('rejects weak or extra invitation fields', () => {
  assert.equal(adminInviteSchema.safeParse({
    email: 'admin@example.com',
    temporary_password: 'short',
  }).success, false)
  assert.equal(adminInviteSchema.safeParse({
    email: 'admin@example.com',
    temporary_password: 'a-temporary-password',
    access_token: 'must-not-be-accepted',
  }).success, false)
})

test('validates admin ids as UUIDs', () => {
  assert.equal(adminUserIdSchema.safeParse('9c858901-8a57-4791-81fe-4c455b099bc9').success, true)
  assert.equal(adminUserIdSchema.safeParse('not-a-user-id').success, false)
})
