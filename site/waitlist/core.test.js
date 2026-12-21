import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleSignup, validate } from './core.js';

// A stand-in for neon(): records each query and its values.
function fakeSql({ fail = false } = {}) {
  const calls = [];
  const sql = async (strings, ...values) => {
    if (fail) throw new Error('db down');
    calls.push({ text: strings.join('?'), values });
    return [];
  };
  return { sql, calls };
}

const post = (body, headers = { 'content-type': 'application/json' }) =>
  new Request('https://example.test/api/waitlist', {
    method: 'POST',
    headers,
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

test('saves a valid sign-up with a lowercased email', async () => {
  const { sql, calls } = fakeSql();
  const res = await handleSignup(post({ email: ' Ana@Example.COM ', plan: 'Team', agents: '1 to 2', use: 'refunds' }), () => sql);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
  const insert = calls.find((c) => c.text.includes('INSERT INTO waitlist'));
  assert.deepEqual(insert.values, ['ana@example.com', 'Team', '1 to 2', 'refunds']);
  assert.match(insert.text, /ON CONFLICT \(email\) DO NOTHING/);
});

test('empty optional fields are stored as null', () => {
  const v = validate({ email: 'a@b.co', plan: '', agents: '', use: '' });
  assert.deepEqual(v.entry, { email: 'a@b.co', plan: null, agents: null, use: null });
});

test('rejects a bad email, unknown plan or agent count, and a long description', async () => {
  for (const body of [
    { email: 'not-an-email' },
    { email: 'a@b.co', plan: 'Enterprise' },
    { email: 'a@b.co', agents: '1000' },
    { email: 'a@b.co', use: 'x'.repeat(301) },
    { email: 'a'.repeat(250) + '@b.co' },
  ]) {
    const { sql, calls } = fakeSql();
    const res = await handleSignup(post(body), () => sql);
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(calls.length, 0);
  }
});

test('a filled honeypot field returns ok and stores nothing', async () => {
  const { sql, calls } = fakeSql();
  const res = await handleSignup(post({ email: 'bot@spam.io', website: 'http://spam' }), () => sql);
  assert.equal(res.status, 200);
  assert.equal(calls.length, 0);
});

test('only accepts POST with a JSON body', async () => {
  const { sql } = fakeSql();
  assert.equal((await handleSignup(new Request('https://example.test/api/waitlist'), () => sql)).status, 405);
  assert.equal((await handleSignup(post('email=a@b.co', { 'content-type': 'application/x-www-form-urlencoded' }), () => sql)).status, 415);
  assert.equal((await handleSignup(post('{not json'), () => sql)).status, 400);
});

test('says sign-ups are not open when the database is not set up', async () => {
  const res = await handleSignup(post({ email: 'a@b.co' }), () => { throw new Error('DATABASE_URL is not set'); });
  assert.equal(res.status, 503);
});

test('a database error gives a 500 with a plain message', async () => {
  const { sql } = fakeSql({ fail: true });
  const res = await handleSignup(post({ email: 'a@b.co' }), () => sql);
  assert.equal(res.status, 500);
  assert.match((await res.json()).error, /try again/);
});
