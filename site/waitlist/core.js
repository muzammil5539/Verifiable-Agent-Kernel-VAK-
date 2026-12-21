// Waitlist sign-up logic for VAK Cloud. The database call is passed in, so
// this file has no dependencies and can be tested without a database.

export const PLANS = ['', 'Starter', 'Team', 'Integration help'];
export const AGENTS = ['', 'None yet', '1 to 2', '3 to 10', 'More than 10'];
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

// Returns { ok: true, entry } or { ok: false, error }.
export function validate(body) {
  if (!body || typeof body !== 'object') return { ok: false, error: 'Send the form as JSON.' };
  const str = (v) => (typeof v === 'string' ? v.trim() : '');
  const email = str(body.email).toLowerCase();
  if (!email || email.length > 254 || !EMAIL.test(email)) {
    return { ok: false, error: 'Enter a valid email address.' };
  }
  const plan = str(body.plan);
  const agents = str(body.agents);
  if (!PLANS.includes(plan)) return { ok: false, error: 'Pick a plan from the list.' };
  if (!AGENTS.includes(agents)) return { ok: false, error: 'Pick a number of agents from the list.' };
  const use = str(body.use);
  if (use.length > 300) return { ok: false, error: 'Keep the description under 300 characters.' };
  return { ok: true, entry: { email, plan: plan || null, agents: agents || null, use: use || null } };
}

export async function ensureTable(sql) {
  await sql`CREATE TABLE IF NOT EXISTS waitlist (
    id serial PRIMARY KEY,
    email text UNIQUE NOT NULL,
    plan text,
    agents text,
    use_case text,
    created_at timestamptz NOT NULL DEFAULT now()
  )`;
}

// Handles one POST. getSql returns the tagged-template SQL function.
export async function handleSignup(request, getSql) {
  if (request.method !== 'POST') return json(405, { error: 'Use POST.' });
  if (!(request.headers.get('content-type') || '').includes('application/json')) {
    return json(415, { error: 'Send the form as JSON.' });
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return json(400, { error: 'Send the form as JSON.' });
  }
  // Bots fill the hidden "website" field; pretend it worked and store nothing.
  if (body && typeof body.website === 'string' && body.website.trim()) return json(200, { ok: true });
  const v = validate(body);
  if (!v.ok) return json(400, { error: v.error });

  let sql;
  try {
    sql = getSql();
  } catch {
    return json(503, { error: 'Sign-ups are not open yet. Please try again later.' });
  }
  try {
    await ensureTable(sql);
    const { email, plan, agents, use } = v.entry;
    // Same answer whether or not the email was already there, so the form
    // doesn't reveal who is on the list.
    await sql`INSERT INTO waitlist (email, plan, agents, use_case)
      VALUES (${email}, ${plan}, ${agents}, ${use})
      ON CONFLICT (email) DO NOTHING`;
  } catch (err) {
    console.error('waitlist insert failed:', err?.message);
    return json(500, { error: 'Something went wrong. Please try again in a minute.' });
  }
  return json(200, { ok: true });
}
