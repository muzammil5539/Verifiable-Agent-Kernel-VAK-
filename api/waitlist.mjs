// Vercel Function for the VAK Cloud waitlist form at /cloud/.
import { handleSignup } from '../site/waitlist/core.js';
import { getSql } from '../site/waitlist/db.js';

export function POST(request) {
  return handleSignup(request, getSql);
}

export function GET(request) {
  return handleSignup(request, getSql);
}
