import { neon } from '@neondatabase/serverless';

// Created on first use: neon() throws when DATABASE_URL is unset, and the
// site must still build and deploy before the database is added.
let sql;
export function getSql() {
  if (!sql) {
    // The Neon store is connected with the prefix VAK_, so its URL arrives as
    // VAK_DATABASE_URL; the plain names are fallbacks.
    const url = process.env.VAK_DATABASE_URL || process.env.DATABASE_URL || process.env.POSTGRES_URL;
    if (!url) throw new Error('DATABASE_URL is not set');
    sql = neon(url);
  }
  return sql;
}
