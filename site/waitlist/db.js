import { neon } from '@neondatabase/serverless';

// Created on first use: neon() throws when DATABASE_URL is unset, and the
// site must still build and deploy before the database is added.
let sql;
export function getSql() {
  if (!sql) {
    const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
    if (!url) throw new Error('DATABASE_URL is not set');
    sql = neon(url);
  }
  return sql;
}
