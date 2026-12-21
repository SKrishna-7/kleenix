#!/usr/bin/env node
import { generateLicenseKey } from '../server/license.js';

const args = Object.fromEntries(
  process.argv.slice(2).map((arg) => {
    const [k, v] = arg.replace(/^--/, '').split('=');
    return [k, v ?? true];
  })
);

const customer = args.customer || 'Commercial Customer';
const email = args.email || 'buyer@example.com';
const plan = args.plan || 'enterprise';
const maxSeats = Number(args.seats || (plan === 'enterprise' ? 500 : 25));
const days = Number(args.days || 365);

const { key, payload } = generateLicenseKey({ customer, email, plan, maxSeats, days });

console.log('\n=== VaultOS Signed Commercial License ===');
console.log('License ID :', payload.id);
console.log('Customer   :', payload.customer);
console.log('Plan       :', payload.plan.toUpperCase());
console.log('Max Seats  :', payload.maxSeats);
console.log('Expires At :', payload.expiresAt);
console.log('\nKey:\n' + key + '\n');
