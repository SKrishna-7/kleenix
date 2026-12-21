import crypto from 'node:crypto';
import { LICENSE_SECRET } from './config.js';

export const PLANS = [
  {
    id: 'starter',
    name: 'Starter',
    tagline: 'For personal Linux boxes & homelabs',
    priceMonthly: 0,
    priceAnnual: 0,
    maxUsers: 3,
    maxStorageGB: 50,
    features: [
      'Up to 3 workspace users',
      '50 GB managed Kleenix quota',
      'Real-time RAM, CPU & Storage monitor',
      'File manager with preview & trash',
      'Public share links (basic)',
      'Community support',
    ],
    capabilities: {
      encryption: true,
      versioning: true,
      gpuMonitoring: true,
      webhooks: false,
      apiKeys: true,
      backups: false,
      auditExport: false,
      maxShareLinks: 10,
    },
  },
  {
    id: 'pro',
    name: 'Pro',
    tagline: 'For engineering teams & GPU workstations',
    priceMonthly: 29,
    priceAnnual: 24,
    maxUsers: 25,
    maxStorageGB: 2000,
    popular: true,
    features: [
      'Up to 25 workspace users with RBAC',
      '2 TB managed Kleenix quota',
      'Full NVIDIA / AMD GPU live telemetry',
      'AES-256-GCM encryption at rest',
      'Unlimited file versions & share links',
      'REST API keys & HMAC webhooks',
      'Instant downloadable backup snapshots',
    ],
    capabilities: {
      encryption: true,
      versioning: true,
      gpuMonitoring: true,
      webhooks: true,
      apiKeys: true,
      backups: true,
      auditExport: true,
      maxShareLinks: 500,
    },
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    tagline: 'For AI labs, MSPs & multi-tenant sales',
    priceMonthly: 99,
    priceAnnual: 79,
    maxUsers: 1000,
    maxStorageGB: 100000,
    features: [
      'Unlimited seats & custom quotas',
      '100 TB+ storage pool management',
      'Multi-GPU cluster telemetry ready',
      'Compliance audit logs + CSV export',
      'White-label commercial resale license',
      'Automated alert rules & SLA webhooks',
      'Priority support & offline license key',
    ],
    capabilities: {
      encryption: true,
      versioning: true,
      gpuMonitoring: true,
      webhooks: true,
      apiKeys: true,
      backups: true,
      auditExport: true,
      maxShareLinks: 100000,
    },
  },
];

export function getPlan(planId) {
  return PLANS.find((p) => p.id === planId) || PLANS[0];
}

function signPayload(b64Payload) {
  return crypto
    .createHmac('sha256', LICENSE_SECRET)
    .update(b64Payload)
    .digest('base64url')
    .slice(0, 24);
}

/**
 * Generates an offline HMAC-signed commercial license key for selling Kleenix.
 * Format: VOS-<base64url(json)>.<sig>
 */
export function generateLicenseKey({ customer, email, plan = 'pro', maxSeats = 25, days = 365 }) {
  const issuedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + Number(days) * 24 * 60 * 60 * 1000).toISOString();
  const payload = {
    id: `LIC-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    customer: String(customer || 'Customer').slice(0, 80),
    email: String(email || '').slice(0, 120),
    plan: ['starter', 'pro', 'enterprise'].includes(plan) ? plan : 'pro',
    maxSeats: Math.max(1, Number(maxSeats) || 25),
    issuedAt,
    expiresAt,
  };
  const b64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = signPayload(b64);
  return { key: `VOS-${b64}.${sig}`, payload };
}

export function verifyLicenseKey(rawKey) {
  if (!rawKey || typeof rawKey !== 'string') {
    return { valid: false, error: 'License key is required' };
  }
  const trimmed = rawKey.trim();
  if (!trimmed.startsWith('VOS-')) {
    return { valid: false, error: 'Invalid key prefix (expected VOS-...)' };
  }
  const body = trimmed.slice(4);
  const dot = body.lastIndexOf('.');
  if (dot <= 0) {
    return { valid: false, error: 'Malformed license key format' };
  }
  const b64 = body.slice(0, dot);
  const sig = body.slice(dot + 1);
  const expected = signPayload(b64);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, error: 'Invalid license signature' };
  }
  try {
    const payload = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
    if (payload.expiresAt && new Date(payload.expiresAt).getTime() < Date.now()) {
      return { valid: false, error: 'License key has expired', payload };
    }
    return { valid: true, payload };
  } catch {
    return { valid: false, error: 'Corrupted license payload' };
  }
}
