import crypto from 'node:crypto';
import { db } from './db.js';

export async function dispatchWebhookEvent(eventType, data) {
  let hooks = [];
  try {
    hooks = db
      .prepare('SELECT * FROM webhooks WHERE enabled = 1')
      .all()
      .filter((h) => {
        try {
          const events = JSON.parse(h.events_json || '[]');
          return events.includes('*') || events.includes(eventType);
        } catch {
          return false;
        }
      });
  } catch {
    return [];
  }

  const results = [];
  for (const hook of hooks) {
    const res = await sendSingleWebhook(hook, eventType, data);
    results.push(res);
  }
  return results;
}

export async function sendSingleWebhook(hook, eventType, data) {
  const payloadObj = {
    id: `evt_${crypto.randomBytes(8).toString('hex')}`,
    event: eventType,
    timestamp: new Date().toISOString(),
    data,
  };
  const body = JSON.stringify(payloadObj);
  const sig = crypto
    .createHmac('sha256', hook.secret || '')
    .update(body)
    .digest('hex');

  let statusCode = 0;
  let success = 0;
  let responseText = '';
  const started = Date.now();

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetch(hook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'VaultOS-Webhook/1.0',
        'X-VaultOS-Event': eventType,
        'X-VaultOS-Signature': `sha256=${sig}`,
      },
      body,
      signal: controller.signal,
    });
    clearTimeout(timer);
    statusCode = resp.status;
    success = resp.ok ? 1 : 0;
    responseText = (await resp.text()).slice(0, 300);
  } catch (err) {
    responseText = err.name === 'AbortError' ? 'Timed out after 5s' : String(err.message || err).slice(0, 300);
  }

  const durationMs = Date.now() - started;
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO webhook_deliveries (webhook_id, event, status_code, success, duration_ms, response_snippet, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(hook.id, eventType, statusCode, success, durationMs, responseText, now);

  db.prepare(
    `UPDATE webhooks SET last_triggered_at = ?, last_status = ? WHERE id = ?`
  ).run(now, statusCode || (success ? 200 : 0), hook.id);

  return { webhookId: hook.id, statusCode, success: Boolean(success), durationMs, responseText };
}
