#!/usr/bin/env node
/** Local, scoped CDP checks. Never enumerate cookies or close pre-existing targets. */
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

export function activityState(observation) {
  if (observation?.accountConfirmed !== true || observation?.pageConfirmed !== true) return 'UNKNOWN';
  const controls = ['webApp', 'personalization', 'timeline'].map(k => observation.controls?.[k]);
  if (controls.includes('ON')) return 'FAIL';
  return controls.every(v => v === 'OFF') ? 'PASS' : 'UNKNOWN';
}

export function locationState(observation) {
  if (observation?.pageConfirmed !== true) return 'UNKNOWN';
  if (observation.blockChecked === false || observation.allowedCount > 0) return 'FAIL';
  if (observation.blockChecked !== true || observation.askChecked !== false ||
      observation.allowedCount !== 0 || observation.listConfirmed !== true) return 'UNKNOWN';
  return 'PASS';
}

export function storageState(targets, observations) {
  if (!Array.isArray(targets) || !targets.length || !Array.isArray(observations)) return 'UNKNOWN';
  const verified = new Set();
  for (const item of observations) {
    if (!targets.includes(item?.origin) || verified.has(item.origin)) return 'UNKNOWN';
    if (item.rejected || item.cookies > 0 || item.localStorage > 0 || item.indexedDB > 0) return 'FAIL';
    if (item.rejected !== false || item.cookies !== 0 || item.localStorage !== 0 ||
        item.indexedDB !== 0 || item.readBack !== true) return 'UNKNOWN';
    verified.add(item.origin);
  }
  return verified.size === targets.length ? 'PASS' : 'UNKNOWN';
}

export function policyState(rows) {
  if (!rows?.confirmed || !rows.doH || !rows.webrtc) return 'UNKNOWN';
  return rows.doH === 'off' && rows.webrtc === 'disable_non_proxied_udp' ? 'PASS' : 'FAIL';
}

export class CDP {
  constructor(ws) {
    this.ws = ws;
    this.seq = 0;
    this.waiters = new Map();
    ws.addEventListener('message', (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data.toString()); } catch { return; }
      const entry = this.waiters.get(msg.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      this.waiters.delete(msg.id);
      if (msg.error) entry.reject(new Error('CDP_ERROR'));
      else entry.resolve(msg.result);
    });
    ws.addEventListener('close', () => {
      for (const entry of this.waiters.values()) {
        clearTimeout(entry.timer);
        entry.reject(new Error('SESSION_CLOSED'));
      }
      this.waiters.clear();
    });
  }

  static connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket('ws://127.0.0.1:9222/devtools/browser');
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error('DEBUG_TIMEOUT'));
      }, 30000);
      ws.addEventListener('open', () => { clearTimeout(timer); resolve(new CDP(ws)); }, {once:true});
      ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('DEBUG_UNAVAILABLE')); }, {once:true});
    });
  }

  send(method, params = {}, sessionId) {
    return new Promise((resolve, reject) => {
      const id = ++this.seq;
      const timer = setTimeout(() => {
        this.waiters.delete(id);
        reject(new Error('CDP_TIMEOUT'));
      }, 8000);
      this.waiters.set(id, {resolve, reject, timer});
      this.ws.send(JSON.stringify({method, params, id, sessionId}));
    });
  }
  close() { this.ws.close(); }
}

function localProbe(scope) {
  const all = (root, selector) => {
    const result = Array.from(root.querySelectorAll(selector));
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot) result.push(...all(el.shadowRoot, selector));
    }
    return result;
  };
  if (document.readyState !== 'complete') return {};
  if (scope === 'policy') {
    if (location.href !== 'chrome://policy/') return {};
    const read = name => {
      const row = all(document, 'policy-row').find(el => {
        const root = el.shadowRoot || el;
        return root.querySelector('#name,.name,.policy-name')?.textContent?.trim() === name;
      });
      return (row?.shadowRoot || row)?.querySelector('.value,#value')?.textContent?.trim();
    };
    return {confirmed: true, doH: read('DnsOverHttpsMode'), webrtc: read('WebRtcIPHandling')};
  }
  if (location.href !== 'chrome://settings/content/location') return {};
  const buttons = all(document, 'settings-collapse-radio-button');
  const lists = all(document, 'site-list').filter(e =>
    /allowed to see your location|允許查看您的位置|允许查看您的位置/i.test(
      e.getAttribute('category-header') || e.getAttribute('header') || e.categoryHeader || ''));
  const allowed = lists.length === 1 ? lists[0] : null;
  return {pageConfirmed: true,
          blockChecked: buttons.find(e => e.getAttribute('name') === 'block')?.checked,
          askChecked: buttons.find(e => e.getAttribute('name') === 'ask')?.checked,
          listConfirmed: !!allowed && Array.isArray(allowed.sites),
          allowedCount: allowed ? Math.max(all(allowed, 'site-list-entry').length, allowed.sites?.length || 0) : null};
}

export async function withPage(cdp, url, use) {
  const {targetId} = await cdp.send('Target.createTarget', {url:'about:blank'});
  if (!targetId) throw new Error('TARGET_NOT_CREATED');
  try {
    const {sessionId} = await cdp.send('Target.attachToTarget', {targetId, flatten:true});
    if (!sessionId) throw new Error('SESSION_NOT_CREATED');
    const nav = await cdp.send('Page.navigate', {url}, sessionId);
    if (nav?.errorText) throw new Error('NAVIGATION_FAILED');
    return await use(sessionId);
  } finally {
    const result = await cdp.send('Target.closeTarget', {targetId});
    if (!result?.success) throw new Error('TARGET_CLEANUP_UNKNOWN');
  }
}

export async function probe(cdp, scope) {
  if (!['policy','location'].includes(scope)) throw new Error('INVALID_SCOPE');
  const url = scope === 'location' ? 'chrome://settings/content/location' : 'chrome://policy/';
  const decision = scope === 'policy' ? policyState : locationState;
  return withPage(cdp, url, async (sessionId) => {
    for (let i=0; i<12; i++) {
      await new Promise(resolve => setTimeout(resolve, 350));
      const expression = '(' + localProbe.toString() + ')(' + JSON.stringify(scope) + ')';
      const answer = await cdp.send('Runtime.evaluate', {expression,returnByValue:true}, sessionId);
      const state = decision(answer?.result?.value);
      if (state !== 'UNKNOWN') return state;
    }
    return 'UNKNOWN';
  });
}

export async function main(argv) {
  const {values} = parseArgs({args:argv, options:{
    help:{type:'boolean', short:'h'}, scope:{type:'string'},
    'allow-debug':{type:'boolean'}, 'check-only':{type:'boolean'}
  }});
  if (values.help) {
    console.log('node chrome_antipoison.mjs --check-only --allow-debug --scope location|policy');
    return 0;
  }
  if (!values['allow-debug'] || !values['check-only'] || !['location','policy'].includes(values.scope)) {
    console.log(JSON.stringify({status:'FAIL', reason:'EXPLICIT_CHECK_AND_SCOPE_REQUIRED'}));
    return 2;
  }
  const cdp = await CDP.connect();
  let status;
  try { status = await probe(cdp, values.scope); } finally { cdp.close(); }
  console.log(JSON.stringify({status, scope:values.scope, debugSession:'EXISTING_SESSION_UNCHANGED'}));
  return status === 'PASS' ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(rc => { process.exitCode=rc; }).catch(err => {
    const invalid = err.code?.startsWith('ERR_PARSE_ARGS');
    console.log(JSON.stringify({status:invalid?'FAIL':'UNKNOWN',reason:invalid?'INVALID_ARGUMENTS':'CHECK_INCOMPLETE'}));
    process.exitCode=invalid?2:1;
  });
}
