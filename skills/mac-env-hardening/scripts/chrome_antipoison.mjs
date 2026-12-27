#!/usr/bin/env node
/** Local, scoped CDP checks. Never enumerate cookies or close pre-existing targets. */
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createHash } from 'node:crypto';
import { get } from 'node:http';

const origins = Object.freeze({
  claude:'https://claude.ai', 'www-claude':'https://www.claude.ai',
  anthropic:'https://anthropic.com', 'www-anthropic':'https://www.anthropic.com',
  portal:'https://portal.anthropic.com', console:'https://console.anthropic.com',
  platform:'https://platform.claude.com'
});

export function sessionInfo(data) {
  const url=data?.webSocketDebuggerUrl;
  const browser=data?.Browser;
  if (typeof url!=='string' || !/^ws:\/\/127\.0\.0\.1:9222\/devtools\/browser\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(url)
      || typeof browser!=='string' || !/^Chrome\/\d+(?:\.\d+){1,3}$/.test(browser)) throw Error('UNVERIFIED_DEBUG_ENDPOINT');
  return {url, session:createHash('sha256').update(url).digest('hex').slice(0,24)};
}

async function discover() {
  return new Promise((resolve,reject) => {
    const request=get({host:'127.0.0.1',port:9222,path:'/json/version',agent:false,
      signal:AbortSignal.timeout(3500)}, response => {
      if(response.statusCode!==200){ response.destroy(); reject(Error('DEBUG_UNAVAILABLE')); return; }
      let value='';
      response.setEncoding('utf8');
      response.on('data', chunk => {
        value+=chunk;
        if(value.length>16384){response.destroy();reject(Error('RESPONSE_LIMIT'));}
      });
      response.on('error',()=>reject(Error('DEBUG_UNAVAILABLE')));
      response.on('end',()=>{
        try{resolve(sessionInfo(JSON.parse(value)));}catch{reject(Error('UNVERIFIED_DEBUG_ENDPOINT'));}
      });
    });
    request.on('error',()=>reject(Error('DEBUG_UNAVAILABLE')));
  });
}

export function review(scope, value, now=Date.now()) {
  if(!value || value.profileConfirmed!==true || !Number.isSafeInteger(value.observedAtMs) ||
     value.observedAtMs>now || now-value.observedAtMs>300000) return 'UNKNOWN';
  if(scope==='activity') return activityState(value);
  if(scope==='meta'){
    if (value.accountConfirmed!==true || value.pageConfirmed!==true ||
        !['facebook','instagram'].includes(value.service)) return 'UNKNOWN';
    return value.offPlatformActivity==='OFF'?'PASS':value.offPlatformActivity==='ON'?'FAIL':'UNKNOWN';
  }
  if(scope==='storage'){
    const selected=value.sites;
    if(!Array.isArray(selected) || !selected.every(x=>typeof x==='string' && Object.hasOwn(origins,x))
       || selected.length!==new Set(selected).size) return 'UNKNOWN';
    return storageState(selected,value.observations);
  }
  return 'UNKNOWN';
}

export function parseObservation(raw) {
  // JSON.parse validates structure, but silently keeps the last duplicate field.
  // Walk only complete strings and object delimiters in the validated record.
  if(typeof raw!=='string'||Buffer.byteLength(raw)>16384) throw Error('RESPONSE_LIMIT');
  const value=JSON.parse(raw);
  const stack=[];
  for(const {0:token} of raw.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/g)){
    if(token==='{') stack.push(new Set());
    else if(token==='}') stack.pop();
    else if(token.endsWith(':')){
      const key=JSON.parse(token.slice(0,-1));
      if(stack.at(-1).has(key)) throw Error('DUPLICATE_FIELD');
      stack.at(-1).add(key);
    }
  }
  return value;
}

async function readRecord() {
  if(process.stdin.isTTY) throw Error('REDIRECTED_INPUT_REQUIRED');
  let size=0;
  const parts=[];
  for await(const part of process.stdin){
    size+=part.length;
    if(size>16384) throw Error('RESPONSE_LIMIT');
    parts.push(part);
  }
  return parseObservation(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts)));
}

export function quotaState(value){
  if(!Array.isArray(value?.usageBreakdown)) return 'UNKNOWN';
  const selected=['indexeddb','local_storage'];
  let missing=false;
  for(const key of selected){
    const rows=value.usageBreakdown.filter(r=>r?.storageType===key);
    if(rows.length!==1 || !Number.isSafeInteger(rows[0].usage) || rows[0].usage<0) missing=true;
    else if(rows[0].usage>0) return 'FAIL';
  }
  return missing?'UNKNOWN':'PASS';
}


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
  if (rows?.confirmed!==true || !rows.doH || !rows.webrtc) return 'UNKNOWN';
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
      if (msg.error) {
        const gone=msg.error.code===-32602 && /no target with given id/i.test(String(msg.error.message));
        entry.reject(new Error(gone?'TARGET_GONE':'CDP_ERROR'));
      }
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

  static connect(url) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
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
      try { this.ws.send(JSON.stringify({method, params, id, sessionId})); }
      catch { clearTimeout(timer); this.waiters.delete(id); reject(Error('SESSION_CLOSED')); }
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
  if(!['chrome://policy/','chrome://settings/content/location','about:blank'].includes(url)) throw Error('INVALID_PAGE');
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
    let gone=false;
    for(let i=0;i<5&&!gone;i++){
      try { await cdp.send('Target.getTargetInfo',{targetId}); }
      catch(error) {
        if(error?.message==='TARGET_GONE') gone=true;
        else throw Error('TARGET_CLEANUP_UNKNOWN');
      }
      if(!gone) await new Promise(resolve=>setTimeout(resolve,120));
    }
    if(!gone) throw Error('TARGET_CLEANUP_UNKNOWN');
  }
}

export async function probe(cdp, scope, {site,signal}={}) {
  if (scope==='quota'){
    if (typeof site!=='string'||!Object.hasOwn(origins,site)) throw Error('INVALID_SITE');
    return withPage(cdp,'about:blank',async sessionId=>{
      if(signal?.aborted) return 'UNKNOWN';
      return quotaState(await cdp.send('Storage.getUsageAndQuota',{origin:origins[site]},sessionId));
    });
  }
  if (!['policy','location'].includes(scope)) throw new Error('INVALID_SCOPE');
  const url = scope === 'location' ? 'chrome://settings/content/location' : 'chrome://policy/';
  const decision = scope === 'policy' ? policyState : locationState;
  return withPage(cdp, url, async (sessionId) => {
    for (let i=0; i<12; i++) {
      await new Promise(resolve => setTimeout(resolve, 350));
      if(signal?.aborted) return 'UNKNOWN';
      const expression = '(' + localProbe.toString() + ')(' + JSON.stringify(scope) + ')';
      const answer = await cdp.send('Runtime.evaluate', {expression,returnByValue:true}, sessionId);
      const state = decision(answer?.result?.value);
      if (state !== 'UNKNOWN') return state;
    }
    return 'UNKNOWN';
  });
}

export async function main(argv, deps={discover,connect:url=>CDP.connect(url),readRecord,probe}) {
  const {values,tokens} = parseArgs({args:argv, tokens:true, options:{
    help:{type:'boolean', short:'h'}, scope:{type:'string'}, session:{type:'string'}, site:{type:'string'},
    identify:{type:'boolean'}, 'review-stdin':{type:'boolean'},
    'allow-debug':{type:'boolean'}, 'check-only':{type:'boolean'}
  }});
  if (values.help) {
    console.log('Use --allow-debug --identify then --check-only --allow-debug --session ID --scope location|policy|quota [--site NAME]');
    console.log('Offline user observations use --review-stdin --scope activity|meta|storage');
    return 0;
  }
  const output=(status, fields, rc=status==='PASS'?0:1)=>{
    console.log(JSON.stringify({status,...fields}));
    return rc;
  };
  const invalid=()=>output('FAIL',{reason:'EXPLICIT_SCOPE_REQUIRED'},2);
  const flags=tokens.filter(t=>t.kind==='option').map(t=>t.name);
  if(new Set(flags).size!==flags.length) return invalid();
  if(values['review-stdin']){
    if(Object.keys(values).length!==2 || !['storage','meta','activity'].includes(values.scope)) return invalid();
    const status=review(values.scope,await deps.readRecord());
    return output(status,{scope:values.scope,evidence:'USER_OBSERVATION_ONLY',deviceVerified:false});
  }
  if(!values['allow-debug']) return invalid();
  if(values.identify){
    if(Object.keys(values).length!==2) return invalid();
    const info=await deps.discover();
    return output('IDENTIFIED',{session:info.session,profileVerified:false},0);
  }
  if(!values['check-only'] || !/^[a-f0-9]{24}$/.test(values.session||'') ||
     !['policy','location','quota'].includes(values.scope) ||
     (values.scope==='quota'?!Object.hasOwn(origins,values.site):values.site!==undefined)) return invalid();
  const info=await deps.discover();
  if(info.session!==values.session) return output('UNKNOWN',{reason:'SESSION_CHANGED'});
  const controller=new AbortController();
  const stop=()=>controller.abort();
  for(const event of ['SIGINT','SIGTERM','SIGHUP']) process.on(event,stop);
  let cdp, status='UNKNOWN', cleanup='NOT_CREATED';
  try{
    cdp=await deps.connect(info.url);
    if(controller.signal.aborted) return output('UNKNOWN',{reason:'STOPPED_BEFORE_PROBE'});
    cleanup='UNKNOWN';
    status=await deps.probe(cdp,values.scope,{site:values.site,signal:controller.signal});
    cleanup='OWN_TAB_CLOSED';
    if(controller.signal.aborted) status='UNKNOWN';
  } catch {
    status='UNKNOWN';
  } finally {
    if(cdp) cdp.close();
    for(const event of ['SIGINT','SIGTERM','SIGHUP']) process.removeListener(event,stop);
  }
  return output(status,{scope:values.scope,cleanup,evidence:values.scope==='quota'?'QUOTA_ONLY':'SELECTED_CONTROLS',
                        debugSession:'PREEXISTING_NOT_STOPPED',profileVerified:false});
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(rc => { process.exitCode=rc; }).catch(err => {
    const invalid = err.code?.startsWith('ERR_PARSE_ARGS');
    console.log(JSON.stringify({status:invalid?'FAIL':'UNKNOWN',reason:invalid?'INVALID_ARGUMENTS':'CHECK_INCOMPLETE'}));
    process.exitCode=invalid?2:1;
  });
}
