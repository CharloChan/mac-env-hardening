import test from 'node:test';
import assert from 'node:assert/strict';
import {activityState, locationState, storageState, policyState, withPage, review, sessionInfo, main, probe, quotaState, parseObservation}
  from '../skills/mac-env-hardening/scripts/chrome_antipoison.mjs';

test('unrecognized activity pages are not proof of disabled controls', () => {
  assert.equal(activityState({}), 'UNKNOWN');
  const off = {accountConfirmed:true, pageConfirmed:true,
    controls:{webApp:'OFF',personalization:'OFF',timeline:'OFF'}};
  assert.equal(activityState(off), 'PASS');
  assert.equal(activityState({...off,accountConfirmed:false}), 'UNKNOWN');
  assert.equal(activityState({...off,controls:{timeline:'ON'}}), 'FAIL');
});

test('location block and absence of allowed exceptions are both necessary', () => {
  const ok={pageConfirmed:true,blockChecked:true,askChecked:false,allowedCount:0,listConfirmed:true};
  assert.equal(locationState(ok),'PASS');
  assert.equal(locationState({...ok,allowedCount:1}),'FAIL');
  assert.equal(locationState({...ok,listConfirmed:false}),'UNKNOWN');
});

test('all requested origins need independent storage verification', () => {
  const origins = Array.from({length:7},(_,i)=>'https://fixture'+i+'.invalid');
  const items = origins.map(origin=>({origin,cookies:0,indexedDB:0,localStorage:0,rejected:false,readBack:true}));
  assert.equal(storageState(origins, items), 'PASS');
  assert.equal(storageState(origins, items.map(v=>({...v,rejected:true}))), 'FAIL');
  assert.equal(storageState(origins, items.slice(1)), 'UNKNOWN');
  assert.equal(storageState(origins, items.map(v=>({...v,readBack:false}))), 'UNKNOWN');
  assert.equal(storageState(origins, items.map(v=>({...v,indexedDB:2}))), 'FAIL');
});

test('unknown or partial policy is not proof',()=>{
  assert.equal(policyState({confirmed:true}),'UNKNOWN');
  assert.equal(policyState({confirmed:true,doH:'off',webrtc:'disable_non_proxied_udp'}),'PASS');
});

test('close only this run’s tab even on an exception',async()=>{
  const calls=[];
  const fake={send:async (kind,args)=>{
    calls.push([kind,args]);
    if(kind==="Target.getTargetInfo") throw Error("TARGET_GONE");
    return {targetId:'new',sessionId:'created',success:true};
  }};
  await assert.rejects(withPage(fake,'chrome://policy/',async()=>{throw Error('fixture');}));
  assert.deepEqual(calls.at(-2),['Target.closeTarget',{targetId:'new'}]);
  assert(!calls.some(([k])=>k==='Storage.getCookies' || k==='Browser.close'));
});


const sampleSession = {
  Browser:'Chrome/147.0.1.1',
  webSocketDebuggerUrl:'ws://127.0.0.1:9222/devtools/browser/11111111-2222-3333-4444-555555555555'
};
const info = sessionInfo(sampleSession);
const launchArgs = ['--check-only','--allow-debug','--scope','location','--session',info.session];

async function call(args,deps) {
  const prev=console.log;
  const lines=[];
  console.log=(...vals)=>lines.push(vals.join(' '));
  try{
    const rc=await main(args,deps);
    assert.equal(lines.length,1);
    assert.ok(!lines[0].includes('11111111') && !lines[0].includes('ws://'));
    return {rc,...JSON.parse(lines[0])};
  } finally { console.log=prev; }
}

test('only the pinned loopback browser endpoint is eligible',()=>{
  for(const url of ['ws://example.invalid:9222/devtools/browser/','ws://127.0.0.1:9222/devtools/page/11111111',
      sampleSession.webSocketDebuggerUrl.replace('127.0.0.1','localhost'),sampleSession.webSocketDebuggerUrl+'?token=X']){
    assert.throws(()=>sessionInfo({...sampleSession,webSocketDebuggerUrl:url}));
  }
  assert.equal(info.session.length,24);
});

test('no discovery on missing permission or ambiguous selectors',async()=>{
  for(const args of [[],['--identify'],['--allow-debug','--scope','location'],
          ['--review-stdin','--allow-debug','--scope','storage'],[...launchArgs,'--site','claude']]){
    const result=await call(args,{discover:()=>assert.fail('network')});
    assert.equal(result.rc,2);
  }
});

test('identify shares only a non-secret session selector',async()=>{
  const result=await call(['--allow-debug','--identify'],{discover:async()=>info});
  assert.equal(result.session,info.session);
  assert.equal(result.profileVerified,false);
});

test('session drift prevents a CDP connection',async()=>{
  const result=await call(launchArgs,{discover:async()=>({...info,session:'0'.repeat(24)}),
    connect:()=>assert.fail('must not connect')});
  assert.equal(result.reason,'SESSION_CHANGED');
});

test('cookies cannot be inferred from quota counts',()=>{
  assert.equal(quotaState({usageBreakdown:[{storageType:'indexeddb',usage:0}]}),'UNKNOWN');
  assert.equal(quotaState({usageBreakdown:[{storageType:'local_storage',usage:4}]}),'FAIL');
  assert.equal(quotaState({usageBreakdown:[{storageType:'indexeddb',usage:0},{storageType:'local_storage',usage:0}]}),'PASS');
});

test('quota checks address just one allowed origin and close the owned tab',async()=>{
  const calls=[];
  const cdp={send:async(key,params,session)=>{
    calls.push(key);
    if(key==='Target.getTargetInfo') throw Error('TARGET_GONE');
    if(key==='Storage.getUsageAndQuota'){
      assert.equal(params.origin,'https://claude.ai');
      assert.equal(session,'own');
      return {usageBreakdown:[{storageType:'indexeddb',usage:3}]};
    }
    if(key==='Page.navigate')assert.equal(params.url,'about:blank');
    return {targetId:'mine',sessionId:'own',success:true};
  }};
  assert.equal(await probe(cdp,'quota',{site:'claude'}),'FAIL');
  assert.deepEqual(calls,['Target.createTarget','Target.attachToTarget','Page.navigate',
    'Storage.getUsageAndQuota','Target.closeTarget','Target.getTargetInfo']);
  await assert.rejects(probe(cdp,'quota',{site:'https://unknown.invalid'}));
  assert.equal(calls.length,6);
});

test('untrusted navigation never opens a target',async()=>{
  const never={send:()=>assert.fail('unexpected page')};
  await assert.rejects(withPage(never,'https://example.invalid',()=>{}));
});

test('cleanup failure and interrupted run cannot report PASS',async()=>{
  for(const mode of ['failed','signal']){
    let closed=false;
    const before=process.listenerCount('SIGTERM');
    const result=await call(launchArgs,{discover:async()=>info,connect:async()=>({close:()=>{closed=true;}}),
      probe:async(cdp,scope,{signal})=>{
        if(mode==='failed')throw Error('fixture');
        process.emit('SIGTERM');
        assert.equal(signal.aborted,true);
        return 'PASS';
      }});
    assert.equal(result.status,'UNKNOWN');
    assert.equal(result.rc,1);
    assert.equal(process.listenerCount('SIGTERM'),before);
    assert.equal(closed,true);
  }
});

test('close success without proof that the target is gone stays unknown',async()=>{
  const cdp={send:async key=>{
    if(key==='Target.getTargetInfo') throw Error('SESSION_CLOSED');
    return {success:true,targetId:'owned',sessionId:'new'};
  }};
  await assert.rejects(withPage(cdp,'chrome://policy/',async()=>true),/CLEANUP_UNKNOWN/);
});

test('activity observation requires account, exact views, freshness and controls',()=>{
  const record={profileConfirmed:true,observedAtMs:1000,accountConfirmed:true,pageConfirmed:true,
                controls:{webApp:'OFF',personalization:'OFF',timeline:'OFF'}};
  assert.equal(review('activity',record,1001),'PASS');
  assert.equal(review('activity',record,900000),'UNKNOWN');
  assert.equal(review('activity',{...record,accountConfirmed:false},1001),'UNKNOWN');
  assert.equal(review('activity',{...record,controls:{}},1001),'UNKNOWN');
  assert.equal(review('meta',{...record,service:'facebook',offPlatformActivity:'ON'},1001),'FAIL');
  assert.equal(review('meta',{...record,service:'instagram',offPlatformActivity:'OFF'},1001),'PASS');
});

test('signed-out or incomplete account pages cannot satisfy a check',async()=>{
  const result=await call(['--review-stdin','--scope','activity'],{readRecord:async()=>({
    profileConfirmed:true,observedAtMs:Date.now(),pageConfirmed:false,accountConfirmed:false})});
  assert.equal(result.status,'UNKNOWN');
  assert.equal(result.deviceVerified,false);
  assert.equal(result.evidence,'USER_OBSERVATION_ONLY');
});

test('manual storage rows cannot expand the chosen scope',()=>{
  const record={profileConfirmed:true,observedAtMs:20,sites:['claude'],observations:[
    {origin:'claude',readBack:true,rejected:false,cookies:0,indexedDB:0,localStorage:0}]};
  assert.equal(review('storage',record,30),'PASS');
  assert.equal(review('storage',{...record,sites:['console']},30),'UNKNOWN');
  assert.equal(review('storage',{...record,sites:['claude','claude']},30),'UNKNOWN');
  assert.equal(review('storage',{...record,sites:['__proto__']},30),'UNKNOWN');
});

test('duplicate account and nested storage evidence is rejected before review',()=>{
  for(const raw of [
    '{"accountConfirmed":false,"accountConfirmed":true}',
    '{"controls":{"webApp":"ON","web\\u0041pp":"OFF"}}',
    '{"sites":[{"cookies":3,"cookies":0}]}'
  ])assert.throws(()=>parseObservation(raw),/DUPLICATE_FIELD/);
  const good={sites:[{cookies:0},{cookies:1}],message:'escaped "key": {x} 中文'};
  assert.deepEqual(parseObservation(JSON.stringify(good)),good);
  assert.throws(()=>parseObservation('['+' '.repeat(16384)+']'),/LIMIT/);
});

test('duplicate selector cannot replace the approved target or session',async()=>{
  for(const args of [[...launchArgs,'--scope','policy'],[...launchArgs,'--session='+info.session],
    ['--review-stdin','--scope','activity','--scope','meta']]){
    const result=await call(args,{discover:()=>assert.fail('network'),readRecord:()=>assert.fail('read')});
    assert.equal(result.rc,2);
  }
});

test('malformed debugger identifier never counts as the pinned browser',()=>{
  assert.throws(()=>sessionInfo({...sampleSession,Browser:'Chrome/...'}));
  assert.throws(()=>sessionInfo({...sampleSession,
    webSocketDebuggerUrl:sampleSession.webSocketDebuggerUrl.replace(/[0-9-]+$/,'-'.repeat(36))}));
});
