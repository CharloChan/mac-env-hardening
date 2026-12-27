import test from 'node:test';
import assert from 'node:assert/strict';
import {activityState, locationState, storageState, policyState, withPage}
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
    return {targetId:'new',sessionId:'created',success:true};
  }};
  await assert.rejects(withPage(fake,'chrome://policy/',async()=>{throw Error('fixture');}));
  assert.deepEqual(calls.at(-1),['Target.closeTarget',{targetId:'new'}]);
  assert(!calls.some(([k])=>k==='Storage.getCookies' || k==='Browser.close'));
});
