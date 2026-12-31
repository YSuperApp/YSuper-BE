import test from 'node:test';
import assert from 'node:assert/strict';
import {verifyG6,G6_EVENT,G6_SCOPE} from './notifications.mjs';
function fixture({foreign=false,duplicate=false,failRead=false}={}){
 const a={enabled:true,items:[{id:G6_EVENT,type:'trip.completed',read:false}]},b={enabled:true,items:[]};
 if(foreign)b.items.push({...a.items[0]});
 if(duplicate)a.items.push({...a.items[0]});
 const call=async(p,action,body)=>{
  if(action==='list')return {code:200,data:{items:p.items.map(x=>({...x})),nextCursor:null,tripUpdatesEnabled:p.enabled,unread:p.items.filter(x=>!x.read).length}};
  if(action==='preferences'){p.enabled=body.tripUpdatesEnabled;return {code:200};}
  const i=p.items.find(x=>x.id===body.id);if(!i)return {code:404};if(failRead)return {code:503};i.read=true;return {code:200};
 };return {a,b,call};
}
test('G6 exact scope, owner/read/replay uniqueness, preference restored',async()=>{
 const {a,b,call}=fixture();assert.equal(G6_SCOPE,'openid offline_access profile.read profile.write notifications.read notifications.write');
 await verifyG6(a,b,{call,attempts:1});assert(a.items[0].read);assert(b.enabled);
});
test('rejects wrong recipient or duplicate and does not change preference',async()=>{
 for(const opts of [{foreign:true},{duplicate:true}]){const {a,b,call}=fixture(opts);await assert.rejects(verifyG6(a,b,{call,attempts:1}));assert(b.enabled);}
});
test('restores preference even after failure',async()=>{const {a,b,call}=fixture({failRead:true});await assert.rejects(verifyG6(a,b,{call,attempts:1}));assert(b.enabled);});
test('missing synthetic event fails closed without creating event',async()=>{const {a,b,call}=fixture();a.items=[];await assert.rejects(verifyG6(a,b,{call,attempts:1}));assert(b.enabled);});
