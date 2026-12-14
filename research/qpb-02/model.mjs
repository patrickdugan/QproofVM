import assert from 'node:assert/strict';
import {sinkAllocation,MAX} from './sink.mjs';
let cases=0,checks=0;
function eq(a,b){assert.deepEqual(a,b);checks++;}
for(let v=0;v<=20;v++)for(let s=0;s<=v;s++)for(let x=0;x<=v;x++)for(let y=0;y<=v-x;y++)for(let mask=0;mask<4;mask++){
 const r=sinkAllocation([v],[s],[{value:x,sink:!!(mask&1)},{value:y,sink:!!(mask&2)}]);
 const raw=[Math.min(s,x),Math.min(Math.max(0,s-x),y)];
 eq(r.shares.map(q=>q.raw),raw);
 eq(r.totalStanding+r.sinkBurn+r.feeBurn,s);
 eq(r.feeBurn<=r.fee,true);
 eq(r.shares.every((q,i)=>q.standing<=[x,y][i]&&(!q.sink||q.standing===0)),true);
 eq(r.sinkBurn,(mask&1?raw[0]:0)+(mask&2?raw[1]:0));
 eq(r.totalStanding,raw.reduce((a,b,i)=>a+((mask>>i)&1?0:b),0));
 cases++;
}
const full=sinkAllocation([200000],[200000],[{value:189827,sink:true},{value:9991,sink:false}]);
const partial=sinkAllocation([200000],[100000],[{value:189827,sink:true},{value:9991,sink:false}]);
const mixed=sinkAllocation([120000,80000],[120000,0],[{value:100000,sink:true},{value:90000,sink:false}]);
eq(full.totalStanding,9991);eq(full.feeBurn,182);eq(full.sinkBurn,189827);
eq(partial.totalStanding,0);eq(partial.sinkBurn,100000);eq(partial.feeBurn,0);
eq(mixed.totalStanding,20000);eq(mixed.sinkBurn,100000);eq(mixed.feeBurn,0);
eq(sinkAllocation([MAX],[MAX],[{value:MAX,sink:true}]).totalStanding,0);
const rejected=[
 ()=>sinkAllocation([1],[2],[{value:1,sink:false}]),
 ()=>sinkAllocation([1],[1],[{value:2,sink:false}]),
 ()=>sinkAllocation([1],[1],[{value:1}]),
 ()=>sinkAllocation([MAX,1],[0,0],[{value:1,sink:false}]),
 ()=>sinkAllocation([1.1],[1],[{value:1,sink:false}]),
 ()=>sinkAllocation([1],[],[{value:1,sink:false}]),
 ()=>sinkAllocation([1],[1],[])
];for(const fn of rejected){assert.throws(fn);checks++;}
console.log(JSON.stringify({status:'QPB02_SINK_MODEL_PASS',cases,checks,full,partial,mixed,
 policy:'ordered allocation then explicit standing destruction; no native sink spendability claim'},null,2));
