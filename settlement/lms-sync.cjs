"use strict";

function createSyncKit(p,wire,registration,retirement){
  const need=(v,m)=>{if(!v)throw Error(m)},hex=(x,n)=>typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const dense=a=>Array.isArray(a)&&Object.keys(a).length===a.length&&Array.from({length:a.length},(_,i)=>Object.hasOwn(a,i)).every(Boolean);
  const cmp=(a,b)=>a<b?-1:a>b?1:0;
  // Normalize by keeping the two smallest distinct verified observation IDs
  // per slot. This is a sufficient statistic for the retirement predicate.
  function normalize(key,records){
    retirement.keyId(key);need(dense(records)&&records.length<=128,"bounded observation input");
    const slots=Array.from({length:32},()=>new Map());
    for(const r of records){
      const v=retirement.observe(key,r);need(v,"invalid observation");
      slots[v.slot].set(v.id,v.record);
    }
    return {version:1,public_key:key,records:slots.flatMap(m=>[...m].sort((a,b)=>cmp(a[0],b[0])).slice(0,2).map(x=>x[1]))};
  }
  function checked(key,s){
    need(exact(s,["version","public_key","records"])&&s.version===1&&s.public_key===key&&dense(s.records)&&s.records.length<=64,"snapshot schema/key");
    const n=normalize(key,s.records);need(wire.same(n,s),"noncanonical snapshot");return n;
  }
  function join(key,a,b){return normalize(key,[...checked(key,a).records,...checked(key,b).records])}
  function status(key,s){return retirement.summarize(key,checked(key,s).records)}
  function inventory(key,s){
    const ids=checked(key,s).records.map(retirement.recordId).sort(cmp);
    return {version:1,key_id:retirement.keyId(key),ids};
  }
  function inventoryCheck(key,i){
    need(exact(i,["version","key_id","ids"])&&i.version===1&&i.key_id===retirement.keyId(key)&&dense(i.ids)&&i.ids.length<=64&&i.ids.every((x,j)=>hex(x,32)&&(j===0||i.ids[j-1]<x)),"inventory shape/order");
  }
  // Inventory is a bandwidth hint only. It never establishes that a record
  // is authentic or absent. A dishonest inventory can suppress transmission.
  function delta(key,s,remoteInventory){
    inventoryCheck(key,remoteInventory);const known=new Set(remoteInventory.ids);
    return checked(key,s).records.filter(r=>!known.has(retirement.recordId(r)));
  }
  function snapshotId(key,s){return p.objectHash("QPVM/LMS/SYNC/SNAPSHOT/v1",checked(key,s))}
  // QPX1: one exact public key, 1..8 distinct authenticated observations.
  // Use content-ID ordering; do not require the normalized per-slot subset
  // in a transport packet. Receivers independently verify every record.
  function packet(key,records){
    retirement.keyId(key);need(dense(records)&&records.length>=1&&records.length<=8,"packet count");
    const verified=records.map(r=>{const v=retirement.observe(key,r);need(v,"packet observation");return v}).sort((a,b)=>cmp(a.id,b.id));
    need(new Set(verified.map(x=>x.id)).size===verified.length,"packet duplicates");
    return p.cat(p.bytes("51505831"),p.bytes(key),Uint8Array.of(verified.length),...verified.map(v=>registration.payload(v.record.delegation,v.record.body,v.record.signature).slice(4)));
  }
  function decode(key,script){
    try{
      const b=wire.unpush(script,10909);need(b.length>=1417&&p.hex(b.slice(0,4))==="51505831"&&p.hex(b.slice(4,60))===key,"packet key/tag");
      const n=b[60];need(n>=1&&n<=8&&b.length===61+1356*n,"packet length");
      const records=Array.from({length:n},(_,i)=>registration.decode(wire.push(p.cat(p.bytes("51504c39"),b.slice(61+i*1356,61+(i+1)*1356)))));
      need(wire.push(packet(key,records))===script,"packet ordering/authentication");
      return records;
    }catch{return null}
  }
  return {normalize,checked,join,status,inventory,delta,snapshotId,packet,script:(key,records)=>wire.push(packet(key,records)),decode};
}

function createForkKit(p,wire,rotation){
  const need=(v,m)=>{if(!v)throw Error(m)};
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const dense=a=>Array.isArray(a)&&a.length<=128&&Object.keys(a).length===a.length&&Array.from({length:a.length},(_,i)=>Object.hasOwn(a,i)).every(Boolean);
  const copy=x=>JSON.parse(JSON.stringify(x));
  function replay(trust,genesis,steps){need(dense(steps),"history shape/limit");return rotation.replay(trust,genesis,steps)}
  function compare(trust,genesis,left,right){
    const a=replay(trust,genesis,left);
    let b;try{b=replay(trust,genesis,right)}catch(e){return {status:"PEER_HISTORY_REJECTED",reason:e.message}}
    const ids=steps=>steps.map(s=>rotation.id(s.statement)),x=ids(left),y=ids(right);
    let i=0;while(i<Math.min(x.length,y.length)&&x[i]===y[i])i++;
    if(i===Math.min(x.length,y.length))return {status:x.length===y.length?"SAME_LINEAGE":x.length<y.length?"PEER_EXTENDS_LOCAL":"LOCAL_EXTENDS_PEER",common_generation:i,local_pin:a.pin,peer_pin:b.pin};
    // A valid common prefix and two different root-signed statements at
    // its immediate successor generation. Different signatures of the
    // same statement alone do not constitute a fork.
    const prefix=copy(left.slice(0,i)),pair=[left[i],right[i]].sort((a,b)=>rotation.id(a.statement)<rotation.id(b.statement)?-1:1);
    const evidence={version:1,initial_pin:trust.initial_pin,prefix,first:copy(pair[0]),second:copy(pair[1])};
    need(validate(trust,genesis,evidence),"internal fork proof");
    return {status:"LIFECYCLE_FORK",common_generation:i,generation:i+1,local_pin:a.pin,peer_pin:b.pin,evidence};
  }
  function validate(trust,genesis,e){
    try{
      need(exact(e,["version","initial_pin","prefix","first","second"])&&e.version===1&&e.initial_pin===trust.initial_pin&&dense(e.prefix)&&e.prefix.length<128,"fork proof schema");
      const a=rotation.id(e.first.statement),b=rotation.id(e.second.statement);
      need(a<b,"distinct ordered rotation statements");
      const prev=replay(trust,genesis,e.prefix);
      need(e.first.statement.previous===prev.pin&&e.second.statement.previous===prev.pin,"shared predecessor");
      replay(trust,genesis,[...e.prefix,e.first]);replay(trust,genesis,[...e.prefix,e.second]);return true;
    }catch{return false}
  }
  function evidenceId(trust,genesis,e){
    need(validate(trust,genesis,e),"invalid fork proof");
    // Stable statement-level identifier despite alternate valid signature bytes.
    return p.objectHash("QPVM/LMS/FORK/v1",{initial_pin:e.initial_pin,prefix:e.prefix.map(s=>rotation.id(s.statement)),first:rotation.id(e.first.statement),second:rotation.id(e.second.statement)});
  }
  return {compare,validate,evidenceId};
}

module.exports={createSyncKit,createForkKit};
