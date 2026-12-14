// QPB-02 sink rule: allocate over every ordered output, then extinguish the
// allocation to a designated, independently authenticated policy sink.
export const MAX=2100000000000000;
function amount(x){if(!Number.isSafeInteger(x)||x<0||x>MAX)throw Error('money range');return x;}
export function sinkAllocation(inputValues,inputStanding,outputs){
  if(!Array.isArray(inputValues)||!Array.isArray(inputStanding)||!Array.isArray(outputs)||
     inputValues.length===0||inputValues.length>64||inputValues.length!==inputStanding.length||outputs.length===0||outputs.length>64)throw Error('shape');
  const sum=xs=>amount(xs.reduce((a,b)=>a+amount(b),0));
  const vin=sum(inputValues),sin=sum(inputStanding);
  if(inputStanding.some((s,i)=>s>inputValues[i]))throw Error('input overclaim');
  for(const o of outputs){if(typeof o.sink!=='boolean')throw Error('sink flag must be independently resolved');amount(o.value);}
  const vout=sum(outputs.map(o=>o.value));if(vout>vin)throw Error('value inflation');
  let remaining=sin,sinkBurn=0;
  const shares=outputs.map(o=>{
    const raw=Math.min(remaining,o.value);remaining-=raw;
    if(o.sink)sinkBurn+=raw;
    return {raw,standing:o.sink?0:raw,sink:o.sink};
  });
  return {shares,fee:vin-vout,feeBurn:remaining,sinkBurn,totalStanding:shares.reduce((s,x)=>s+x.standing,0)};
}
