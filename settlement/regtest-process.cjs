"use strict";
// Track the actual Core child. Cookie removal precedes completion of shutdown,
// so it is not a safe signal to remove the disposable datadir.
const {spawn}=require("node:child_process"),fs=require("node:fs");
function launch(daemon,args){
  const child=spawn(daemon,args,{stdio:"ignore"});
  const ended=new Promise(resolve=>{
    child.once("error",error=>resolve({error}));
    child.once("exit",(code,signal)=>resolve({code,signal}));
  });
  return {child,ended};
}
async function stopAndClean(node,rpc,datadir,keep=false){
  if(node){
    try{rpc("stop")}catch(e){console.error("regtest stop:",e.message);node.child.kill("SIGTERM")}
    let timer;
    const result=await Promise.race([node.ended,new Promise(resolve=>{timer=setTimeout(()=>resolve(null),30000)})]);
    clearTimeout(timer);
    if(!result){node.child.kill("SIGTERM");throw Error("Core shutdown timeout; retain disposable datadir "+datadir)}
    if(result.error||result.code!==0)throw Error("Core did not exit cleanly; retain disposable datadir "+datadir+": "+JSON.stringify(result));
  }
  if(!keep)fs.rmSync(datadir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}
module.exports={launch,stopAndClean};
