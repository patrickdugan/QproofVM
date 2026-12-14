"use strict";
const crypto=require("node:crypto"),{createScriptKit}=require("./script.cjs"),{createDynamicKit,runDynamicTests}=require("./dynamic.cjs");
const hash=b=>Uint8Array.from(crypto.createHash("sha256").update(b).digest()),k=createScriptKit(hash);
console.log(JSON.stringify(runDynamicTests(k,createDynamicKit(k,hash)),null,2));
