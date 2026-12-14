"use strict";
const crypto=require("node:crypto"),{createScriptKit,runScriptTests}=require("./script.cjs");
const sha=b=>Uint8Array.from(crypto.createHash("sha256").update(b).digest());
console.log(JSON.stringify(runScriptTests(createScriptKit(sha),sha),null,2));
