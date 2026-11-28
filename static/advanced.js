"use strict";
(() => {
const $=id=>document.getElementById(id);
let result=null, filename="evidence.json";
const status=$("advanced-status"), out=$("advanced-raw"), metrics=$("advanced-metrics"), save=$("advanced-export");
function metric(label,value){const card=document.createElement("div"),n=document.createElement("strong"),t=document.createElement("span");card.className="metric";n.textContent=value??"N/A";t.textContent=label;card.append(n,t);metrics.append(card)}
async function post(path,body,headers={}){const res=await fetch(path,{method:"POST",body,headers});const data=await res.json();if(!res.ok)throw Error(data.message||data.detail||"Request failed");return data}
function file(id){const f=$(id).files[0];if(!f||f.size>1_000_000)throw Error("Select a file no larger than 1 MB.");return f}
async function run(fn){const controls=document.querySelectorAll(".advanced button");controls.forEach(b=>b.disabled=true);result=null;status.textContent="Processing…";metrics.replaceChildren();out.textContent="No report";$("advanced-chart")?.replaceChildren();try{await fn();out.textContent=JSON.stringify(result,null,2);status.textContent="Evidence ready."}catch(e){result=null;status.textContent=e.message||"Analysis failed."}finally{controls.forEach(b=>b.disabled=false);save.disabled=!result}}
save.addEventListener("click",()=>{if(!result)return;const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download=filename;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)});

async function review(mode){const report=JSON.parse(await file("evidence-report").text()),vex=mode==="vex"?JSON.parse(await file("vex-file").text()):null;result=await post("/api/evidence",JSON.stringify({mode,report,vex,allow_demo:$("evidence-demo").checked}),{"Content-Type":"application/json"});filename=mode==="vex"?"vulngraph-vex.json":"vulngraph.sarif";if(mode==="vex"){metric("Observed findings",result.summary.observed_findings);metric("Matched",result.summary.matched_findings);metric("Conflicts",result.summary.conflicts);metric("Disposition","Manual review")}else{metric("SARIF results",result.runs[0].results.length);metric("Version",result.version);metric("Source locations","Not asserted")}}
$("vex-run").addEventListener("click",()=>run(()=>review("vex")));$("sarif-run").addEventListener("click",()=>run(()=>review("sarif")));
})();