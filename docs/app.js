(function(){
"use strict";

// ---------- constants ----------
var DATA=null, tests=[], cur=[];
var sel={domains:new Set(),std:new Set(),sev:new Set(),type:new Set(),level:new Set()};
var SEVS=["Critical","High","Medium","Low","Info"];
var DOMAINS=["WEB","API","MOBILE","CLOUD","K8S","NETWORK","LLM-AI","CICD","PCI-DSS","NIST","PRIVACY","DESKTOP","IOT"];
var TYPES=["Automated","Manual","Configuration"];
var LEVELS=["ASVS L1","ASVS L2","ASVS L3","MASVS L1","MASVS L2"];
var PRESETS=[
 {n:"Everything",d:DOMAINS,s:[]},
 {n:"Web app + API",d:["WEB","API"],s:[]},
 {n:"Mobile app",d:["MOBILE"],s:[]},
 {n:"LLM / agentic AI",d:["LLM-AI"],s:[]},
 {n:"Cloud, containers, CI/CD, network",d:["CLOUD","K8S","CICD","NETWORK"],s:[]},
 {n:"Card payment software (PCI DSS)",d:DOMAINS,s:["PCI DSS v4.0.1"]},
 {n:"EU personal data (GDPR)",d:DOMAINS,s:["GDPR","OWASP Privacy Top 10"]},
 {n:"Vietnam data law (Decree 13/2023, Law 91/2025)",d:DOMAINS,s:["Vietnam data law"]},
 {n:"Bug-bounty ready (web + authz)",d:["WEB","API"],s:["OWASP Top 10 (Web)","OWASP ASVS 5.0","OWASP WSTG"]}
];
var STD_GROUPS=[
  {name:"OWASP Top 10",match:/Top 10|Agentic/i},
  {name:"OWASP ASVS / WSTG / MASVS / MASTG",match:/ASVS|WSTG|MASVS|MASTG|MASWE|Cheat/i},
  {name:"MITRE",match:/CWE|CAPEC|ATT&CK|ATLAS/i},
  {name:"NIST",match:/^NIST|SP 800/i},
  {name:"PCI",match:/PCI/i},
  {name:"Privacy / law",match:/GDPR|Vietnam/i},
  {name:"Tool checks",match:/Prowler|Kubescape|ComplianceAsCode/i}
];
var LS_KEY="sc.state.v2", LS_STATUS="sc.status.v1", LS_THEME="sc.theme.v1";
var STATUSES=["Not Tested","Pass","Fail","N/A","In Progress"];

// ---------- helpers ----------
function $(id){return document.getElementById(id)}
function el(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e}
function toast(msg){var t=$("toast");if(!t)return;t.textContent=msg;t.classList.add("show");clearTimeout(toast._t);toast._t=setTimeout(function(){t.classList.remove("show")},1800)}
function debounce(fn,ms){var t;return function(){clearTimeout(t);var a=arguments,c=this;t=setTimeout(function(){fn.apply(c,a)},ms)}}
function checkbox(name,count,checked,on){
  var l=el("label","opt"),c=document.createElement("input");c.type="checkbox";c.checked=checked;
  c.addEventListener("change",function(){on(c.checked)});
  l.appendChild(c);l.appendChild(el("span",null,name));if(count!=null)l.appendChild(el("span","n",String(count)));
  l._cb=c;return l;
}

// ---------- theme ----------
function applyTheme(mode){
  if(mode==="auto"){document.documentElement.removeAttribute("data-theme")}
  else{document.documentElement.setAttribute("data-theme",mode)}
  var btns=document.querySelectorAll(".theme-toggle button");
  for(var i=0;i<btns.length;i++){btns[i].setAttribute("aria-pressed",btns[i].getAttribute("data-theme")===mode?"true":"false")}
  try{localStorage.setItem(LS_THEME,mode)}catch(e){}
}
(function initTheme(){
  var saved="auto";try{saved=localStorage.getItem(LS_THEME)||"auto"}catch(e){}
  function wire(){
    applyTheme(saved);
    var btns=document.querySelectorAll(".theme-toggle button");
    for(var i=0;i<btns.length;i++){(function(b){b.addEventListener("click",function(){applyTheme(b.getAttribute("data-theme"))})})(btns[i])}
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",wire);else wire();
})();

// ---------- URL + localStorage state ----------
function encodeState(){
  var p=new URLSearchParams();
  if(sel.domains.size)p.set("d",Array.from(sel.domains).join(","));
  if(sel.std.size)p.set("s",Array.from(sel.std).join("|"));
  if(sel.sev.size&&sel.sev.size!==SEVS.length)p.set("v",Array.from(sel.sev).join(","));
  if(sel.type.size)p.set("t",Array.from(sel.type).join(","));
  if(sel.level.size)p.set("l",Array.from(sel.level).join("|"));
  var qel=$("q");if(qel&&qel.value)p.set("q",qel.value);
  return p.toString();
}
function syncUrl(){
  var s=encodeState();
  try{history.replaceState(null,"",s?"?"+s:location.pathname)}catch(e){}
  try{localStorage.setItem(LS_KEY,s)}catch(e){}
  var a=$("shareLink");if(a){a.href=s?("?"+s):location.pathname}
}
function restoreState(){
  var qs=location.search.slice(1);
  if(!qs){try{qs=localStorage.getItem(LS_KEY)||""}catch(e){}}
  if(!qs)return false;
  var p=new URLSearchParams(qs);
  if(p.has("d"))sel.domains=new Set(p.get("d").split(",").filter(Boolean));
  if(p.has("s"))sel.std=new Set(p.get("s").split("|").filter(Boolean));
  if(p.has("v"))sel.sev=new Set(p.get("v").split(",").filter(Boolean));
  if(p.has("t"))sel.type=new Set(p.get("t").split(",").filter(Boolean));
  if(p.has("l"))sel.level=new Set(p.get("l").split("|").filter(Boolean));
  if(p.has("q")){var qel=$("q");if(qel)qel.value=p.get("q")}
  return true;
}

// ---------- status (per-test tick) ----------
var status={};
function loadStatus(){try{status=JSON.parse(localStorage.getItem(LS_STATUS)||"{}")||{}}catch(e){status={}}}
function saveStatus(){try{localStorage.setItem(LS_STATUS,JSON.stringify(status))}catch(e){}}
function getStatus(id){var r=status[id];return r&&r.s||"Not Tested"}
function setStatus(id,s){status[id]=status[id]||{};status[id].s=s;status[id].t=Date.now();saveStatus();updateProgress()}

// ---------- build UI ----------
var domainBoxes={},stdBoxes={},sevBoxes={},typeBoxes={},levelBoxes={},stdDomains={};
function build(){
  var cnt={},scnt={};
  tests.forEach(function(t){
    cnt[t.sheet]=(cnt[t.sheet]||0)+1;
    t.std.forEach(function(s){scnt[s]=(scnt[s]||0)+1;(stdDomains[s]=stdDomains[s]||new Set()).add(t.sheet)});
  });
  DOMAINS.forEach(function(d){
    if(!cnt[d])return;
    var defaultOn=!sel.domains.size||sel.domains.has(d);
    var b=checkbox(d,cnt[d],defaultOn,function(v){v?sel.domains.add(d):sel.domains.delete(d);clearPresetActive();render()});
    domainBoxes[d]=b;$("domains").appendChild(b);
    if(defaultOn)sel.domains.add(d);
  });
  var groupsEl=$("standards");
  STD_GROUPS.forEach(function(g){
    var hdr=el("div","stdgroup-head");
    var sum=el("button","stdgroup-tgl",g.name);sum.type="button";sum.setAttribute("aria-expanded","true");
    var body=el("div","stdgroup-body opts");
    sum.addEventListener("click",function(){var open=sum.getAttribute("aria-expanded")==="true";sum.setAttribute("aria-expanded",open?"false":"true");body.style.display=open?"none":""});
    hdr.appendChild(sum);groupsEl.appendChild(hdr);groupsEl.appendChild(body);
    Object.keys(scnt).sort().forEach(function(s){
      if(!g.match.test(s))return;
      if(stdBoxes[s])return;
      var checked=sel.std.has(s);
      var b=checkbox(s,scnt[s],checked,function(v){
        if(v){sel.std.add(s);(stdDomains[s]||new Set()).forEach(function(d){if(domainBoxes[d]){sel.domains.add(d);domainBoxes[d]._cb.checked=true}})}
        else sel.std.delete(s);
        clearPresetActive();render();
      });
      stdBoxes[s]=b;body.appendChild(b);
    });
  });
  var others=el("div","stdgroup-body opts");
  Object.keys(scnt).sort().forEach(function(s){
    if(stdBoxes[s])return;
    var b=checkbox(s,scnt[s],sel.std.has(s),function(v){v?sel.std.add(s):sel.std.delete(s);clearPresetActive();render()});
    stdBoxes[s]=b;others.appendChild(b);
  });
  if(others.children.length){
    var hdr=el("div","stdgroup-head");var sum=el("button","stdgroup-tgl","Other");sum.type="button";sum.setAttribute("aria-expanded","true");
    sum.addEventListener("click",function(){var open=sum.getAttribute("aria-expanded")==="true";sum.setAttribute("aria-expanded",open?"false":"true");others.style.display=open?"none":""});
    hdr.appendChild(sum);groupsEl.appendChild(hdr);groupsEl.appendChild(others);
  }
  SEVS.forEach(function(s){
    var defaultOn=!sel.sev.size||sel.sev.has(s);
    var b=checkbox(s,null,defaultOn,function(v){v?sel.sev.add(s):sel.sev.delete(s);render()});
    sevBoxes[s]=b;$("sevs").appendChild(b);if(defaultOn)sel.sev.add(s);
  });
  TYPES.forEach(function(s){
    var on=sel.type.has(s);
    var b=checkbox(s,null,on,function(v){v?sel.type.add(s):sel.type.delete(s);render()});
    typeBoxes[s]=b;$("types").appendChild(b);
  });
  LEVELS.forEach(function(s){
    var on=sel.level.has(s);
    var b=checkbox(s,null,on,function(v){v?sel.level.add(s):sel.level.delete(s);render()});
    levelBoxes[s]=b;$("levels").appendChild(b);
  });
  PRESETS.forEach(function(p,i){
    var b=el("button","preset",p.n);b.type="button";b.setAttribute("aria-pressed","false");
    b.addEventListener("click",function(){applyPreset(i)});
    $("presets").appendChild(b);p._b=b;
  });
  $("dAll").onclick=function(){clearPresetActive();setDomains(Object.keys(domainBoxes))};
  $("dNone").onclick=function(){clearPresetActive();setDomains([])};
  $("sAll").onclick=function(){clearPresetActive();setStd(Object.keys(stdBoxes))};
  $("sNone").onclick=function(){clearPresetActive();setStd([])};
  $("q").addEventListener("input",debounce(render,120));
  $("qClear").onclick=function(){$("q").value="";render()};
  $("expAll").onclick=function(){toggleAll(true)};
  $("colAll").onclick=function(){toggleAll(false)};
  $("resetAll").onclick=function(){
    if(!confirm("Reset filters and clear ticked statuses?"))return;
    try{localStorage.removeItem(LS_KEY);localStorage.removeItem(LS_STATUS)}catch(e){}
    status={};location.href=location.pathname;
  };
  $("shareLink").addEventListener("click",function(e){
    e.preventDefault();
    var url=location.origin+location.pathname+(encodeState()?"?"+encodeState():"");
    if(navigator.clipboard)navigator.clipboard.writeText(url).then(function(){toast("Share link copied")},function(){prompt("Copy this link:",url)});
    else prompt("Copy this link:",url);
  });
  $("dlXlsx").onclick=function(){dl("xlsx")};$("dlCsv").onclick=function(){dl("csv")};$("dlMd").onclick=function(){dl("md")};
  document.addEventListener("keydown",onKey);
  if(DATA.generated)$("generated").textContent="Generated "+DATA.generated;
  $("totalCount").textContent=tests.length.toLocaleString("en-US");
  render();
}
function setDomains(a){sel.domains=new Set(a);Object.keys(domainBoxes).forEach(function(d){domainBoxes[d]._cb.checked=sel.domains.has(d)});render()}
function setStd(a){sel.std=new Set(a);Object.keys(stdBoxes).forEach(function(s){stdBoxes[s]._cb.checked=sel.std.has(s)});sel.std.forEach(function(s){(stdDomains[s]||new Set()).forEach(function(d){if(domainBoxes[d]){sel.domains.add(d);domainBoxes[d]._cb.checked=true}})});render()}
function clearPresetActive(){PRESETS.forEach(function(x){if(x._b){x._b.classList.remove("active");x._b.setAttribute("aria-pressed","false")}})}
function applyPreset(i){var p=PRESETS[i];clearPresetActive();p._b.classList.add("active");p._b.setAttribute("aria-pressed","true");
  sel.domains=new Set(p.d.filter(function(d){return domainBoxes[d]}));
  Object.keys(domainBoxes).forEach(function(d){domainBoxes[d]._cb.checked=sel.domains.has(d)});
  setStd(p.s);
}

// ---------- filter + render ----------
function filtered(){
  var q=$("q").value.trim().toLowerCase();
  return tests.filter(function(t){
    if(!sel.domains.has(t.sheet))return false;
    if(!sel.sev.has(t.sev))return false;
    if(sel.std.size&&!t.std.some(function(s){return sel.std.has(s)}))return false;
    if(sel.type.size){var types=t.type||[];if(!types.some(function(x){return sel.type.has(x)}))return false}
    if(sel.level.size){if(!t.lvl||!sel.level.has(t.lvl))return false}
    if(q&&t._h.indexOf(q)<0)return false;
    return true;
  });
}
var PAGE=100, shown=PAGE;
function render(){
  cur=filtered();shown=PAGE;cursor=-1;
  var C=$("count");C.textContent="";
  C.appendChild(el("strong",null,cur.length.toLocaleString("en-US")));
  C.appendChild(document.createTextNode(" of "+tests.length.toLocaleString("en-US")+" tests"));
  ["dlXlsx","dlCsv","dlMd"].forEach(function(id){$(id).disabled=!cur.length});
  renderSevBar(cur);
  var L=$("list");L.textContent="";
  var slice=cur.slice(0,shown);
  slice.forEach(function(t){L.appendChild(item(t))});
  renderMore();
  syncUrl();
  updateProgress();
}
function renderSevBar(list){
  var bar=$("sevBar");bar.textContent="";
  if(!list.length){bar.style.display="none";return}
  bar.style.display="";
  var byS={};SEVS.forEach(function(s){byS[s]=0});list.forEach(function(t){byS[t.sev]=(byS[t.sev]||0)+1});
  var total=list.length;
  SEVS.forEach(function(s){
    var n=byS[s];if(!n)return;
    var seg=el("div","seg sev-"+s);
    seg.style.width=(n*100/total).toFixed(2)+"%";
    seg.title=s+": "+n;
    seg.appendChild(el("span","seg-label",n>total*0.08?(s+" "+n):String(n)));
    bar.appendChild(seg);
  });
}
function renderMore(){
  var more=$("more");more.textContent="";
  if(!cur.length){more.textContent="No tests match the current selection.";return}
  if(shown>=cur.length){more.textContent="Showing all "+cur.length+" tests.";return}
  more.appendChild(document.createTextNode("Showing "+shown+" of "+cur.length+". "));
  var btn=el("button","link","Load "+Math.min(PAGE,cur.length-shown)+" more");
  btn.type="button";btn.onclick=function(){
    var L=$("list");var start=shown;shown=Math.min(shown+PAGE,cur.length);
    for(var i=start;i<shown;i++)L.appendChild(item(cur[i]));
    renderMore();
  };
  more.appendChild(btn);
  if(cur.length-shown>PAGE){
    more.appendChild(document.createTextNode(" "));
    var allBtn=el("button","link","Show all "+cur.length);allBtn.type="button";
    allBtn.onclick=function(){var L=$("list");var start=shown;shown=cur.length;for(var i=start;i<shown;i++)L.appendChild(item(cur[i]));renderMore()};
    more.appendChild(allBtn);
  }
}
function refsLine(t){return Object.keys(t.refs).map(function(k){return (DATA.stdlabels[k]||k)+": "+t.refs[k].join(", ")}).join("; ")}
function item(t){
  var d=document.createElement("details");d.id="t-"+t.id;
  var s=document.createElement("summary");
  var stCell=el("span","status");
  var sv=getStatus(t.id);
  var dot=el("span","st-dot st-"+sv.replace(/\s+/g,"-"));
  dot.title=sv;
  stCell.appendChild(dot);
  var sel2=document.createElement("select");sel2.className="st-sel";sel2.setAttribute("aria-label","Status for "+t.id);
  STATUSES.forEach(function(v){var o=document.createElement("option");o.value=v;o.textContent=v;if(v===sv)o.selected=true;sel2.appendChild(o)});
  sel2.addEventListener("click",function(e){e.stopPropagation()});
  sel2.addEventListener("change",function(e){e.stopPropagation();setStatus(t.id,sel2.value);dot.className="st-dot st-"+sel2.value.replace(/\s+/g,"-");dot.title=sel2.value});
  stCell.appendChild(sel2);
  s.appendChild(stCell);
  var idCell=el("span","id");
  var a=document.createElement("a");a.href="#t-"+t.id;a.textContent=t.id;a.title="Copy permalink";
  a.addEventListener("click",function(e){
    e.stopPropagation();
    var url=location.origin+location.pathname+"?id="+t.id+"#t-"+t.id;
    if(navigator.clipboard)navigator.clipboard.writeText(url).then(function(){toast("Link to "+t.id+" copied")},function(){});
  });
  idCell.appendChild(a);
  s.appendChild(idCell);
  s.appendChild(el("span",null,t.title));
  s.appendChild(el("span","sev "+t.sev,t.sev));
  d.appendChild(s);
  var b=el("div","body");
  function sec(h,node){b.appendChild(el("h4",null,h));b.appendChild(node)}
  var meta=el("div","meta-row");
  if(t.type&&t.type.length)meta.appendChild(el("span","chip",t.type.join(", ")));
  if(t.lvl)meta.appendChild(el("span","chip",t.lvl));
  meta.appendChild(el("span","chip",t.sheet+" / "+t.cat));
  b.appendChild(meta);
  sec("Objective",el("div",null,t.obj));
  if(t.pre&&t.pre.length){var u=el("ul");t.pre.forEach(function(x){u.appendChild(el("li",null,x))});sec("Preconditions",u)}
  var o=el("ol");t.steps.forEach(function(x){o.appendChild(el("li",null,x))});sec("Steps",o);
  if(t.ex)sec("Example",el("code",null,t.ex));
  sec("Expected result",el("div",null,t.exp));
  var r=el("div","refs");Object.keys(t.refs).forEach(function(k){var sp=el("span");sp.appendChild(el("b",null,(DATA.stdlabels[k]||k)+": "));sp.appendChild(document.createTextNode(t.refs[k].join(", ")));r.appendChild(sp)});
  sec("Mapped standards",r);
  if(t.see&&t.see.length){
    var seeDiv=el("div");
    t.see.forEach(function(sid,i){if(i)seeDiv.appendChild(document.createTextNode(", "));var sa=document.createElement("a");sa.href="#t-"+sid;sa.textContent=sid;seeDiv.appendChild(sa)});
    sec("See also",seeDiv);
  }
  var notesLabel=el("h4",null,"Your notes (saved in this browser)");b.appendChild(notesLabel);
  var nt=document.createElement("textarea");nt.className="nt";nt.rows=2;nt.placeholder="Evidence, URL, hash, screenshot path...";
  nt.value=(status[t.id]&&status[t.id].n)||"";
  nt.addEventListener("input",debounce(function(){status[t.id]=status[t.id]||{};status[t.id].n=nt.value;status[t.id].t=Date.now();saveStatus()},200));
  b.appendChild(nt);
  d.appendChild(b);
  return d;
}
function toggleAll(open){var list=$("list").querySelectorAll("details");for(var i=0;i<list.length;i++)list[i].open=open}
function updateProgress(){
  if(!cur||!cur.length)return;
  var count={Pass:0,Fail:0,"N/A":0,"In Progress":0,"Not Tested":0};
  cur.forEach(function(t){count[getStatus(t.id)]=(count[getStatus(t.id)]||0)+1});
  var C=$("count");
  var old=C.querySelector(".progress-bits");if(old)C.removeChild(old);
  var extra=el("span","progress-bits");
  if(count.Pass)extra.appendChild(el("span","pb pb-Pass","✓ "+count.Pass));
  if(count.Fail)extra.appendChild(el("span","pb pb-Fail","✗ "+count.Fail));
  if(count["In Progress"])extra.appendChild(el("span","pb pb-InProgress","… "+count["In Progress"]));
  if(count["N/A"])extra.appendChild(el("span","pb pb-NA","— "+count["N/A"]));
  if(extra.children.length)C.appendChild(extra);
}

// ---------- keyboard ----------
var cursor=-1;
function onKey(e){
  var tag=(e.target&&e.target.tagName||"").toUpperCase();
  if(tag==="INPUT"||tag==="TEXTAREA"||tag==="SELECT"){if(e.key==="Escape")e.target.blur();return}
  if(e.key==="/"){e.preventDefault();$("q").focus();return}
  if(e.key==="j"||e.key==="k"){
    var items=$("list").querySelectorAll("details");
    if(!items.length)return;
    cursor=Math.max(0,Math.min(items.length-1,cursor+(e.key==="j"?1:-1)));
    var tgt=items[cursor];tgt.scrollIntoView({block:"center",behavior:"smooth"});tgt.querySelector("summary").focus();
  }
  if(e.key==="e"){var open=$("list").querySelector("details[open]")?false:true;toggleAll(open)}
}

// ---------- exports ----------
var HDR=["ID","Domain","Category","Title","Objective","Preconditions","Steps","Example","Expected result","Severity if fail","Test type","Level","Mapped standards","See also","Status","Evidence","Tester","Date","Notes"];
function row(t){
  var st=status[t.id]||{};
  return [t.id,t.sheet,t.cat,t.title,t.obj,
    (t.pre||[]).join("\n"),
    t.steps.map(function(s,i){return (i+1)+". "+s}).join("\n"),
    t.ex||"",t.exp,t.sev,(t.type||[]).join(", "),t.lvl||"",refsLine(t),(t.see||[]).join(", "),
    st.s||"Not Tested",st.e||"",st.who||"",st.d||"",st.n||""];
}
function csvCell(v){v=String(v==null?"":v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'}
function toCsv(L){return "﻿"+[HDR].concat(L.map(row)).map(function(r){return r.map(csvCell).join(",")}).join("\r\n")}
function toMd(L){
  var out=["# Security test checklist","",L.length+" tests. Generated "+DATA.generated+". Exported "+new Date().toISOString().slice(0,10)+".",""];
  var sheet=null,cat=null;
  L.forEach(function(t){
    if(t.sheet!==sheet){sheet=t.sheet;cat=null;out.push("","## "+sheet,"")}
    if(t.cat!==cat){cat=t.cat;out.push("","### "+cat,"")}
    var st=status[t.id]||{};
    var box=st.s==="Pass"?"x":(st.s==="Fail"?"!":" ");
    out.push("- ["+box+"] **"+t.id+"** "+t.title+(st.s&&st.s!=="Not Tested"?" ["+st.s+"]":"")+"  ",
      "  *Severity if fail:* "+t.sev+" | *Type:* "+(t.type||[]).join(", ")+(t.lvl?" | *Level:* "+t.lvl:"")+"  ",
      "  *Objective:* "+t.obj+"  ",
      "  *Steps:*");
    t.steps.forEach(function(s,i){out.push("  "+(i+1)+". "+s)});
    if(t.ex)out.push("  *Example:* `"+t.ex.replace(/\n/g," ; ").replace(/`/g,"'")+"`  ");
    out.push("  *Expected:* "+t.exp+"  ","  *Refs:* "+refsLine(t)+(t.see&&t.see.length?"  \n  *See:* "+t.see.join(", "):""));
    if(st.n)out.push("  *Notes:* "+st.n.replace(/\n/g," / "));
    out.push("");
  });
  return out.join("\n");
}
function download(name,blob){var a=document.createElement("a"),u=URL.createObjectURL(blob);a.href=u;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(u)},2000)}
function loadXlsxLib(cb){
  if(window.XLSX)return cb(null);
  var s=document.createElement("script");s.src="vendor/xlsx.full.min.js";
  s.onload=function(){cb(window.XLSX?null:new Error("library loaded but XLSX is undefined"))};
  s.onerror=function(){cb(new Error("could not load vendor/xlsx.full.min.js"))};
  document.head.appendChild(s);
}
function dl(kind){
  var L=cur.slice();if(!L.length)return;
  var day=new Date().toISOString().slice(0,10),base="security-checklist-"+day;
  if(kind==="csv"){download(base+".csv",new Blob([toCsv(L)],{type:"text/csv;charset=utf-8"}));toast("CSV downloaded");return}
  if(kind==="md"){download(base+".md",new Blob([toMd(L)],{type:"text/markdown;charset=utf-8"}));toast("Markdown downloaded");return}
  loadXlsxLib(function(err){
    if(err){alert("XLSX library failed to load. Use CSV or Markdown.");return}
    var wb=XLSX.utils.book_new(),by={};L.forEach(function(t){(by[t.sheet]=by[t.sheet]||[]).push(t)});
    DOMAINS.forEach(function(d){
      if(!by[d])return;
      var ws=XLSX.utils.aoa_to_sheet([HDR].concat(by[d].map(row)));
      ws["!cols"]=HDR.map(function(h,i){return {wch:[16,10,12,40,40,30,60,50,45,10,14,10,60,18,12,20,14,12,20][i]}});
      ws["!freeze"]={xSplit:0,ySplit:1};
      ws["!autofilter"]={ref:ws["!ref"]};
      XLSX.utils.book_append_sheet(wb,ws,d.slice(0,31));
    });
    XLSX.writeFile(wb,base+".xlsx");toast("XLSX downloaded");
  });
}

// ---------- boot ----------
loadStatus();
restoreState();
fetch("data/tests.json").then(function(r){if(!r.ok)throw new Error(r.status);return r.json()}).then(function(d){
  DATA=d;tests=d.tests;
  tests.forEach(function(t){
    var stepsTxt=(t.steps||[]).join(" ");
    t._h=(t.id+" "+t.title+" "+t.obj+" "+(t.ex||"")+" "+stepsTxt+" "+t.std.join(" ")+" "+Object.keys(t.refs).map(function(k){return t.refs[k].join(" ")}).join(" ")).toLowerCase();
  });
  build();
  var params=new URLSearchParams(location.search);
  var idParam=params.get("id");
  if(idParam){setTimeout(function(){var el=$("t-"+idParam);if(el){el.open=true;el.scrollIntoView({block:"center"})}},50)}
}).catch(function(e){$("list").textContent="Could not load data/tests.json ("+e.message+"). Open this page through a web server, not from a local file."});

})();
