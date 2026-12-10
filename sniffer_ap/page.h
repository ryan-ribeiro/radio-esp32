#pragma once
#include <pgmspace.h>

// Página do painel (servida em http://192.168.4.1)
static const char PAGE[] PROGMEM = R"HTML(<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32 Sniffer</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--fg:#e6e8ee;--mut:#8b93a7;--acc:#4f8cff;--ok:#3ecf8e;--warn:#f5a524;--bad:#ef5f5f}
*{box-sizing:border-box}body{margin:0;font:14px/1.4 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:14px 20px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:1}
h1{font-size:17px;margin:0 12px 0 0}h2{font-size:15px;margin:0 0 10px}
.stat{color:var(--mut)}.stat b{color:var(--fg);font-variant-numeric:tabular-nums}
button{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:7px 12px;font:inherit;cursor:pointer}
button.sec{background:#2a303c}button:disabled{opacity:.5;cursor:default}
main{padding:16px 20px;display:grid;gap:16px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--mut);font-weight:500;font-size:12px}
td.mac{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.bar{display:inline-block;height:6px;border-radius:3px;background:var(--line);width:60px;vertical-align:middle;margin-left:6px;overflow:hidden}
.bar i{display:block;height:100%}
.tag{display:inline-block;padding:0 6px;border-radius:4px;font-size:12px;background:#2a303c}
.tag.open{background:#5a2a2a}.tag.rand{background:#2f3d5c}
.muted{color:var(--mut)}#banner{padding:8px 20px;background:#3a2f12;color:#ffd98a;display:none}
label{color:var(--mut);font-size:13px}
</style></head><body>
<header>
  <h1>ESP32 Sniffer</h1>
  <span class="stat">Modo: <b id="mode">—</b></span>
  <span class="stat">Mgmt: <b id="mgmt">0</b></span>
  <span class="stat">Dados: <b id="data">0</b></span>
  <span class="stat">Descartados: <b id="drop">0</b></span>
  <span class="stat">Uptime: <b id="up">0</b></span>
  <span style="flex:1"></span>
  <label>Duração <select id="secs"><option>10</option><option selected>20</option><option>45</option><option>90</option></select> s</label>
  <button id="scan">Varrer canais 1–13</button>
  <button id="clear" class="sec">Limpar</button>
</header>
<div id="banner"></div>
<main>
<section><h2>Redes (beacons) <span class="muted" id="nAps"></span></h2>
<table><thead><tr><th>SSID</th><th>BSSID</th><th>Canal</th><th>Segurança</th><th>RSSI</th><th>Quadros</th><th>Visto há</th></tr></thead><tbody id="tAps"></tbody></table></section>
<section><h2>Probe requests <span class="muted" id="nProbes"></span></h2>
<table><thead><tr><th>MAC</th><th>Tipo</th><th>Redes procuradas</th><th>RSSI</th><th>Canal</th><th>Qtde</th><th>Visto há</th></tr></thead><tbody id="tProbes"></tbody></table></section>
<section><h2>Tráfego de dados <span class="muted" id="nLinks"></span>
 <label style="margin-left:12px"><input type="checkbox" id="hideBc" checked> ocultar broadcast/multicast</label></h2>
<table><thead><tr><th>Transmissor</th><th></th><th>Receptor</th><th>Rede (BSSID)</th><th>Quadros</th><th>Bytes</th><th>RSSI</th><th>Canal</th><th>Visto há</th></tr></thead><tbody id="tLinks"></tbody></table></section>
</main>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let scanUntil=0,last=null;
function rssiCell(r){const p=Math.max(0,Math.min(1,(r+95)/60));const col=r>-60?'var(--ok)':r>-75?'var(--warn)':'var(--bad)';
 return `${r} dBm<span class="bar"><i style="width:${p*100}%;background:${col}"></i></span>`}
function ago(s){return s<60?s+' s':s<3600?Math.floor(s/60)+' min':Math.floor(s/3600)+' h'}
function bytes(b){return b<1024?b+' B':b<1048576?(b/1024).toFixed(1)+' KB':(b/1048576).toFixed(1)+' MB'}
function isGroup(mac){return (parseInt(mac.slice(0,2),16)&1)===1}
function render(j){
 last=j;
 $('#mode').textContent=j.mode==='ap'?`AP no canal ${j.apChannel} (escutando só ele)`:'varredura';
 $('#mgmt').textContent=j.mgmt;$('#data').textContent=j.data;$('#drop').textContent=j.dropped;$('#up').textContent=ago(j.uptime);
 const names={};j.aps.forEach(a=>names[a.bssid]=a.ssid);
 const aps=[...j.aps].sort((a,b)=>b.rssi-a.rssi);
 $('#nAps').textContent=`(${aps.length})`;
 $('#tAps').innerHTML=aps.map(a=>`<tr><td>${a.hidden?'<span class="muted">&lt;oculta&gt;</span>':esc(a.ssid)}</td><td class="mac">${a.bssid}</td><td>${a.ch}</td>
  <td><span class="tag ${a.sec==='Aberta'||a.sec==='WEP'?'open':''}">${esc(a.sec)}</span></td><td>${rssiCell(a.rssi)}</td><td>${a.n}</td><td>${ago(a.ago)}</td></tr>`).join('');
 const pr=[...j.probes].sort((a,b)=>a.ago-b.ago);
 $('#nProbes').textContent=`(${pr.length})`;
 $('#tProbes').innerHTML=pr.map(p=>{const list=p.ssids.map(esc).join(', ');
  const what=list?(list+(p.any?' <span class="muted">+ qualquer</span>':'')):'<span class="muted">qualquer rede</span>';
  return `<tr><td class="mac">${p.mac}</td><td>${p.rand?'<span class="tag rand">aleatório</span>':'<span class="tag">fabricante</span>'}</td><td>${what}</td><td>${rssiCell(p.rssi)}</td><td>${p.ch}</td><td>${p.n}</td><td>${ago(p.ago)}</td></tr>`}).join('');
 const hide=$('#hideBc').checked;
 const ln=j.links.filter(l=>!(hide&&isGroup(l.ra))).sort((a,b)=>b.bytes-a.bytes);
 $('#nLinks').textContent=`(${ln.length})`;
 $('#tLinks').innerHTML=ln.map(l=>{const net=l.bssid?(names[l.bssid]?esc(names[l.bssid])+' <span class="muted mac">'+l.bssid+'</span>':'<span class="mac">'+l.bssid+'</span>'):'<span class="muted">WDS</span>';
  return `<tr><td class="mac">${l.ta}</td><td class="muted">→</td><td class="mac">${l.ra}</td><td>${net}</td><td>${l.n}</td><td>${bytes(l.bytes)}</td><td>${rssiCell(l.rssi)}</td><td>${l.ch}</td><td>${ago(l.ago)}</td></tr>`}).join('');
}
function banner(t){const b=$('#banner');b.style.display=t?'block':'none';b.textContent=t||''}
async function refresh(){
 try{const r=await fetch('/data.json',{cache:'no-store'});render(await r.json());
  if(Date.now()>scanUntil){banner('');$('#scan').disabled=false}}
 catch(e){
  if(Date.now()<scanUntil+30000){const s=Math.max(0,Math.ceil((scanUntil-Date.now())/1000));
   banner(s>0?`Varrendo canais 1–13… faltam ~${s} s. O Wi-Fi "ESP32-Sniffer" some durante a varredura; o PC reconecta sozinho.`:'Aguardando o PC reconectar ao ESP32-Sniffer…')}
  else banner('Sem conexão com o ESP32. Verifique se o PC está na rede ESP32-Sniffer.')}
}
$('#scan').onclick=async()=>{const s=+$('#secs').value;
 try{await fetch('/scan?s='+s)}catch(e){}
 scanUntil=Date.now()+s*1000+500;$('#scan').disabled=true;banner('Iniciando varredura…')};
$('#clear').onclick=async()=>{await fetch('/clear');refresh()};
$('#hideBc').onchange=()=>last&&render(last);
setInterval(refresh,2000);refresh();
</script></body></html>)HTML";
