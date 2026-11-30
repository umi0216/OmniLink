'use strict';
// Presentation/compiler for the existing destination-PBR API. It grants no
// permissions and never edits the host's main table or accepts raw commands.
window.RoutePolicy={
 parse(text){
  const parts=text.trim().split('/');if(parts.length>2||!parts[0])throw Error('请输入 IP 或网段');
  const ip=parts[0],v6=ip.includes(':'),width=v6?128:32;
  if(parts.length===2&&!/^\d+$/.test(parts[1]))throw Error('掩码格式无效');
  const bits=parts.length===2?Number(parts[1]):width;
  if(bits===0)throw Error('默认路由请使用默认出口模式');if(bits<1||bits>width)throw Error('掩码超出范围');
  let words;
  if(!v6){
   words=ip.split('.');if(words.length!==4||words.some(w=>! /^(0|[1-9]\d{0,2})$/.test(w)||Number(w)>255))throw Error('IPv4 格式无效');
   words=words.map(Number);
  }else{
   if(!/^[\da-f:]+$/i.test(ip)||ip.includes(':::'))throw Error('IPv6 格式无效');
   const halves=ip.split('::');if(halves.length>2)throw Error('IPv6 格式无效');
   const left=halves[0]?halves[0].split(':'):[],right=halves.length===2&&halves[1]?halves[1].split(':'):[];
   if([...left,...right].some(w=>! /^[\da-f]{1,4}$/i.test(w)))throw Error('IPv6 格式无效');
   const missing=8-left.length-right.length;
   if((halves.length===1&&left.length!==8)||(halves.length===2&&missing<1))throw Error('IPv6 格式无效');
   words=[...left,...Array(halves.length===2?missing:0).fill('0'),...right].map(w=>parseInt(w,16));
   if(words.slice(0,5).every(w=>w===0)&&words[5]===65535)throw Error('不支持 IPv4 映射地址');
  }
  let value=0n;for(const w of words)value=(value<<BigInt(v6?16:8))+BigInt(w);
  const shift=BigInt(width-bits),network=(value>>shift)<<shift;
  if(value!==network)throw Error('网段含主机位，请填写网络地址或使用单个 IP');
  let normalized;
  if(!v6)normalized=words.join('.');else{
   let best=-1,length=1;
   for(let i=0;i<8;){if(words[i]!==0){i++;continue;}let j=i;while(j<8&&words[j]===0)j++;if(j-i>length){best=i;length=j-i;}i=j;}
   const hex=words.map(w=>w.toString(16));normalized=best<0?hex.join(':'):hex.slice(0,best).join(':')+'::'+hex.slice(best+length).join(':');
  }
  return {text:normalized+'/'+bits,family:v6?'ipv6':'ipv4',bits,value:network,width};
 },
 overlaps(a,b){if(a.width!==b.width)return false;const shift=BigInt(a.width-Math.min(a.bits,b.bits));return (a.value>>shift)===(b.value>>shift);},
 validate(values,binding,transactions){
  if(!binding)throw Error('先选择出口接入');if(!values.length)throw Error('至少添加一个目标');if(values.length>16)throw Error('最多 16 个网段');
  const parsed=values.map(v=>this.parse(v));
  for(let i=0;i<parsed.length;i++){
   const p=parsed[i];if(!(binding.access.families||['ipv4']).includes(p.family))throw Error('出口接入不支持 '+p.family.toUpperCase());
   if(parsed.slice(0,i).some(x=>this.overlaps(p,x)))throw Error('目标网段重复或重叠');
   for(const transaction of transactions||[])for(const r of transaction.owned||[]){
    if(r.kind!=='rule'||r.spec.bypass_service||!r.spec.destination)continue;
    let other;try{other=this.parse(r.spec.destination);}catch{continue;}
    if(this.overlaps(p,other))throw Error('与现有策略 '+other.text+' 重叠，请收窄目标或先撤回');
   }
  }
  return parsed.map(p=>p.text);
 }
};
