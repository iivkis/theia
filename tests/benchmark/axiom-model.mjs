// Optional paired Axiom model diagnostic; no network, no production performance claim.
// node tests/benchmark/axiom-model.mjs [samples-per-scenario]
function runAxiomModel(samples=20000) {
  function rng(seed) { let a=seed>>>0;return ()=>{a=(a+0x6D2B79F5)>>>0;let t=a;t=Math.imul(t^(t>>>15),t|1);t^=t+Math.imul(t^(t>>>7),t|61);return ((t^(t>>>14))>>>0)/4294967296;}; }
  function q(xs,p){const a=[...xs].sort((a,b)=>a-b);return Math.round(a[Math.max(0,Math.ceil(p*a.length)-1)]*10)/10;}
  function summary(xs){return {p50_ms:q(xs,.5),p95_ms:q(xs,.95),p99_ms:q(xs,.99)};}
  const rows=[];
  for(const R of [20,100,200])for(const loss of [0,.01,.03])for(const load of ["interactive","bulk"]){
    const random=rng(0x71a10+R*100+Math.round(loss*1000)+(load==="bulk"?1:0));
    const b=[],c=[],a=[],d=[],trueB=[],trueA=[];let hits=0,spuriousB=0,spuriousA=0,retriesB=0,retriesA=0,extraPackets=0,extraTime=0,clean=0;
    const base=1.125*R,pto=3*R;
    for(let i=0;i<samples;i++){
      // Model paired logical exchange losses: one bounded retry at PTO.
      // Same draws for both arms; no TLS/dial/queue CPU effects.
      const round=()=>R+(random()<loss?pto:0);
      const first=round(),second=round();
      const gap=load==="bulk"?random()*250:150+random()*1000;
      const slot=i!==0&&first<=gap&&gap<2000;
      if(slot)hits++;
      b.push(first+second);
      c.push(slot?second:first+second);
      // A stream-prefix packet can be delayed/reordered independently
      // from subsequent packets. Sample is shared across both detectors.
      const lost=random()<loss;
      const reorder=random()<(load==="bulk"?.15:.04);
      const original=lost?Infinity:R+(reorder?(0.15+0.9*random())*R:0.03*random()*R);
      const newer=[];
      const count=load==="bulk"?24:2;
      for(let j=1;j<=count;j++)if(random()>=loss)newer.push({pn:j,at:R+j*(load==="bulk"?R/24:R/2)});
      function detect(threshold,delay){
        const packet=newer.find(x=>x.pn>=threshold)?.at??Infinity;
        const timer=newer.length?Math.max(newer[0].at,delay):Infinity;
        const normal=Math.min(packet,timer);
        return {at:Math.min(normal,pto),declared:normal<=pto};
      }
      const fixed=detect(3,base),adaptive=detect(3+extraPackets,base+Math.min(extraTime,base/4));
      const rtB=original>fixed.at,rtA=original>adaptive.at;
      if(rtB){retriesB++;if(!lost)spuriousB++;}
      if(rtA){retriesA++;if(!lost)spuriousA++;}
      const doneB=Math.min(original,rtB?fixed.at+R:Infinity),doneA=Math.min(original,rtA?adaptive.at+R:Infinity);
      a.push(doneB);d.push(doneA);
      if(lost){trueB.push(doneB);trueA.push(doneA);}
      if(rtA&&!lost&&adaptive.declared){
        const distance=newer.filter(x=>x.at<=original).at(-1)?.pn??0;
        extraPackets=Math.max(extraPackets,Math.min(8,Math.max(3,distance+1))-3);
        extraTime=Math.max(extraTime,Math.min(base/4,Math.max(0,original+1-base)));
        clean=0;
      } else if(!rtA){
        if(++clean>=64){extraPackets=Math.max(0,extraPackets-1);extraTime/=2;clean=0;}
      }
    }
    rows.push({rtt_ms:R,loss_pct:loss*100,load,samples,causal:{baseline:summary(b),slots:summary(c),hit_pct:Math.round(1000*hits/samples)/10},recovery:{baseline:summary(a),adaptive:summary(d),spurious_fixed:spuriousB,spurious_adaptive:spuriousA,retransmissions_fixed:retriesB,retransmissions_adaptive:retriesA,true_loss_fixed:trueB.length?summary(trueB):null,true_loss_adaptive:trueA.length?summary(trueA):null}});
  }
  return {model_only:true,seed:"deterministic per scenario",assumptions:"warm carrier, one bounded retry per logical exchange, independent loss, synthetic reordering, fixed RTT/PTO, equal workload trace; not production QUIC or wire benchmark",rows};
}
const samples = Number(process.argv[2] ?? 20000);
if (!Number.isSafeInteger(samples) || samples < 1 || samples > 1000000) throw new Error("samples out of range");
console.log(JSON.stringify(runAxiomModel(samples), null, 2));
