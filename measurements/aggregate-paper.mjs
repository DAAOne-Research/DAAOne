/** Regenerate paper statistics from completed measured reports. Node.js standard library only.
 * node aggregate-paper.mjs [raw-directory] [output-directory]
 * Files may be archived as <name>.gz. Hashes refer to decompressed source bytes.
 * All inputs are checked before any paper output is written.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const self = fileURLToPath(import.meta.url);
const counts = [1,20,40,60,80,100];
const populations = [50,100,200,400,800,1600];
const schemes = ['da2one','epoch_signature','gvrf'];
const ordinarySchemes = ['da2one','gvrf'];
const loads = [16,160,1599];
export const files = {
  ordinary: 'standard-at-1000-batch30-mcl-win-20261201.json',
  client: 'client-cold-epoch-10-mcl-win-20261201.json',
  eager: 'eager/control-merged.json',
  demand: 'pressure/pressure-merged.json',
  opening: 'opening/samples.jsonl',
  openingSummary: 'opening/summary.json',
};
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sum = xs => xs.reduce((a,b) => a+b,0);
function near(a,b,label) {
  assert(Number.isFinite(a) && Number.isFinite(b) && Math.abs(a-b) <= 1e-8 * Math.max(1,Math.abs(a),Math.abs(b)), `${label}: ${a} != ${b}`);
}
function measured(sequence, n, label) {
  assert(Array.isArray(sequence) && sequence.length === n, `${label}: expected ${n} samples`);
  assert(sequence.every(x => Number.isFinite(x) && x >= 0), `${label}: invalid sample`);
  return sequence;
}
export function stats(xs) {
  measured(xs,xs.length,'statistics');
  assert(xs.length > 0);
  const sorted = [...xs].sort((a,b) => a-b);
  const count = xs.length, mean = sum(xs)/count, mid = Math.floor(count/2);
  return {count,mean,sd_population:Math.sqrt(sum(xs.map(x => (x-mean)**2))/count),
    median:count%2 ? sorted[mid] : (sorted[mid-1]+sorted[mid])/2,
    min:sorted[0],max:sorted.at(-1),p95:sorted[Math.ceil(.95*count)-1]};
}
function tableSummary(metric,n,label) {
  const summary = stats(measured(metric.samples_ms,n,label));
  assert.equal(metric.samples,n,label);
  for (const [key,source] of Object.entries({mean:'mean_ms',sd_population:'stddev_ms',median:'median_ms',min:'min_ms',max:'max_ms',p95:'p95_ms'})) {
    near(summary[key],metric[source],label+' '+source);
  }
  return summary;
}
function real(report) {
  assert.equal(report.usable_for_performance,true);
  assert.equal(report.backend,'bls12-381');
}
function group(xs, key, expected) {
  assert.deepEqual(xs.map(x => x[key]).sort((a,b)=>a-b),[...expected],key);
}
function row(panel,scheme,x,metric,xs,units,source,source_field,aggregation='arithmetic mean of measured samples') {
  const s=stats(xs);
  return {panel,scheme,x,metric,value:s.mean,lower:s.min,upper:s.max,population_sd:s.sd_population,
    population_variance:s.sd_population**2,median:s.median,sample_count:s.count,units,aggregation,source,source_field};
}
function byScheme(keys=schemes) {return Object.fromEntries(keys.map(s=>[s,{}]));}
function reduction(a,b) {assert(b>0); return 100*(1-a/b);}
function checks(object,names) {for (const name of names) assert.equal(object[name],true,name);}
export function ordinary(report, source, n=1000, batches=30) {
  real(report);
  assert.equal(report.completed,true);
  assert.deepEqual(report.config,{ordinary_samples:n,ordinary_warmup:5,batch_sizes:counts,batch_runs:batches,batch_warmup:1,schemes:ordinarySchemes});
  assert.equal(report.correctness.initial_acceptances,2);
  assert.equal(report.correctness.batch_last_token_acceptances,2*counts.length*(batches+1));
  group(report.batches,'tokens',counts);
  const rows=[], generation=byScheme(ordinarySchemes), table=byScheme(ordinarySchemes);
  const policyByCount={};
  for (const scheme of ordinarySchemes) {
    const phase=report.phases[scheme], bytes=report.payload_bytes[scheme];
    const operations={};
    for (const name of ['issue_client_accept','issue_server','expand','redemption_client_proof','verify_crypto']) {
      if (scheme==='gvrf' && name==='redemption_client_proof') {
        assert.equal(phase[name],null); operations[name]=null;
      } else {
        const s=tableSummary(phase[name],n,scheme+' '+name);
        operations[name]={samples:n,mean_ms:s.mean,stddev_ms:s.sd_population};
      }
    }
    const tokenSize=scheme==='da2one'?1200:960;
    assert.deepEqual([bytes.issue_request,bytes.issue_response,bytes.token,bytes.policy_broadcast,bytes.redemption_first,
      bytes.redemption_challenge,bytes.redemption_response],scheme==='da2one'?[208,192,tokenSize,29,1294,16,112]:[96,192,tokenSize,29,992,0,0]);
    const clientToVerifier=bytes.redemption_first+bytes.redemption_response;
    assert.equal(bytes.redemption_total,clientToVerifier+bytes.redemption_challenge);
    table[scheme]={operations,issuance:{client_to_issuer_B:bytes.issue_request,issuer_to_client_B:bytes.issue_response,messages:2},
      redemption:{client_first_B:bytes.redemption_first,verifier_challenge_B:bytes.redemption_challenge,
        client_response_B:bytes.redemption_response,client_to_verifier_B:clientToVerifier,
        verifier_to_client_B:bytes.redemption_challenge,total_B:bytes.redemption_total,messages:scheme==='da2one'?3:1}};
    for (const {tokens:k,schemes:entries} of report.batches) {
      const entry=entries[scheme], totals=entry.client_total.samples_ms;
      for (const name of ['issuer','client_accept','client_expand','client_total']) tableSummary(entry[name],batches,scheme+' batch '+k+' '+name);
      totals.forEach((t,i)=>near(t,entry.client_accept.samples_ms[i]+entry.client_expand.samples_ms[i],'paired batch total'));
      const encoded=Array.from({length:batches},(_,i)=>4+sum(Array.from({length:k},(_,tag)=>4+Buffer.byteLength(`standard/batch/${k}/${i+1}/${tag}`))));
      assert.deepEqual(entry.policy_broadcast_bytes_per_run,encoded);
      assert.equal(entry.policy_broadcast_bytes,new Set(encoded).size===1?encoded[0]:null);
      policyByCount[k]=[...new Set(encoded)];
      const record=row('b',scheme,k,'client_total',totals.map(t=>t/1000),'s',source,`batches[tokens=${k}].schemes.${scheme}.client_total.samples_ms`);
      rows.push(record); generation[scheme][k]=record.value;
    }
  }
  return {rows,generation,table:{source,source_sha256:null,table_statistics:`${n} measured operations per reported timing; population standard deviations in ms`,
    client_issuance_scope:'Verification of the received pre-token', token_use_client_scope:'Decoded verifier check; GVRF proof included in derivation',
    messages_scope:'Serialized protocol payload, excluding transport, TLS and receipts',policy:{tag:'standard/verification',
      tag_bytes:Buffer.byteLength('standard/verification'),tags:1,encoded_bytes:29},batch_policy_bytes:policyByCount,schemes:table}};
}
export function client(report,source,runs=10) {
  real(report);
  assert.deepEqual(report.config,{runs_per_scheme:runs,prefix_counts:counts,requests_per_epoch:100,registered_users:1,runtime_warmup_requests:5});
  group(report.trials,'run',Array.from({length:runs},(_,i)=>i+1));
  const rows=[], costs=byScheme(), all=byScheme();
  for (const scheme of schemes) {
    const recorded=report.summary[scheme];group(recorded,'count',counts);
    const values=Array.from({length:100},()=>[]);
    for (const trial of report.trials) {
      const sequence=trial.schemes[scheme], observations=sequence.observations;
      assert.equal(sequence.storage_spent_delta,100);
      assert.equal(sequence.retained_original_pre_token,scheme!=='gvrf');
      assert.equal(observations.length,100);
      assert.equal(new Set(observations.map(o=>o.tag)).size,100);
      let running=0;
      observations.forEach((obs,i)=>{
        assert.equal(obs.accepted,true); assert.equal(obs.index,i); assert(Number.isFinite(obs.client_ms) && obs.client_ms>0);
        running+=obs.client_ms;values[i].push(running/(i+1));
      });
    }
    values.forEach((samples,i)=>{all[scheme][i+1]=stats(samples).mean;});
    for (const reportRow of recorded) {
      const n=reportRow.count, valuesAtN=values[n-1], s=reportRow.amortized_client_ms;
      measured(s.samples,runs,'prefix');
      valuesAtN.forEach((val,i)=>near(val,s.samples[i],'raw prefix vs recorded prefix'));
      const record=row('f',scheme,n,'amortized_client_ms',valuesAtN,'ms/redemption',source,
        `trials[].schemes.${scheme}.observations[0:${n}].client_ms (per-epoch prefix mean)`);
      near(record.value,s.mean,'prefix mean');rows.push(record);costs[scheme][n]=record.value;
    }
  }
  return {rows,costs,all};
}
export function eager(report,source,expected=m=>m===1600?20:10) {
  real(report);group(report.cases,'registered',populations);
  const rows=[], times=byScheme(), bytes=byScheme(), ratios=[], reissue=[], complete=[];
  for (const {registered:m,changed,schemes:entries} of report.cases) {
    assert.equal(changed,1);
    for (const scheme of schemes) {
      const key=scheme==='gvrf'?'gvrf_key_rotation_reissue':scheme;
      const samples=entries[key].samples, ts=[], bs=[];
      assert.equal(samples.length,expected(m),`eager ${m} ${scheme}`);
      for (const sample of samples) {
        checks(sample.checks,['old_token_rejected','unaffected_user_accepted','restored_user_accepted','spent_stays_spent']);
        const suspend=sample.suspend, end=suspend.first_eligible_redemption.since_transition_start_ms;
        const update=suspend.update, b=update.bytes;
        assert.equal(update.counts.eligible,m-1);assert.equal(sample.restore.update.counts.eligible,m);
        assert(suspend.first_eligible_redemption.retained && end>=update.elapsed_ms);
        ts.push(end/1000);
        if (scheme==='gvrf') {
          assert.equal(update.counts.reissued,m-1);assert.equal(b.reissue_requests,(m-1)*96);assert.equal(b.reissue_replies,(m-1)*192);
          bs.push(b.issuer_context+b.reissue_requests+b.reissue_replies);
          if (m===1600) {
            const part=update.timing_ms.reissue; assert(part>0 && part<end);
            ratios.push(100*part/end);reissue.push(part);complete.push(end);
          }
        } else {
          const perEntry=scheme==='da2one'?80:224;
          assert.equal(b.eachPbbEntry,perEntry);assert.equal(b.pbbEntries,(m-1)*perEntry);
          assert.equal(b.pbbSnapshot,b.pbbHeader+b.pbbEntries);bs.push(b.pbbSnapshot);
        }
      }
      assert.equal(new Set(bs).size,1,'exact payload should be invariant');
      const path=`cases[registered=${m}].schemes.${key}.samples[].suspend.`;
      const timing=row('c',scheme,m,'first_eligible_redemption_ms',ts,'s',source,path+'first_eligible_redemption.since_transition_start_ms');
      const amount=row('d',scheme,m,'update_payload',bs.map(b=>b/1024),'KiB',source,path+'update.bytes.'+
        (scheme==='gvrf'?'(issuer_context + reissue_requests + reissue_replies)':'pbbSnapshot'),'exact serialized size, identical in every run');
      rows.push(timing,amount);times[scheme][m]=timing.value;bytes[scheme][m]=bs[0];
    }
  }
  return {rows,times,bytes,reissueShare:100*sum(reissue)/sum(complete),ratios};
}
export function demand(report,runs=5) {
  real(report);
  assert.equal(report.completed,true);
  const cfg=report.config;assert.equal(cfg.runs,runs);assert.equal(cfg.registered,1600);assert.equal(cfg.eligible,1599);assert.equal(cfg.client_workers,8);
  assert.equal(report.trials.length,loads.length*schemes.length*runs);
  const data={};
  for (const n of loads) {
    const first={},p95={};
    for (const scheme of schemes) {
      const key=scheme==='gvrf'?'gvrf_on_demand':scheme;
      const trials=report.trials.filter(t=>t.active_users===n && t.scheme===key);
      group(trials,'run',Array.from({length:runs},(_,i)=>i+1));
      const perRunFirst=[],perRunP95=[];
      for (const trial of trials) {
        checks(trial.checks,['all_active_requests_accepted','old_tokens_rejected_at_all_verifiers','suspended_alice_cannot_acquire','restored_alice_first_request_accepted','historical_spent_tag_rejected_after_restoration']);
        const obs=trial.observations, latency=trial.arrival_latency_ms;
        assert.equal(obs.length,n);assert.equal(new Set(obs.map(o=>o.user_index)).size,n);
        measured(latency.samples,n,'arrival latencies');
        const raw=obs.map((o,i)=>{
          assert.equal(o.accepted,true);assert.equal(o.arrival_ms,0);
          near(o.completion_ms-o.arrival_ms,o.arrival_latency_ms,'elapsed');near(o.arrival_latency_ms,latency.samples[i],'individual latency');
          return o.arrival_latency_ms;
        });
        const s=stats(raw);near(s.min,trial.first_success_since_command_ms,'first success');near(s.p95,latency.p95,'nearest-rank P95');
        perRunFirst.push(s.min);perRunP95.push(s.p95);
      }
      first[scheme]=stats(perRunFirst).median;p95[scheme]=stats(perRunP95).median;
    }
    data[n]={first_ms:first,p95_ms:p95,first_reduction_percent:reduction(first.da2one,first.gvrf),p95_reduction_percent:reduction(p95.da2one,p95.gvrf)};
  }
  return data;
}

export function opening(text,summary,rawHash,records=10,perRecord=100) {
  const lines=text.trimEnd().split('\n'), pairs=records*perRecord;
  assert.equal(lines.length,pairs);assert.equal(summary.completed,true);assert.equal(summary.samples_sha256,rawHash);
  assert.equal(summary.records,records);assert.equal(summary.repetitions_per_record,perRecord);
  for (const field of ['pairs','verified_pairs','fresh_evidence_hashes']) assert.equal(summary[field],pairs,field);
  assert.equal(summary.excluded_warmups_per_record_per_session,1);
  assert(summary.sessions.length>0);
  let warmups=0;
  for (const session of summary.sessions) {
    assert.equal(session.excluded_warmups,records);warmups+=session.excluded_warmups;
  }
  const timings={open:[],verify_open:[]}, proofs=new Set(), per=Array.from({length:records},()=>[]);
  for (const [i,line] of lines.entries()) {
    const r=JSON.parse(line);assert.equal(r.sequence,i+1);assert.equal(r.record_index,i%records+1);
    assert.equal(r.within_record,Math.floor(i/records)+1);assert.equal(r.verified,true);
    for (const field of ['record_sha256','client_sha256','evidence_sha256']) assert.match(r[field],/^[a-f0-9]{64}$/);
    assert(!proofs.has(r.evidence_sha256));proofs.add(r.evidence_sha256);
    assert.equal(r.evidence_bytes,58344);assert.equal(r.proof_bytes,58196);
    for (const key of Object.keys(timings)) {
      const stage=r[key];assert(Object.values(stage).every(ms=>Number.isFinite(ms) && ms>0),'opening wire stages');
      const components=Object.entries(stage).filter(([k])=>k!=='total');
      assert.equal(components.length,3);
      // Wall-clock phase timers include the three inner measurements and timer overhead.
      assert(stage.total+1e-5>=sum(components.map(([,ms])=>ms)),'opening stage total');
      timings[key].push(stage.total);
    }
    per[r.record_index-1].push(r);
  }
  assert.deepEqual(summary.proof_bytes,[58196]);assert.deepEqual(summary.evidence_bytes,[58344]);
  assert.equal(summary.per_record.length,records);
  const keys=new Set(),ids=new Set();
  function verifyTiming(xs,target) {
    const s=stats(xs);
    for (const [key,source] of Object.entries({count:'samples',mean:'mean_ms',median:'median_ms',sd_population:'population_sd_ms',min:'min_ms',max:'max_ms'})) {
      near(s[key],target[source],source);
    }
  }
  for (const [index,groupRows] of per.entries()) {
    assert.equal(groupRows.length,perRecord);
    const entry=summary.per_record[index];
    assert.equal(entry.record_index,index+1);
    for (const r of groupRows) {
      assert.equal(r.record_sha256,entry.record_sha256);assert.equal(r.client_sha256,entry.client_sha256);
    }
    ids.add(entry.record_sha256); keys.add(entry.client_sha256);
    for (const op of Object.keys(timings)) verifyTiming(groupRows.map(r=>r[op].total),entry[op].total);
  }
  assert.equal(keys.size,records);assert.equal(ids.size,records);
  for (const op of Object.keys(timings)) verifyTiming(timings[op],summary.overall[op].total);
  return {open_seconds:stats(timings.open.map(x=>x/1000)),verify_seconds:stats(timings.verify_open.map(x=>x/1000)),
    records,per_record:perRecord,pairs,warmups,sessions:summary.sessions.length,proof_bytes:58196,evidence_bytes:58344,
    dispersion:'Population SD over all measured pairs; equal number of pairs per record.'};
}

function switches(series,grid) {
  const result={};
  for (const other of ['epoch_signature','gvrf']) {
    let prev;const changes=[];
    for (const [i,n] of grid.entries()) {
      const fast=series.da2one[n]<series[other][n]?'da2one':series.da2one[n]===series[other][n]?'equal':other;
      if (i && prev!==fast) changes.push({between:[grid[i-1],n],faster_at_upper:fast});
      prev=fast;
    }
    result[other]={faster_at_first:series.da2one[grid[0]]<series[other][grid[0]]?'da2one':
      series.da2one[grid[0]]===series[other][grid[0]]?'equal':other,changes};
  }
  return result;
}
function csv(rows) {
  const keys=Object.keys(rows[0]),quote=x=>/[,\n"\r]/.test(String(x))?'"'+String(x).replaceAll('"','""')+'"':String(x);
  return [keys.join(','),...rows.map(record=>keys.map(k=>quote(record[k])).join(','))].join('\n')+'\n';
}
function json(obj) {return JSON.stringify(obj,null,2)+'\n';}

function readSources(root) {
  const registry={}, data={};
  for (const [key,name] of Object.entries(files)) {
    let file=join(root,name);
    if (!existsSync(file)) file+='.gz';
    const storage=readFileSync(file), bytes=file.endsWith('.gz')?gunzipSync(storage):storage;
    registry[key]={path:name,sha256:sha(bytes),bytes:bytes.length,span:null};
    data[key]=key==='opening'?bytes.toString('utf8'):JSON.parse(bytes);
  }
  return {registry,data};
}
function pressureCohorts(report) {
  const groups={};
  for (const session of [1,2]) {
    const trials=report.trials.filter(t=>t.session===session);
    const runs=session===1?3:2;
    assert.equal(trials.length,9*runs);
    const asSession={...report,config:{...report.config,runs},trials:trials.map(t=>({...t,run:t.session_run}))};
    groups[session===1?'archived_three':'additional_two']=demand(asSession,runs);
  }
  return groups;
}
export function aggregate(root,destination) {
  const {registry,data}=readSources(root);
  const standard=ordinary(data.ordinary,files.ordinary), cold=client(data.client,files.client);
  const susp=eager(data.eager,files.eager), pressure=demand(data.demand);
  const opened=opening(data.opening,data.openingSummary,registry.opening.sha256);
  assert.equal(data.eager.completed,true);assert.equal(data.eager.config.policy_tags,24);
  assert.equal(data.eager.config.verifier_contexts,2);assert.equal(data.eager.config.roster_block_rounds,3);
  assert.deepEqual(data.demand.provenance.sources.map(s=>s.runs_per_cell),[3,2]);
  for (const m of populations) {
    const target=m===1600?20:10;assert.equal(data.eager.config.runs_per_scheme_by_population[m],target);
    for (const cell of Object.values(data.eager.cases.find(c=>c.registered===m).schemes)) {
      const src=cell.sample_sources;
      assert.deepEqual(src.map(s=>s.round),Array.from({length:target},(_,i)=>i+1));
      assert.equal(new Set(src.map(s=>s.file+'#'+s.row)).size,target);
    }
  }
  const combined=[...standard.rows,...susp.rows,...cold.rows].sort((a,b)=>a.panel.localeCompare(b.panel)||
    schemes.indexOf(a.scheme)-schemes.indexOf(b.scheme)||a.x-b.x);
  assert.equal(combined.length,66);
  assert.equal(new Set(combined.map(r=>[r.panel,r.scheme,r.x].join('/'))).size,66);
  const costs=standard.table.schemes;
  standard.table.source_sha256=registry.ordinary.sha256;
  const reductions={
    suspension_vs_epoch_at_1600:reduction(susp.times.da2one[1600],susp.times.epoch_signature[1600]),
    suspension_vs_gvrf_at_1600:reduction(susp.times.da2one[1600],susp.times.gvrf[1600]),
    update_vs_epoch_at_1600:reduction(susp.bytes.da2one[1600],susp.bytes.epoch_signature[1600]),
    update_vs_gvrf_at_1600:reduction(susp.bytes.da2one[1600],susp.bytes.gvrf[1600]),
    amortized_vs_epoch_at_100:reduction(cold.costs.da2one[100],cold.costs.epoch_signature[100]),
    verifier_overhead_vs_gvrf:-reduction(costs.da2one.operations.verify_crypto.mean_ms,costs.gvrf.operations.verify_crypto.mean_ms),
  };
  const values={generation_seconds:standard.generation, control_seconds:susp.times, update_bytes:susp.bytes,client_ms:cold.costs,
    reduction_percent:reductions,on_demand:pressure,on_demand_cohorts:pressureCohorts(data.demand),gvrf_reissue_share_percent:susp.reissueShare,
    gvrf_reissue_share_definition:'Ratio of sums at M=1600: suspend.update.timing_ms.reissue divided by first_eligible_redemption.since_transition_start_ms, across all runs.',
    gvrf_reissue_percent_by_run:susp.ratios,opening:opened,
    crossover:{suspension_seconds:switches(susp.times,populations),update_bytes:switches(susp.bytes,populations),
      client_plotted_counts:switches(cold.costs,counts),client_all_observed_prefixes:switches(cold.all,Array.from({length:100},(_,i)=>i+1))},
    methods:{ordinary_measured_per_phase:1000,ordinary_warmups_per_phase:5,batch_measured_per_cell:30,batch_warmup_per_cell:1,
      eager_measured_per_cell:data.eager.config.runs_per_scheme_by_population,on_demand_measured_per_cell:5,
      client_epochs_per_scheme:10,client_tags_per_epoch:100,opening_measured_pairs:opened.pairs,opening_excluded_warmups:opened.warmups}};
  registry.ordinary.span={operations:'1000 measured observations per operation and scheme, excluding 5 warmups',
    batches:'Measured rounds 1–30 per count/scheme; round 0 excluded',start:data.ordinary.environment.timestamp_utc??null,finish:data.ordinary.finished_utc,
    inputs:'Single-tag policy for ordinary costs; generation batches use per-run policies with distinct tags.'};
  registry.client.span={epochs:'1–10 per scheme; each nested prefix uses the same epoch’s first N of 100 accepted requests',
    warmup:'Five requests in a separate excluded epoch',finish:data.client.environment.timestamp_utc??null};
  registry.eager.span={sampling:'All fresh measurements; 10 rounds for M=50–800, 20 for M=1600',origin:'Control operation',
    end:'First eligible redemption after suspension',provenance:data.eager.provenance};
  registry.demand.span={sampling:'Median of five per-run first acceptances or within-run nearest-rank p95 values',
    origin:'All arrivals at suspension command',end:'Acceptance at verifier',provenance:data.demand.provenance};
  registry.opening.span={sampling:'1,000 pairs in round-robin order on 10 accepted records, fresh evidence each pair',
    origin:'Wire record passed to Open or VerOpen',end:'Produced serialized evidence or verified opening',
    first_session:data.openingSummary.sessions[0].start,finish:data.openingSummary.finished};
  registry.openingSummary.span={sampling:'Full measured set and per-record population summaries',sessions:data.openingSummary.sessions,
    driver_source_sha256:data.openingSummary.runner_sha256};
  const outputs={'evaluation-performance-data.csv':csv(combined),'token-cost-table-data.json':json(standard.table),'paper-values.json':json(values)};
  const manifest={sources:registry,outputs:Object.fromEntries(Object.entries(outputs).map(([k,v])=>[k,sha(v)])),
    aggregate_script_sha256:sha(readFileSync(self)),sha256_definition:'Digests of exact, decompressed source bytes and UTF-8 outputs',
    panels:{b:'(a) generation, seconds',c:'(b) suspension, seconds',d:'(c) update size, binary KiB',f:'(d) client time, ms/redemption'}};
  mkdirSync(destination,{recursive:true});
  for (const [name,contents] of Object.entries({...outputs,'sources.json':json(manifest)})) writeFileSync(join(destination,name),contents);
  return values;
}
if (process.argv[1] && resolve(process.argv[1])===self) {
  const root=resolve(process.argv[2]??dirname(self)),out=resolve(process.argv[3]??join(root,'aggregate'));
  if (process.argv.length>4) throw Error('Usage: node aggregate-paper.mjs [raw-directory] [output-directory]');
  aggregate(root,out);console.log('Verified 66 figure rows, both table columns and all paper metrics in '+out);
}
