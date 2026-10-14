"""Single sealed target comparison, zero scoring/RNG, after double saved-record audit."""
import csv,hashlib,json
from experiment import ROOT,HERE,AUD,REVIEW,TRUTH,sha,load,save,inverse,normalize,enc,verify_map,guard,TOTAL

def main():
 assert not(HERE/'evaluation_attempt.json').exists(),'One evaluation attempt';m=load(HERE/'manifest.json');plan=load(HERE/'plan.json');ms=sha(HERE/'manifest.json');assert m['status']=='completed' and m['protected_unchanged'] and len(m['runs'])==len(m['profiles'])==16
 gates=[load(AUD/'records_root.json'),load(REVIEW/'records_independent.json'),load(AUD/'numeric_receipt.json')];assert all(g['status']=='passed' and g['manifest_sha256']==ms for g in gates)
 gate=load(AUD/'target_gate.json');assert gate['root_approved'] and gate['independent_approved'] and gate['manifest_sha256']==ms and gate['plan_sha256']==sha(HERE/'plan.json')
 assert gate['records_root_sha256']==sha(AUD/'records_root.json') and gate['records_independent_sha256']==sha(REVIEW/'records_independent.json') and gate['numeric_sha256']==sha(AUD/'numeric_receipt.json')
 guard(m);verify_map(plan['resources']);verify_map(load(HERE/'protected_before.json')['files']);assert m['truth_path']==str((TRUTH/'truth.jsonl').relative_to(ROOT)) and sha(ROOT/m['truth_path'])==m['truth_sha256']
 save(HERE/'evaluation_attempt.json',dict(status='started',manifest_sha256=ms,new_IDP=0,new_RNG=0,truth_opened=False))
 try:
  truth={t['case_id']:t for t in map(json.loads,(ROOT/m['truth_path']).read_text().splitlines())};assert len(truth)==4;cases={c['case_id']:c for c in m['cases']};results=[]
  for cid,t in truth.items():
   c=cases[cid];lang=c['window']['language_model'];body=normalize(ROOT/f'work/phase5_language/{lang}/holdout.txt');pos=c['window']['start'];plain=[body[pos:pos+615],body[pos+615:pos+775]];assert t['plaintext_sha256']==[hashlib.sha256(x.encode()).hexdigest() for x in plain]
   for text,item in zip(plain,c['ciphertext_files']):assert sha(ROOT/item['path'])==item['sha256'] and (ROOT/item['path']).read_text().strip()==enc(enc(text,t['true_k1']),t['true_k2'])
  for p,r in zip(m['profiles'],m['runs']):
   guard(m);assert p['profile_id']==r['profile_id'];s=r['summary'];target=tuple(inverse(truth[p['case_id']]['true_k2']));c=cases[p['case_id']];random_pool=[]
   for i,seed in enumerate(c['start_seeds']):
    g=load(HERE/'generation'/f'{c["input_id"]}_start{i:02d}.json');assert g['seed']==seed and g['mode']=='start';random_pool.append(tuple(g['numeric']))
   pool=[tuple(map(int,line.split())) for line in (ROOT/p['pool_path']).read_text().splitlines()]
   if p['category']=='main':expected=random_pool if p['policy']=='R' else random_pool[:1]
   else:
    k=list(target);k[0],k[1]=k[1],k[0];expected=[tuple(k)]+(random_pool[1:] if p['policy']=='R' else [])
   assert pool==expected and sha(ROOT/p['pool_path'])==p['pool_sha256'];assert sha(ROOT/p['csv_path'])==r['csv_sha256'] and sha(ROOT/p['summary_path'])==r['summary_sha256']
   archive={};visited=set();first=None;first_top=None;minimum=25;count=0;checkpoints=[16650*j for j in range(1,11)];curve=[]
   def point(cap,carried):
    rank=next((i+1 for i,k in enumerate(archive) if k==target),None)
    return dict(assigned_call_checkpoint=cap,last_observed_call=count,carried_forward=carried,carry_forward_new_IDP=0,best_numerator=next(iter(archive.values())) if archive else None,target_in_top5=rank is not None,target_rank=rank)
   with (ROOT/p['csv_path']).open() as f:
    for row in csv.DictReader(f):
     count+=1;k=tuple(map(int,row['candidate_numeric'].split(':')));n=int(row['numerator']);visited.add(k);minimum=min(minimum,sum(a!=b for a,b in zip(k,target)))
     if k==target and first is None:first=count
     archive[k]=n;archive=dict(sorted(archive.items(),key=lambda x:(-x[1],x[0]))[:5])
     if target in archive and first_top is None:first_top=count
     if count in checkpoints:curve.append(point(count,False))
   assert count==s['calls'] and len(visited)==s['visited_unique'];rank=next((i+1 for i,k in enumerate(archive) if k==target),None)
   normal_stop=s['stop_reason'] in ('converged','sweep_limit','call_limit','pool_exhausted') and not s['partial_sweeps']
   if p['category']=='main':
    for cap in checkpoints:
     if cap>count:
      curve.append(point(cap,True) if normal_stop else dict(assigned_call_checkpoint=cap,last_observed_call=count,censored=True,carried_forward=False,target_in_top5=None))
    curve.sort(key=lambda x:x['assigned_call_checkpoint'])
   adopts=[e['call'] for e in s['accept_events'] if tuple(e['to_numeric'])==target];starts=[int(row['call']) for row in csv.DictReader((ROOT/p['csv_path']).open()) if row['phase'] in ('initial','restart') and tuple(map(int,row['candidate_numeric'].split(':')))==target]
   result=dict(profile_id=p['profile_id'],case_id=p['case_id'],category=p['category'],privileged=p['privileged'],policy=p['policy'],target_final_top5=rank is not None,final_target_rank=rank,target_ever_scored=first is not None,first_target_call=first,first_target_top5_call=first_top,first_target_adoption=min(adopts+starts) if adopts+starts else None,final_current_is_target=tuple(s['final_numeric'])==target,initial_hamming=sum(a!=b for a,b in zip(pool[0],target)),minimum_scored_hamming=minimum,actual_IDP=count,assigned_IDP_ceiling=p['max_calls'],unused_IDP_ceiling=p['max_calls']-count,unique_visited=len(visited),starts_used=s['starts_scored'],restarts=s['restarts'],full_sweeps=s['full_sweeps'],partial_sweeps=s['partial_sweeps'],convergences=s['convergences'],stop_reason=s['stop_reason'],seconds=s['seconds'],normal_full_stop=normal_stop,curve=curve if p['category']=='main' else [])
   results.append(result)
  main=[r for r in results if r['category']=='main'];positives=[r for r in results if r['category']!='main'];assert len(main)==len(positives)==8;pairs=[]
  for cid in cases:
   b=next(r for r in main if r['case_id']==cid and r['policy']=='B');r=next(r for r in main if r['case_id']==cid and r['policy']=='R');pairs.append(dict(case_id=cid,B_top5=b['target_final_top5'],R_top5=r['target_final_top5'],B_actual_IDP=b['actual_IDP'],R_actual_IDP=r['actual_IDP'],outcome='R_only' if r['target_final_top5'] and not b['target_final_top5'] else 'B_only' if b['target_final_top5'] and not r['target_final_top5'] else 'both' if b['target_final_top5'] else 'neither'))
  total=m['main_exact_calls']+m['positive_exact_calls']+gates[2]['exact_calls_started'];assert total<=TOTAL==plan['total_IDP_ceiling'];positive_success=sum(r['target_final_top5'] and r['final_current_is_target'] for r in positives)
  useful=any(p['outcome']=='R_only' for p in pairs) and not any(p['outcome']=='B_only' for p in pairs) and positive_success==8 and all(r['normal_full_stop'] for r in results)
  guard(m);evaluation=dict(status='evaluated',manifest_sha256=ms,plan_sha256=sha(HERE/'plan.json'),truth_sha256=m['truth_sha256'],profiles=results,pairs=pairs,positive_top5_and_current=positive_success,criterion_recovery_signal=useful,interpretation='Exploratory paired4case synthetic comparison under equal assigned ceilings; actual costs reported separately. Curve carries normal stopped output forward with zero new scores. No general superiority, language rate, same-basin escape, K1 or historical decipherment claim.',costs=dict(main_IDP=m['main_exact_calls'],positive_IDP=m['positive_exact_calls'],reference_IDP=gates[2]['exact_calls_started'],total_IDP=total,RNG_attempts=len(m['generation_attempts']),RNG_streams_started=m['RNG_streams_started'],RNG_engine_calls_started=m['RNG_engine_calls_started'],mock_callbacks=plan['mechanical_receipt']['mock_callback_calls']),new_IDP=0,new_RNG=0)
  save(HERE/'evaluation.json',evaluation);save(HERE/'evaluation_attempt.json',dict(status='completed',manifest_sha256=ms,evaluation_sha256=sha(HERE/'evaluation.json'),new_IDP=0,new_RNG=0,truth_opened=True));print(json.dumps(evaluation['costs']))
 except BaseException as e:save(HERE/'evaluation_attempt.json',dict(status='failed_closed_no_retry',manifest_sha256=ms,error=repr(e),new_IDP=0,new_RNG=0,truth_opened=True));raise
if __name__=='__main__':main()
