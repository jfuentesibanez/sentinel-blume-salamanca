"""Replay saved B/R records; never import a scorer, RNG, plaintext or truth."""
import csv,json,hashlib
from pathlib import Path

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def key(s):
 k=tuple(map(int,s.split(':')));assert len(k)==25 and sorted(k)==list(range(25));return k
def audit_profile(profile,run,root):
 for field in ('csv_path','summary_path','pool_path','calls_path'):
  p=(root/profile[field]).resolve();assert p.is_relative_to(root.resolve());assert sha(p)==run.get(field.replace('_path','_sha256'),profile.get(field.replace('_path','_sha256')))
 assert run['profile_id']==profile['profile_id'] and run['category']==profile['category'] and run['status']=='completed' and run['returncode']==0 and run['guard_stop'] is None and run['cost_uncertain'] is False
 reserved=json.loads((root/'work/crypto_escape_20261014/reservation.json').read_text());case=next(c for c in reserved['cases'] if c['case_id']==profile['case_id']);lang=case['window']['language_model'];assert lang in ('de_fold','fr_fold')
 assert profile['model_path']==f'work/phase5_language/{lang}/model.bin' and profile['profile_id'].startswith(case['input_id']+'_')
 here=root/'work/crypto_escape_20261014';expected=[str(here/'escape'),str(root/profile['model_path']),str(here/'inputs'/f'{case["input_id"]}_T1.txt'),str(here/'inputs'/f'{case["input_id"]}_T2.txt'),str(root/profile['pool_path']),'20','25',profile['policy'],str(profile['max_calls']),str(profile['max_sweeps']),str(profile['soft_seconds']),str(root/profile['csv_path']),str(root/profile['summary_path'])]
 assert run['command']==expected and run['cwd']==str(here/'solver_workspace')
 s=json.loads((root/profile['summary_path']).read_text());assert s==run['summary'] and s['mode']=='escape_restart_comparison'
 assert s['policy']==profile['policy'] and s['call_limit']==profile['max_calls'] and s['sweep_limit']==profile['max_sweeps']
 assert (s['w1'],s['w2'],s['lengths'],s['convention'],s['source_moves'])==(20,25,[615,160],0,16649)
 pool=[tuple(map(int,line.split())) for line in (root/profile['pool_path']).read_text().splitlines()];assert len(pool)==s['pool_size'] and list(pool[0])==s['initial_numeric']
 moves=json.loads((root/'work/crypto_escape_20261014/moves.json').read_text())['moves'];assert len(moves)==16649
 marks=(root/profile['calls_path']).read_text().splitlines();assert marks==[f'@calls 0 {i}' for i in range(1,s['calls']+1)]
 assert s['stop_reason'] in ('converged','sweep_limit','call_limit','pool_exhausted','time_limit')
 assert s['calls']>0, 'Zero-row routes are technical failures, no scoring rerun'
 archive={};visited=set();numerators={};samples=[];current=None;value=None;epoch=0;sweep=0;best=None;best_num=None;best_call=0;best_move=0;proposals=0;start_call=0;events=[];accepts=[];restarts=[];rows=0;can_restart=False;last_event=None
 def finish():
  nonlocal current,value,can_restart,last_event
  if not proposals:return
  complete=proposals==16649;improved=complete and (best_num-value)*10**12>s['denominator'];old=value;base=current
  if improved:
   current=best;value=best_num;accepts.append(dict(call=rows,selected_call=best_call,epoch=epoch,sweep=sweep,move_index=best_move,from_numeric=list(base),to_numeric=list(best),from_numerator=old,to_numerator=best_num))
  can_restart=complete and not improved
  last_event=dict(sweep=sweep,epoch=epoch,start_call=start_call,end_call=rows,proposals=proposals,complete=complete,start_numeric=list(base),final_numeric=list(current),start_numerator=old,final_numerator=value,improvement_accepted=improved,selected_call=best_call,selected_move_index=best_move,selected_numerator=best_num,convergence_observed=can_restart,partial_best_admitted=False);events.append(last_event)
 with (root/profile['csv_path']).open() as f:
  reader=csv.DictReader(f);assert reader.fieldnames==['call','phase','epoch','sweep','move_index','move_kind','base_numerator','numerator','base_numeric','candidate_numeric','improves_base','archive_changed']
  for row in reader:
   assert set(row)==set(reader.fieldnames) and None not in row.values()
   assert row['improves_base'] in ('0','1') and row['archive_changed'] in ('0','1')
   phase=row['phase'];new_sweep=int(row['sweep']);new_epoch=int(row['epoch']);k=key(row['candidate_numeric']);base=key(row['base_numeric']);num=int(row['numerator']);bn=int(row['base_numerator']);mi=int(row['move_index']);mk=int(row['move_kind']);improves=bool(int(row['improves_base']));changed=bool(int(row['archive_changed']))
   if phase in ('initial','restart'):
    if phase=='initial':assert rows==0 and new_epoch==0 and new_sweep==0 and k==pool[0]
    else:
     finish();assert last_event['complete'] and sweep<profile['max_sweeps'];assert profile['policy']=='R' and can_restart and new_sweep==sweep and new_epoch==epoch+1 and k==pool[new_epoch]
     restarts.append(dict(call=rows+1,after_sweep=sweep,epoch=new_epoch,from_numeric=list(current),from_numerator=value,to_numeric=list(k),to_numerator=num));epoch=new_epoch
    assert mi==0 and mk==-1 and base==k and bn==num and not improves
    current=k;value=num;proposals=0;can_restart=False
   else:
    assert phase=='proposal' and new_epoch==epoch
    if new_sweep!=sweep:
     finish();assert last_event is None or last_event['complete'], 'Continued after partial sweep';assert new_sweep<=profile['max_sweeps'];assert new_sweep==sweep+1 and not(can_restart and profile['policy']=='B');assert not can_restart or profile['policy']!='R', 'R skipped required restart'
     sweep=new_sweep;start_call=rows;proposals=0;best=current;best_num=value;best_call=0;best_move=0
    assert base==current and bn==value and mi==proposals+1 and 1<=mi<=16649
    mv=moves[mi-1];assert mk==mv['kind'] and k==tuple(base[i] for i in mv['p'])
    assert improves==((num-bn)*10**12>s['denominator']);proposals+=1
    if num>best_num:best=k;best_num=num;best_call=rows+1;best_move=mi
   rows+=1;assert int(row['call'])==rows
   before=dict(archive)
   if k in numerators:assert numerators[k]==num, 'Repeated key score changed after top5 eviction'
   numerators[k]=num
   if k in archive:assert archive[k]==num
   archive[k]=num;archive=dict(sorted(archive.items(),key=lambda x:(-x[1],x[0]))[:5]);assert changed==(before!=archive);visited.add(k)
   sample=dict(call=rows,numeric=list(k),numerator=num)
   if not samples:samples.append(sample)
   last=sample
 finish();assert rows==s['calls']==s['backend_exact_calls']==run['backend_marker_calls'] and rows<=profile['max_calls']
 assert all(type(e[b]) is bool for e in s['sweep_events'] for b in ('complete','improvement_accepted','convergence_observed','partial_best_admitted'))
 assert events==s['sweep_events'] and accepts==s['accept_events'] and restarts==s['restart_events']
 assert s['final_numeric']==list(current) and s['final_numerator']==value and s['restarts']==len(restarts) and s['starts_scored']==len(restarts)+1
 assert s['full_sweeps']==sum(e['complete'] for e in events) and s['partial_sweeps']==sum(not e['complete'] for e in events)
 assert s['convergences']==sum(e['convergence_observed'] for e in events) and s['accepted_changes']==len(accepts) and s['visited_unique']==len(visited)
 assert s['archive']==[dict(rank=i+1,numerator=n,numeric=list(k)) for i,(k,n) in enumerate(archive.items())]
 assert s['backend_legacy_calls']==0 and s['full_sweeps']+s['partial_sweeps']<=profile['max_sweeps']
 if s['stop_reason']=='converged':assert profile['policy']=='B' and last_event['convergence_observed']
 if s['stop_reason']=='sweep_limit':assert sweep==profile['max_sweeps'] and last_event['complete'] and (profile['policy']=='R' or not last_event['convergence_observed'])
 if s['stop_reason']=='pool_exhausted':assert profile['policy']=='R' and epoch+1==len(pool) and sweep<profile['max_sweeps'] and last_event['convergence_observed']
 if s['stop_reason']=='call_limit':assert rows==profile['max_calls']
 samples.append(last)
 return dict(profile_id=profile['profile_id'],status='passed',rows=rows,restarts=len(restarts),numeric_samples=samples,new_IDP=0,truth_read=False)
