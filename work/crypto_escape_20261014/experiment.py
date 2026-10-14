"""One prospective attempt. prepare builds and tests mocks only; execute needs double gate."""
from pathlib import Path
import hashlib,json,re,subprocess,sys,time
if sys.flags.optimize:raise RuntimeError('Assertions must remain enabled')
ROOT=Path(__file__).resolve().parents[2];HERE=Path(__file__).resolve().parent
TRUTH=HERE/'sealed_truth';AUD=HERE/'audit';REVIEW=HERE/'review'
PLANT_SEEDS=[2026101401,2026101402,2026101403,2026101404]
START_SEEDS=list(range(941014001,941014041))
DISK=536870912;RESERVE=1048576;TOTAL=1465232

def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def load(p):return json.loads(Path(p).read_text())
def save(p,d):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name(p.name+'.tmp');tmp.write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n');tmp.replace(p)
def rel(p):return str(Path(p).relative_to(ROOT))
def inverse(k):return [k.index(i) for i in range(len(k))]
def enc(t,k):return ''.join(t[c::len(k)] for c in k)
def normalize(p):return ''.join(c.lower() for c in Path(p).read_text() if c.isascii() and c.isalpha())
def verify_map(m):
 for p,h in m.items():assert sha(ROOT/p)==h,p
def resources():
 names=['experiment.py','escape.cpp','escape','generate.cpp','generate','exact_scorer.h','moves.json','numeric_reference.py','audit_records.py','evaluate_external.py','PLAN.txt','ATTRIBUTION.txt','LICENSE-CrypTool-2.txt','reservation.json','build_receipts.json','controls_receipt.json','protected_before.json','preparation_validation.json','controls_stdout.jsonl','controls_trace.log','preflight_attempts.json','preflight_reads.log','review/independent_records.py','finalize_preparation.py']
 p=[HERE/n for n in names]+[ROOT/'work/phase4_crypto/source_moves.h',ROOT/'work/phase3_crypto/ict_search.h',ROOT/'work/crypto/double_search.cpp']
 p += [ROOT/f'work/phase5_language/{l}/{n}' for l in ('de_fold','fr_fold') for n in ('model.bin','holdout.txt','provenance.json')]
 return {rel(x):sha(x) for x in p}
def protected():
 # Selected old plans, sources, evaluation receipts and the phase18 report.
 # Large trajectories, public copies, correspondence and global state are not snapshotted.
 paths=[ROOT/'outputs/Sentinel_BLUME_fase18_2026-10-03.txt']
 names=('plan.json','sealed_design.json','evaluation.json','manifest.json','experiment.py','trajectory.cpp','generate.cpp','exact_scorer.h','audit_records.py','evaluate_external.py')
 for directory in (ROOT/'work').glob('phase*_crypto'):
  paths.extend(directory/n for n in names if (directory/n).is_file())
 paths.extend(ROOT/'work/phase18_root'/n for n in ('segment_reservation.json','seed_reservation.json','frozen_science.json'))
 return {rel(p):sha(p) for p in paths}
def prepare():
 assert not(HERE/'reservation.json').exists(),'Reservation already frozen; no replacement'
 inherited=load(ROOT/'work/phase18_root/segment_reservation.json');reserved={};windows=[]
 def merge(intervals):
  out=[]
  for a,b in sorted(intervals):
   if out and a<=out[-1][1]:out[-1][1]=max(out[-1][1],b)
   else:out.append([a,b])
  return out
 for lang in ('de_fold','fr_fold'):
  prior=inherited['reservations'][lang];h=prior['holdout'];assert sha(ROOT/h['holdout_path'])==h['holdout_sha256']
  excluded=merge(prior['prior_excluded_union']+[w['interval_half_open'] for w in prior['reserved_windows']]);original=[x[:] for x in excluded];chosen=[]
  for rank in (1,2):
   pos=0
   for a,b in excluded:
    if pos+775<=a:break
    if pos<b:pos=b
   assert pos+775<=h['normalized_length'];chosen.append([pos,pos+775]);excluded=merge(excluded+[[pos,pos+775]]);windows.append(dict(language_model=lang,start=pos,end=pos+775))
  reserved[lang]=dict(holdout=h,prior_excluded_union=original,reserved_windows=chosen)
 wanted=set(PLANT_SEEDS+START_SEEDS);wanted_strings={str(x) for x in wanted};hits=[];scanned=[]
 def walk(v,p,field=''):
  if isinstance(v,dict):
   for k,x in v.items():walk(x,p,field+'.'+k)
  elif isinstance(v,list):
   for i,x in enumerate(v):walk(x,p,field+f'[{i}]')
  elif 'seed' in field.lower() and str(v) in wanted_strings:hits.append(dict(path=p,field=field,value=v))
 for p in (ROOT/'work').rglob('*'):
  if not p.is_file() or HERE in p.parents or '__pycache__' in p.parts:continue
  top=p.relative_to(ROOT/'work').parts[0]
  if not(top.startswith('phase') or top.startswith('crypto')):continue
  with (HERE/'preflight_reads.log').open('a') as ledger:ledger.write(f'{rel(p)} bytes={p.stat().st_size}\n');ledger.flush()
  if p.suffix in ('.json','.jsonl'):
   try:
    if p.suffix=='.json':walk(load(p),rel(p))
    else:
     for line in p.read_text().splitlines():walk(json.loads(line),rel(p))
    scanned.append(dict(path=rel(p),sha256=sha(p)))
   except (ValueError,UnicodeError):continue
  if p.suffix in ('.py','.cpp','.h'):
   body=p.read_text(errors='replace')
   for seed in wanted:
    if re.search(r'(?<!\d)'+str(seed)+r'(?!\d)',body):hits.append(dict(path=rel(p),source_literal=seed))
  for seed in wanted:
   if re.search(r'(?<!\d)'+str(seed)+r'(?!\d)',p.name):hits.append(dict(path=rel(p),filename_seed=seed))
 assert not hits,hits
 cases=[dict(input_id=f'case{i+1:02d}',case_id=f'{w["language_model"]}_20x25_{seed}',plant_seed=seed,window=w,start_seeds=START_SEEDS[10*i:10*i+10]) for i,(w,seed) in enumerate(zip(windows,PLANT_SEEDS))]
 save(HERE/'reservation.json',dict(status='reserved_before_truth',cases=cases,segments=reserved,algorithm='First-fit775 over merged prior exclusions including completed phase18, fixed DE/DE/FR/FR order; content/scores/keys/RNG unused',inherited_reservation_sha256=sha(ROOT/'work/phase18_root/segment_reservation.json'),seed_scan_scope='Prior scientific work/phase* and work/crypto* parseable JSON/JSONL seed fields, source literals, filenames; own directory and unrelated correspondence/history excluded; uses outside scientific artifacts undocumented. Numerators not seed evidence',prior_seed_hits=hits,scanned_metadata=scanned,new_IDP=0,new_RNG=0,new_truth=0))
 save(HERE/'protected_before.json',dict(files=protected(),new_IDP=0,new_RNG=0))
 builds=[]
 for source,binary in [('escape.cpp','escape'),('generate.cpp','generate')]:
  attempt=dict(source=source,binary=binary,status='started',source_sha256=sha(HERE/source),new_IDP=0,new_RNG=0);builds.append(attempt);save(HERE/'build_receipts.json',builds)
  cmd=['/usr/bin/clang++','-std=c++17','-O3',str(HERE/source),'-o',str(HERE/binary)];t=time.monotonic();r=subprocess.run(cmd,capture_output=True,text=True,timeout=45);attempt.update(command=cmd,returncode=r.returncode,seconds=time.monotonic()-t,stdout=r.stdout,stderr=r.stderr,status='completed' if r.returncode==0 else 'failed');save(HERE/'build_receipts.json',builds);assert r.returncode==0,attempt
  attempt['binary_sha256']=sha(HERE/binary);save(HERE/'build_receipts.json',builds)
 assert not(HERE/'controls_receipt.json').exists();save(HERE/'controls_receipt.json',dict(status='started',attempts=1,mock_cap=200,new_IDP=0,new_RNG=0))
 t=time.monotonic();r=subprocess.run([str(HERE/'escape'),'mechanical-controls'],capture_output=True,text=True,timeout=30);(HERE/'controls_stdout.jsonl').write_text(r.stdout);(HERE/'controls_trace.log').write_text(r.stderr)
 mocks=[int(x.split()[1]) for x in r.stderr.splitlines() if x.startswith('@mock_calls ')];actual=mocks[-1] if mocks else 0;real=[x for x in r.stderr.splitlines() if x.startswith('@calls ')];row=json.loads(r.stdout.strip()) if r.stdout.strip() else {};rec=dict(status='passed' if r.returncode==0 and row.get('status')=='passed' and not real else 'failed',attempts=1,returncode=r.returncode,seconds=time.monotonic()-t,mock_callback_calls=actual,mock_cap=200,new_IDP=0 if not real else 'uncertain',new_RNG=0,truth_generated=False,fixture_record=row,stdout_sha256=sha(HERE/'controls_stdout.jsonl'),trace_sha256=sha(HERE/'controls_trace.log'),source_sha256=sha(HERE/'escape.cpp'),binary_sha256=sha(HERE/'escape'));save(HERE/'controls_receipt.json',rec);assert rec['status']=='passed' and mocks==list(range(1,actual+1)) and actual<=200
 plan=dict(status='prepared_requires_root_and_independent_approval',question='At equal assigned objective-call ceilings, does R reallocating remaining budget to independent starts after local convergence improve exact K2 archive recovery compared with convergent B on four new reserved synthetic cases?',cases=cases,geometry=dict(w1=20,w2=25,lengths=[615,160],convention=0),main_limits=dict(max_calls=166500,max_sweeps=10,soft_seconds=30,hard_seconds=40),positive_limits=dict(max_calls=16650,max_sweeps=1,soft_seconds=30,hard_seconds=40),main_profiles=8,positive_profiles=8,run_order=['case01_B','case01_R','case02_R','case02_B','case03_B','case03_R','case04_R','case04_B','case01_positive_B','case01_positive_R','case02_positive_R','case02_positive_B','case03_positive_B','case03_positive_R','case04_positive_R','case04_positive_B'],main_IDP_ceiling=1332000,positive_IDP_ceiling=133200,reference_IDP_ceiling=32,total_IDP_ceiling=TOTAL,mock_callback_ceiling=200,mechanical_receipt=rec,RNG_invocation_ceiling=44,RNG_engine_call_ceiling_per_invocation=10000,global_seconds=600,disk_bytes=DISK,disk_receipt_reserve_bytes=RESERVE,numeric_samples='initial and last scored candidate per16 profiles, duplicates charged,32maximum',policies='B stops on full-sweep no acceptable EPS improvement. R takes next pre-generated independent pool start on full convergence only when another sweep remains; ten sweeps global across starts. No repeat sweep at unchanged optimum, no padding. Same166500 ceiling per main arm; actual expenditures need not equal.',pool='All40 reserved starts generated before any search, fixed seeds, std::shuffle identity25 mt19937_64; first pool member shared by paired B/R; B reads only that member. Unused members retained and counted. No selection by scores/target/distances.',archive='Global per-profile distinct top5, descending exact numerator then lexicographic key; all scored candidates and starts offered; duplicates charged. First source-order best tied movement. No partial admission.',primary_metric='Exact inverse planted K2 in final top5 per arm; paired descriptive wins/losses/ties across4cases. No inferential language rates.',secondary_metrics=['ever scored, first target call, final-current equality','best archive numerator and true-key top5 at16650*j checkpoints j1..10','B output carried forward only after a normal deterministic stop, explicitly marked and with0newIDP','unique visited, starts used, restarts, complete/partial sweeps, convergence, calls, times','initial/minimum visited Hamming externally after audit only, not graph distance'],positives='Eight privileged H2 profiles: paired B/R per case, same inverse K2 swap0/1. R pool appends9 reserved random starts, but both controls have one-sweep16650 caps, so they validate matching first-episode policy/pool/archive and not R restart transitions; independent mocks test transitions. Separate denominator, after all main, no outcome gating.',criteria='No tuning/retry/substitution/extension. Useful recovery signal requires at least one case with R top5 success and paired B failure, no B-only success, all technical audits and8/8 privileged positives. Otherwise recovery gain not demonstrated; score/coverage differences descriptive only. Even signal is exploratory, not general superiority.',stops='Call limit,10global sweeps,soft30s/hard40s,600s monotonic/wall deadline from before first truth generation,512MiB whole new directory including failures/receipts. First technical failure stops whole attempt with conservative call bounds; no retry/reset. No target/success stopping.',evaluation='One external truth comparison only after root and independent saved-record replay plus32maximum numerical references and a matching target gate. No new solvers/RNG in evaluation. Scientific generation/search/reference/evaluation obey original600s deadline; zero-IDP closing audit may report saved records afterward without reopening scoring.',scope='Four distinct new keypair seeds/segments disjoint from documented prior plant offsets, old already analyzed literary holdouts/models. Adjacent segments per DE work and separated FR segments are not IID new corpora. Known geometry/convention/model, K2 only. R leaves local search via independent start; it does not establish a path out of the same basin, acceptance of worsening moves, K1 recovery or historical BLUME decipherment.',resources=resources())
 save(HERE/'plan.json',plan);verify_map(load(HERE/'protected_before.json')['files']);print(json.dumps(dict(status='prepared',plan_sha256=sha(HERE/'plan.json'),cases=cases,new_IDP=0,new_RNG=0,new_truth=0,mocks=actual)))
def data_bytes():return sum(p.stat().st_size for p in HERE.rglob('*') if p.is_file())
def guard(m):
 if time.time()>=m['deadline_unix'] or time.monotonic()>=m['deadline_monotonic']:raise RuntimeError('global600s deadline')
 if data_bytes()>DISK-RESERVE:raise RuntimeError('disk ceiling with receipt reserve')
def child(cmd,out,err,m,hard,cwd=None):
 guard(m);out=Path(out);err=Path(err);out.parent.mkdir(parents=True,exist_ok=True);t=time.monotonic();reason=None
 with out.open('wb') as f,err.open('wb') as e:
  p=subprocess.Popen(cmd,stdout=f,stderr=e,cwd=cwd)
  while p.poll() is None:
   if time.monotonic()-t>=hard:reason='hard_seconds'
   elif time.time()>=m['deadline_unix'] or time.monotonic()>=m['deadline_monotonic']:reason='global600s'
   elif data_bytes()>DISK-RESERVE:reason='disk_ceiling'
   if reason:p.kill();break
   time.sleep(.05)
  rc=p.wait()
 if reason is None:
  try:guard(m)
  except RuntimeError as e:reason=str(e)
 if time.monotonic()-t>=hard and reason is None:reason='hard_seconds_after_exit'
 return dict(command=cmd,cwd=cwd,returncode=rc,guard_stop=reason,seconds=time.monotonic()-t,stdout_sha256=sha(out),stderr_sha256=sha(err),disk_observed_bytes=data_bytes())
def markers(p,cap,complete):
 count=0;bad=[]
 with Path(p).open() as f:
  for line in f:
   if line.startswith('@calls '):
    if line==f'@calls 0 {count+1}\n' and not bad:count+=1
    else:bad.append(line)
   elif line.startswith('@'):bad.append(line)
 known=complete and not bad
 return dict(complete_marker_prefix=count,backend_marker_calls=count if known else None,exact_calls_started_lower=count,exact_calls_started_upper=count if known else cap,cost_uncertain=not known,marker_fragments=bad)
def rng_markers(path,complete):
 streams=0;calls=0;issues=[]
 for line in Path(path).read_text().splitlines():
  if line=='@rng_stream 1' and not streams and not calls and not issues:streams=1
  elif line.startswith('@rng_calls '):
   if streams==1 and line==f'@rng_calls {calls+1}' and not issues:calls+=1
   else:issues.append(line)
  elif line.startswith('@'):issues.append(line)
 known=complete and streams==1 and not issues
 assert calls<=10000
 return dict(rng_invocations_started=1,rng_streams_started_lower=streams,rng_streams_started_upper=streams if known else 1,rng_engine_calls_started_lower=calls,rng_engine_calls_started_upper=calls if known else 10000,rng_cost_uncertain=not known,rng_marker_fragments=issues)
def make_profile(case,category,policy,pool,limits):
 pid=case['input_id']+('_positive' if category!='main' else '')+'_'+policy;p=HERE/'inputs'/f'{pid}.pool.txt';p.parent.mkdir(exist_ok=True);p.write_text(''.join(' '.join(map(str,k))+'\n' for k in pool));base=HERE/'trajectories'/pid
 return dict(profile_id=pid,case_id=case['case_id'],category=category,privileged=category!='main',policy=policy,model_path=f'work/phase5_language/{case["window"]["language_model"]}/model.bin',pool_path=rel(p),pool_sha256=sha(p),csv_path=rel(base.with_suffix('.csv')),summary_path=rel(base.with_suffix('.json')),calls_path=rel(base.with_suffix('.calls.log')),stdout_path=rel(base.with_suffix('.stdout.txt')),**limits)
def execute():
 assert not(HERE/'manifest.json').exists(),'One scientific attempt only';plan=load(HERE/'plan.json');gate=load(AUD/'execution_gate.json');assert gate['root_approved'] and gate['independent_approved'] and gate['plan_sha256']==sha(HERE/'plan.json') and gate['resources']==plan['resources'];verify_map(plan['resources']);verify_map(load(HERE/'protected_before.json')['files'])
 m=dict(status='started',plan_sha256=sha(HERE/'plan.json'),started_unix=time.time(),started_monotonic=time.monotonic(),generation_attempts=[],profiles=[],cases=[],runs=[],reference_calls_started=0,truth_evaluated=False);m['deadline_unix']=m['started_unix']+600;m['deadline_monotonic']=m['started_monotonic']+600;save(HERE/'manifest.json',m)
 try:
  truths=[];profiles=[]
  for case in plan['cases']:
   guard(m);cid=case['case_id'];out=TRUTH/'generation'/f'{cid}_plant.json';err=out.with_suffix('.stderr.txt');a=dict(case_id=cid,mode='plant',seed=case['plant_seed'],status='started');m['generation_attempts'].append(a);save(HERE/'manifest.json',m);a.update(child([str(HERE/'generate'),'plant',str(case['plant_seed'])],out,err,m,5));a.update(rng_markers(err,a['returncode']==0 and not a['guard_stop']));a['status']='completed' if a['returncode']==0 and not a['guard_stop'] and not a['rng_cost_uncertain'] else 'failed';save(HERE/'manifest.json',m);assert a['status']=='completed'
   t=load(out);a['rng_streams_started']=t['streams_started'];a['rng_engine_calls_started']=t['engine_calls_started'];assert a['rng_streams_started']==a['rng_streams_started_lower']==a['rng_streams_started_upper']==1 and a['rng_engine_calls_started']==a['rng_engine_calls_started_lower']==a['rng_engine_calls_started_upper'];save(HERE/'manifest.json',m);k1,k2=t['k1'],t['k2'];assert sorted(k1)==list(range(20)) and sorted(k2)==list(range(25));lang=case['window']['language_model'];body=normalize(ROOT/f'work/phase5_language/{lang}/holdout.txt');pos=case['window']['start'];plain=[body[pos:pos+615],body[pos+615:pos+775]];assert list(map(len,plain))==[615,160];cts=[]
   for j,text in enumerate(plain,1):
    p=HERE/'inputs'/f'{case["input_id"]}_T{j}.txt';p.parent.mkdir(exist_ok=True);p.write_text(enc(enc(text,k1),k2)+'\n');cts.append(dict(path=rel(p),sha256=sha(p)))
   truth=dict(case_id=cid,true_k1=k1,true_k2=k2,plaintext_sha256=[hashlib.sha256(x.encode()).hexdigest() for x in plain]);truths.append(truth);c=dict(case,ciphertext_files=cts);m['cases'].append(c);pool=[]
   for i,seed in enumerate(case['start_seeds']):
    out=HERE/'generation'/f'{case["input_id"]}_start{i:02d}.json';err=out.with_suffix('.stderr.txt');a=dict(case_id=cid,mode='start',seed=seed,status='started');m['generation_attempts'].append(a);save(HERE/'manifest.json',m);a.update(child([str(HERE/'generate'),'start',str(seed)],out,err,m,5));a.update(rng_markers(err,a['returncode']==0 and not a['guard_stop']));a['status']='completed' if a['returncode']==0 and not a['guard_stop'] and not a['rng_cost_uncertain'] else 'failed';save(HERE/'manifest.json',m);assert a['status']=='completed';g=load(out);a['rng_streams_started']=g['streams_started'];a['rng_engine_calls_started']=g['engine_calls_started'];assert a['rng_streams_started']==a['rng_streams_started_lower']==a['rng_streams_started_upper']==1 and a['rng_engine_calls_started']==a['rng_engine_calls_started_lower']==a['rng_engine_calls_started_upper'];save(HERE/'manifest.json',m);k=g['numeric'];assert sorted(k)==list(range(25));pool.append(k)
   profiles += [make_profile(c,'main','B',pool[:1],plan['main_limits']),make_profile(c,'main','R',pool,plan['main_limits'])]
  assert len({(tuple(t['true_k1']),tuple(t['true_k2'])) for t in truths})==4,'collision closes, no redraw';assert len({tuple(t['plaintext_sha256']) for t in truths})==4
  for c,t in zip(m['cases'],truths):
   k=inverse(t['true_k2']);k[0],k[1]=k[1],k[0];profiles.append(make_profile(c,'positive_control','B',[k],plan['positive_limits']));pool=[load(HERE/'generation'/f'{c["input_id"]}_start{i:02d}.json')['numeric'] for i in range(1,10)];profiles.append(make_profile(c,'positive_control','R',[k]+pool,plan['positive_limits']))
  lookup={p['profile_id']:p for p in profiles};m['profiles']=[lookup[x] for x in plan['run_order']];TRUTH.mkdir(exist_ok=True);p=TRUTH/'truth.jsonl';p.write_text(''.join(json.dumps(t)+'\n' for t in truths));m.update(status='sealed_inputs',truth_path=rel(p),truth_sha256=sha(p));save(HERE/'manifest.json',m)
  for profile in m['profiles']:
   guard(m);case=next(c for c in m['cases'] if c['case_id']==profile['case_id']);csv=ROOT/profile['csv_path'];csv.parent.mkdir(exist_ok=True);workspace=HERE/'solver_workspace';workspace.mkdir(exist_ok=True)
   cmd=[str(HERE/'escape'),str(ROOT/profile['model_path']),*[str(ROOT/x['path']) for x in case['ciphertext_files']],str(ROOT/profile['pool_path']),'20','25',profile['policy'],str(profile['max_calls']),str(profile['max_sweeps']),str(profile['soft_seconds']),str(csv),str(ROOT/profile['summary_path'])]
   run=dict(profile_id=profile['profile_id'],category=profile['category'],status='started');m['runs'].append(run);save(HERE/'manifest.json',m);run.update(child(cmd,ROOT/profile['stdout_path'],ROOT/profile['calls_path'],m,profile['hard_seconds'],str(workspace)));ok=run['returncode']==0 and not run['guard_stop'];run.update(markers(ROOT/profile['calls_path'],profile['max_calls'],ok));run['status']='recorded' if ok and not run['cost_uncertain'] else 'failed';run['calls_sha256']=sha(ROOT/profile['calls_path']);save(HERE/'manifest.json',m);assert run['status']=='recorded'
   s=load(ROOT/profile['summary_path']);assert 0<s['calls']==s['backend_exact_calls']==run['backend_marker_calls']<=profile['max_calls'] and s['backend_legacy_calls']==0;run.update(status='completed',summary=s,csv_sha256=sha(csv),summary_sha256=sha(ROOT/profile['summary_path']),pool_sha256=profile['pool_sha256']);save(HERE/'manifest.json',m)
  verify_map(plan['resources']);verify_map(load(HERE/'protected_before.json')['files']);guard(m);m.update(status='completed',protected_unchanged=True,RNG_engine_calls_started=sum(a['rng_engine_calls_started'] for a in m['generation_attempts']),RNG_streams_started=sum(a['rng_streams_started'] for a in m['generation_attempts']),main_exact_calls=sum(r['backend_marker_calls'] for r in m['runs'] if r['category']=='main'),positive_exact_calls=sum(r['backend_marker_calls'] for r in m['runs'] if r['category']!='main'),ended_unix=time.time(),ended_monotonic=time.monotonic(),disk_observed_bytes=data_bytes());save(HERE/'manifest.json',m)
 except BaseException as e:
  if m['runs'] and m['runs'][-1]['status']!='completed':
   r=m['runs'][-1];p=next(p for p in m['profiles'] if p['profile_id']==r['profile_id']);r.update(status='failed',backend_marker_calls=None,cost_uncertain=True,exact_calls_started_lower=r.get('complete_marker_prefix',0),exact_calls_started_upper=p['max_calls'])
  m.update(RNG_invocations_started=len(m['generation_attempts']),RNG_streams_started_lower=sum(a.get('rng_streams_started_lower',0) for a in m['generation_attempts']),RNG_streams_started_upper=len(m['generation_attempts']),RNG_engine_calls_started_lower=sum(a.get('rng_engine_calls_started_lower',0) for a in m['generation_attempts']),RNG_engine_calls_started_upper=sum(a.get('rng_engine_calls_started_upper',10000) for a in m['generation_attempts']),status='failed_closed_no_retry',error=repr(e),ended_unix=time.time(),ended_monotonic=time.monotonic(),disk_observed_bytes=data_bytes());save(HERE/'manifest.json',m);raise
 print(json.dumps(dict(status=m['status'],main_IDP=m['main_exact_calls'],positive_IDP=m['positive_exact_calls'],RNG_attempts=len(m['generation_attempts']))))
def records():
 assert not(AUD/'records_root.json').exists();m=load(HERE/'manifest.json');assert m['status']=='completed';guard(m);from audit_records import audit_profile
 results=[audit_profile(p,r,ROOT) for p,r in zip(m['profiles'],m['runs'])];guard(m);save(AUD/'records_root.json',dict(status='passed',manifest_sha256=sha(HERE/'manifest.json'),profiles=results,new_IDP=0,new_RNG=0,truth_read=False))
def numeric():
 assert not(AUD/'numeric_receipt.json').exists();m=load(HERE/'manifest.json');assert m['status']=='completed';gate=load(AUD/'records_root.json');independent=load(REVIEW/'records_independent.json');assert gate['status']=='passed' and independent['status']=='passed' and gate['manifest_sha256']==independent['manifest_sha256']==sha(HERE/'manifest.json');verify_map(load(HERE/'plan.json')['resources']);from numeric_reference import load_table,score
 rec=dict(status='started',manifest_sha256=sha(HERE/'manifest.json'),exact_calls_started=0,results=[]);save(AUD/'numeric_receipt.json',rec)
 try:
  for profile,audit in zip(m['profiles'],gate['profiles']):
   assert profile['profile_id']==audit['profile_id'];c=next(c for c in m['cases'] if c['case_id']==profile['case_id']);table,scale=load_table(ROOT/profile['model_path']);cts=[[ord(x)-97 for x in (ROOT/t['path']).read_text().strip()] for t in c['ciphertext_files']]
   for sample in audit['numeric_samples']:
    guard(m);rec['exact_calls_started']+=1;assert rec['exact_calls_started']<=32;save(AUD/'numeric_receipt.json',rec);n=score(cts,sample['numeric'],table,scale,lambda:guard(m));assert n==sample['numerator'];rec['results'].append(dict(profile_id=profile['profile_id'],call=sample['call'],numerator=n))
  guard(m);rec.update(status='passed',new_RNG=0,legacy_calls=0,truth_read=False);save(AUD/'numeric_receipt.json',rec)
 except BaseException as e:rec.update(status='failed_closed_no_retry',error=repr(e));save(AUD/'numeric_receipt.json',rec);raise
if __name__=='__main__':{'prepare':prepare,'execute':execute,'records':records,'numeric':numeric}[sys.argv[1]]()
