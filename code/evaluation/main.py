"""Evaluation workflow: labeled sample benchmark, synthetic contract cases, full-output validation."""
import csv,json,os,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def rows(p):
 with open(p,encoding='utf8',newline='') as f:return list(csv.DictReader(f))
def writecsv(p,header,data):
 with open(p,'w',encoding='utf8',newline='') as f:
  w=csv.DictWriter(f,fieldnames=header);w.writeheader();w.writerows(data)
def synthetic_checks(tmp):
 d=tmp/'dataset';(d/'evidence'/'databases').mkdir(parents=True)
 writecsv(d/'deletion_requests.csv',['case_id','email','requested_at','reported_status','reported_at','audit_at','request_text'],[
  {'case_id':'synthetic_01','email':'nobody@example.test','requested_at':'2026-01-01T00:00:00Z','reported_status':'NOT_STARTED','reported_at':'','audit_at':'2026-01-02T00:00:00Z','request_text':'Please tell me what data you hold. This is not a deletion request.'},
  {'case_id':'synthetic_02','email':'profile@example.test','requested_at':'2026-01-01T00:00:00Z','reported_status':'COMPLETE','reported_at':'2026-01-01T01:00:00Z','audit_at':'2026-01-02T00:00:00Z','request_text':'Please delete my account and profile.'},
  {'case_id':'synthetic_03','email':'flow@example.test','requested_at':'2026-01-01T00:00:00Z','reported_status':'COMPLETE','reported_at':'2026-01-01T01:00:00Z','audit_at':'2026-01-02T00:00:00Z','request_text':'Please erase my account.'},
 ])
 writecsv(d/'user_identities.csv',['user_id','name','email','phone','email_hash','updated_at'],[
  {'user_id':'user_s2','name':'Profile User','email':'profile@example.test','phone':'','email_hash':'','updated_at':'2025-01-01T00:00:00Z'},
  {'user_id':'user_s3','name':'Flow User','email':'flow@example.test','phone':'','email_hash':'','updated_at':'2025-01-01T00:00:00Z'},
 ])
 writecsv(d/'user_audit_log.csv',['audit_id','user_id','event_time','field_name','old_value','new_value'],[])
 writecsv(d/'system_activity.csv',['activity_id','event_time','event_type','source_system','target_system','resource_id','reported_result','details'],[])
 writecsv(d/'evidence_files.csv',['file_id','file_path','origin','captured_at'],[{'file_id':'evidence_synthetic','file_path':'evidence/databases/fixture.sql','origin':'synthetic_fixture','captured_at':'2026-01-01T00:00:00Z'}])
 (d/'deletion_rules.csv').write_text('rule_id,data_category,condition,required_action\n',encoding='utf8')
 (d/'evidence'/'databases'/'fixture.sql').write_text('''CREATE TABLE customer_profiles(resource_id TEXT,user_id TEXT,full_name TEXT,email TEXT,phone TEXT,email_hash TEXT,account_status TEXT,updated_at TEXT);\nINSERT INTO customer_profiles VALUES('account_synth2','user_s2','Profile User','profile@example.test','','','ACTIVE','2026-01-01T00:00:00Z');\nCREATE TABLE connector_subscriptions(resource_id TEXT,customer_reference TEXT,customer_email TEXT,connector_name TEXT,enabled INTEGER,last_delivery_status TEXT,updated_at TEXT);\nINSERT INTO connector_subscriptions VALUES('data_flow_s3','user_s3','flow@example.test','profile_sync',1,'delivered','2026-01-01T00:00:00Z');\n''',encoding='utf8')
 out=tmp/'synthetic_output.csv';env=os.environ.copy();env['DATASET_DIR']=str(d);env['OUTPUT_CSV']=str(out);env['OCR_CACHE']=str(tmp/'empty_ocr.json')
 subprocess.run([sys.executable,str(ROOT/'code/main.py')],env=env,check=True)
 got={x['case_id']:x for x in rows(out)}
 assert got['synthetic_01']['deletion_status']=='NOT_APPLICABLE' and json.loads(got['synthetic_01']['steps_json'])==[]
 s2=json.loads(got['synthetic_02']['steps_json']);assert got['synthetic_02']['deletion_status']=='INCOMPLETE' and any(x['operation']=='DELETE_RECORD' and x['resource_id']=='account_synth2' for x in s2)
 s3=json.loads(got['synthetic_03']['steps_json']);assert got['synthetic_03']['deletion_status']=='INCOMPLETE' and any(x['operation']=='DISABLE_DATA_FLOW' and x['resource_id']=='data_flow_s3' for x in s3)
 print('Synthetic cases PASS: non-deletion, exposed profile, active recreation flow.')
# Run the supplied labeled sample set and compute case, row, step, field, and sequence metrics.
with tempfile.TemporaryDirectory() as td:
 sample_out=Path(td)/'sample_predictions.csv';env=os.environ.copy();env['REQUESTS_CSV']=str(ROOT/'dataset/sample_deletion_requests.csv');env['OUTPUT_CSV']=str(sample_out)
 subprocess.run([sys.executable,str(ROOT/'code/main.py')],env=env,check=True)
 pred={r['case_id']:r for r in rows(sample_out)};gold=rows(ROOT/'dataset/sample_output.csv');assert pred.keys()=={r['case_id'] for r in gold}
 status=sum(pred[r['case_id']]['deletion_status']==r['deletion_status'] for r in gold);exact=seq_correct=0;field_total=field_correct=0;step_total=step_correct=0
 for g in gold:
  a=pred[g['case_id']];gj=json.loads(g['steps_json']);aj=json.loads(a['steps_json']);seq_correct+=int(aj==gj);exact+=int(a['deletion_status']==g['deletion_status'] and aj==gj);step_total+=max(len(gj),len(aj));step_correct+=sum(x==y for x,y in zip(gj,aj))
  for x,y in zip(gj,aj):
   for k in ('step_no','phase','system_id','resource_id','operation','state','evidence_id'):field_total+=1;field_correct+=int(x.get(k)==y.get(k))
 print(f'Sample benchmark: {len(gold)} cases; status accuracy {status}/{len(gold)} ({status/len(gold):.1%}); exact rows {exact}/{len(gold)}; sequence accuracy {seq_correct}/{len(gold)}; step equality {step_correct}/{step_total}; field equality {field_correct}/{field_total}.')
with tempfile.TemporaryDirectory() as td:synthetic_checks(Path(td))
# Validate final 518-row output.
out=rows(ROOT/'output.csv');req=rows(ROOT/'dataset/deletion_requests.csv')
assert len(out)==len(req)==518 and [r['case_id'] for r in out]==sorted((r['case_id'] for r in out),key=lambda x:int(x.split('_')[1]))
for r in out:
 st=json.loads(r['steps_json']);assert isinstance(st,list) and all(x['step_no']==i+1 for i,x in enumerate(st));assert all(x['phase'] in ('FINDING','REMEDIATION','VERIFICATION') for x in st)
assert [r['case_id'] for r in out]==[r['case_id'] for r in req]
print('Full output structural validation PASS: 518 rows, valid JSON arrays, consecutive numbering, phases, case order.')
