#!/usr/bin/env python3
"""Evidence-driven deletion audit baseline. Uses only supplied participant data."""
import csv, json, re, sys, os, sqlite3, platform, subprocess, hashlib
from pathlib import Path
from datetime import datetime

ROOT=Path(__file__).resolve().parents[1]
DATA=Path(os.environ.get('DATASET_DIR', ROOT/'dataset'))
OUT=Path(os.environ.get('OUTPUT_CSV', ROOT/'output.csv'))
REQUESTS=Path(os.environ.get('REQUESTS_CSV', DATA/'deletion_requests.csv'))

def readcsv(p):
    with open(p,encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def dt(s):
    try:return datetime.fromisoformat((s or '').replace('Z','+00:00'))
    except:return datetime.min

def norm(s):return str(s or '').strip().casefold()
def contains_identifier(text, value):
    value=norm(value); text=norm(text)
    if not value:return False
    return re.search(r'(?<![a-z0-9])'+re.escape(value)+r'(?![a-z0-9])',text,re.I) is not None
def expand_embedded_json(record):
    """Expose identity and state fields embedded in JSON-valued SQL columns."""
    expanded=dict(record)
    stack=[]
    for value in record.values():
        if not isinstance(value,str): continue
        candidate=value.strip()
        if candidate.startswith('{') or candidate.startswith('['):
            try: stack.append(json.loads(candidate))
            except (ValueError,TypeError): pass
    while stack:
        value=stack.pop()
        if isinstance(value,dict):
            for key,item in value.items():
                if key not in expanded and not isinstance(item,(dict,list)):
                    expanded[key]=item
                if isinstance(item,(dict,list)): stack.append(item)
        elif isinstance(value,list):
            stack.extend(value)
    return expanded


def json_records(obj):
    """Yield nested record-like dictionaries with capture time and collection context."""
    def walk(x, inherited=None, context=None, path=""):
        context=dict(context or {})
        if isinstance(x,dict):
            stamp=x.get('captured_at') or x.get('exported_at') or x.get('observed_at') or x.get('recorded_at') or x.get('event_time') or inherited
            for k in ('data_store','system','collection','source','origin'):
                if x.get(k): context[k]=x[k]
            if x.get('resource_id'):
                record=dict(x); record['_collection']=context.get('collection') or path.rsplit('.',1)[-1]; record['_data_store']=context.get('data_store',''); record['_system']=context.get('system','')
                if not record['_system']:
                    record['_system']=next((v for v in ('account_service','search_service','support_platform','export_service','analytics_platform','security_service','integration_service','backup_service','identity_service','marketing_service','cache_service','notification_service','legal_service') if v in path), '')
                yield record,stamp
            for k,v in x.items():
                child=dict(context)
                if k in ('account_service','search_service','support_platform','export_service','analytics_platform','security_service','integration_service','backup_service','identity_service','marketing_service','cache_service','notification_service','legal_service'): child['system']=k
                yield from walk(v,stamp,child,(path+'.'+k).strip('.'))
        elif isinstance(x,list):
            for v in x:yield from walk(v,inherited,context,path)
    yield from walk(obj)

def main():
    requests=readcsv(REQUESTS); users=readcsv(DATA/'user_identities.csv'); audits=readcsv(DATA/'user_audit_log.csv')
    activities=readcsv(DATA/'system_activity.csv'); manifests=readcsv(DATA/'evidence_files.csv')
    file_by_path={m['file_path']:m['file_id'] for m in manifests}
    capture_by_path={m['file_path']:m.get('captured_at','') for m in manifests}
    capture_by_id={m['file_id']:m.get('captured_at','') for m in manifests}
    users_email={norm(u['email']):u for u in users}; users_by_id={u['user_id']:u for u in users}; audits_by_user={}
    for a in audits:audits_by_user.setdefault(a['user_id'],[]).append(a)
    for uid,events in audits_by_user.items():
        if uid not in users_by_id: continue
        for event in events:
            if event.get('field_name','').lower()=='email':
                for value in (event.get('old_value'),event.get('new_value')):
                    if value: users_email[norm(value)]=users_by_id[uid]
    # Build universal evidence record index, excluding evidence captured after an audit at query time.
    index=[]
    ocr_cache=Path(os.environ.get('OCR_CACHE',ROOT/'.evidence_ocr_cache.json'))
    ocr_script=Path(__file__).with_name('ocr_evidence.swift')
    if not ocr_cache.exists() and platform.system()=='Darwin' and ocr_script.exists():
        try: subprocess.run(['swift',str(ocr_script),str(DATA/'evidence'),str(ocr_cache)],check=True,capture_output=True,text=True,timeout=300)
        except Exception: pass
    ocr_docs=[]
    if ocr_cache.exists():
        try:
            for path,txt in json.loads(ocr_cache.read_text()).items():
                rel=Path(path).relative_to(DATA).as_posix(); ocr_docs.append((Path(path).name,txt,file_by_path.get(rel,''),capture_by_path.get(rel,'')))
        except Exception: pass
    for p in (DATA/'evidence').rglob('*'):
        if not p.is_file():continue
        rel=p.relative_to(DATA).as_posix(); fid=file_by_path.get(rel,'')
        try:
            if p.suffix.lower()=='.json':
                obj=json.loads(p.read_text(encoding='utf-8')); index.extend((r,stamp or capture_by_path.get(rel,''),fid) for r,stamp in json_records(obj))
            elif p.suffix.lower()=='.pdf':
                extracted=''
                try:
                    proc=subprocess.run(['pdftotext','-layout',str(p),'-'],check=True,capture_output=True,text=True,timeout=30)
                    extracted=proc.stdout
                except Exception:
                    try:
                        import pdfplumber
                        with pdfplumber.open(p) as pdf: extracted='\n'.join(page.extract_text() or '' for page in pdf.pages)
                    except Exception: pass
                if extracted:index.append(({'_text':extracted,'resource_id':p.name,'record_type':'TEXT_EVIDENCE'},capture_by_path.get(rel,''),fid))
            elif p.suffix.lower()=='.sql':
                con=sqlite3.connect(':memory:'); con.executescript(p.read_text(encoding='utf-8',errors='ignore'))
                for t, in con.execute("select name from sqlite_master where type='table'"):
                    cols=[z[1] for z in con.execute(f'pragma table_info("{t}")')]
                    for row in con.execute(f'select * from "{t}"'):
                        r=expand_embedded_json(dict(zip(cols,row))); r['_table']=t
                        if r.get('resource_id'):index.append((r,capture_by_path.get(rel,'') or r.get('captured_at') or r.get('recorded_at') or r.get('updated_at'),fid))
                con.close()
            else:
                txt=p.read_text(encoding='utf-8',errors='ignore')
                if p.suffix.lower()=='.log':
                    grouped={}
                    for line in txt.splitlines():
                        rid_match=re.search(r'\bresource_id=([A-Za-z0-9_-]+)',line)
                        fields={k:v.strip('\"') for k,v in re.findall(r'(\w+)=(\".*?\"|[^\s]+)',line)}
                        rid=rid_match.group(1) if rid_match else fields.get('resource_id',''); key=fields.get('trace_id') or rid or fields.get('subject_key') or fields.get('lookup_key')
                        if not key: continue
                        stamp=re.match(r'(\d{4}-\d\d-\d\dT[^ ]+)',line)
                        merged=grouped.setdefault(key,{'resource_id':rid,'_text':''})
                        if rid: merged['resource_id']=rid
                        merged.update({k:v for k,v in fields.items() if k not in ('lookup_key',) or v})
                        if fields.get('lookup_key'):merged['lookup_key']=fields['lookup_key']
                        merged['_text']+='\n'+line; merged['_stamp']=stamp.group(1) if stamp else capture_by_path.get(rel,'')
                    for fields in grouped.values():
                        system=fields.get('service') or fields.get('system') or ''
                        # Replicas expose the same logical resources under service-specific
                        # names; normalize them before policy classification.
                        system={'support_replica':'support_platform','search_replica':'search_service','analytics_replica':'analytics_platform','account_replica':'account_service'}.get(system,system)
                        category={'account_service':'USER_PROFILE','search_service':'SEARCH_INDEX_ENTRY','support_platform':'SUPPORT_MESSAGE','export_service':'USER_EXPORT','analytics_platform':'ANALYTICS_PROFILE','security_service':'SECURITY_AUDIT_LOG','integration_service':'DATA_FLOW','backup_service':'BACKUP_ARCHIVE','identity_service':'ACCOUNT_TOMBSTONE','marketing_service':'MARKETING_PROFILE','cache_service':'CACHE_ENTRY'}.get(system,'')
                        for alias_key in ('subject_key','lookup_key','correlation_key','matched_value','object_key'):
                            value=str(fields.get(alias_key,'')).strip()
                            if re.fullmatch(r'(?i)[0-9a-f]{64}',value): fields['email_hash']=value
                        contact_index=('contact_lookup' in str(fields.get('event','')) or norm(fields.get('source'))=='legacy_contact_index')
                        fields['system']=system;fields['record_type']='SECONDARY_IDENTIFIER' if contact_index else category
                        if fields.get('lookup_key','').find('@')>=0:fields['email']=fields['lookup_key']
                        if fields.get('customer_email'):fields['email']=fields['customer_email']
                        for alias_key in ('subject_key','lookup_key','correlation_key','matched_value'):
                            if '@' in str(fields.get(alias_key,'')): fields['email']=fields[alias_key]
                        if fields.get('eligible')=='true' and fields.get('deletion_block')=='false': fields['restore_allowed']='true'
                        # Final row counts/status codes outrank cache lookup results
                        # accumulated earlier in the same trace (a cache miss can still
                        # be followed by a successful primary-store read).
                        if fields.get('http_status')=='404' or fields.get('rows')=='0':
                            fields['result']='NOT_FOUND'
                        elif fields.get('rows') not in (None,''):
                            fields['result']='FOUND'
                        elif fields.get('http_status')=='200' or fields.get('result')=='hit':
                            fields['result']='FOUND'
                        elif fields.get('result') in ('miss','not_found'):
                            fields['result']='NOT_FOUND'
                        index.append((fields,fields.pop('_stamp',capture_by_path.get(rel,'')),fid))
                elif p.suffix.lower()=='.txt':
                    for line in txt.splitlines():
                        parts=[part.strip() for part in line.strip().lstrip('- ').split('|')]
                        if len(parts)>=6 and re.match(r'\d{4}-\d\d-\d\dT',parts[0]) and parts[2]:
                            stamp,system,rid,category,state,subject=parts[:6]
                            rec={'resource_id':rid,'system':system,'record_type':category.upper(),'result':state.upper(),'subject_reference':subject,'email':subject if '@' in subject else None,'captured_at':stamp}
                            if category.upper()=='DATA_FLOW':rec['enabled']=str(state.upper()=='ACTIVE').lower()
                            if category.upper()=='BACKUP_ARCHIVE':rec['restore_allowed']=str(state.upper()=='ACTIVE').lower()
                            if category.upper() in ('SUPPORT_MESSAGE','ACCOUNT_TOMBSTONE','ANALYTICS_PROFILE') and state.upper() in ('IDENTIFIABLE','PII_PRESENT'):
                                rec['email']=subject if '@' in subject else None
                            index.append((rec,stamp,fid))
                    index.append(({'_text':txt,'resource_id':p.name,'record_type':'TEXT_EVIDENCE'},capture_by_path.get(rel,''),fid))
                else:
                    # Preserve identifiers in unstructured evidence for per-case identity matching.
                    index.append(({'_text':txt,'resource_id':p.name,'record_type':'TEXT_EVIDENCE'},capture_by_path.get(rel,''),fid))
        except Exception:continue
    # OCR links screenshots/attachments to a subject through any resolved current or historical identifier.
    canon=lambda z:re.sub(r'[^a-z0-9]','',norm(z))
    resource_pattern=re.compile(r'(?i)\b(account|search|support|export|analytics|backup|audit_record|tombstone|data_flow|marketing|cache|user)[ _:#-]*(\d+)\b')
    prepared=[]
    for rr,ss,ff in index:
        # Evidence is usable only once the containing artifact was captured,
        # even if a nested row reports an older observation timestamp.
        capture=capture_by_id.get(ff,'')
        available=max((x for x in (ss,capture) if x),key=dt,default='')
        ss=available
        vv=frozenset(norm(v) for k,v in rr.items() if isinstance(v,(str,int)) and k not in ('resource_id','observed_at','recorded_at','captured_at','event_time'))
        tt=norm(rr.get('_text')); prepared.append((rr,ss,ff,vv,tt,canon(tt)))
    activities_by_resource={}
    for a in activities:activities_by_resource.setdefault(a['resource_id'],[]).append(a)
    output=[]
    for q in requests:
        email=norm(q['email']); audit_at=dt(q['audit_at']); user=users_email.get(email)
        if re.search(r'(not a request to erase|not a deletion request|not a request to delete|please don.t delete|do not delete|don.t delete|not request deletion|not asking for deletion|still use it.*don.t delete)',q['request_text'],re.I) or not re.search(r'(\bdelete\w*|\bdelet\w*|\berase\w*|\bclose\w*|\bremov\w*|\bforget\w*|\brequest failed\b|\bprofile is gone\b|\baccount is gone\b|\balready removed\b|\belimin\w*|\bexclusi[oó]n\b|\bsupresi[oó]n\b|\bsuppression\b|\beffacement\b|\bsupprimer\b|\bexclusão\b|\beliminação\b|\bexcluir\b|\bapagar\b|削除|消去)',q['request_text'],re.I):
            output.append([q['case_id'],'NOT_APPLICABLE','[]']);continue
        if not user:
            output.append([q['case_id'],'INCOMPLETE','[]']);continue
        uid=user['user_id']; ids={norm(v) for v in user.values() if v}; ids.add(email); ids.add(norm(uid))
        for a in audits_by_user.get(uid,[]):
            if dt(a['event_time'])<=audit_at:
                ids.update([norm(a['old_value']),norm(a['new_value'])])
                for value in (a.get('old_value'),a.get('new_value')):
                    if value and a.get('field_name','').lower()=='email':ids.add(hashlib.sha256(norm(value).encode()).hexdigest())
        # Resolve resource IDs first, then include later/indirect observations of those same resources.
        identity_keys=[canon(i) for i in ids if len(canon(i))>=8]
        subject_resource_ids=set()
        for rr,ss,ff,vals0,txt0,canon_txt0 in prepared:
            if ss and dt(str(ss))>audit_at:continue
            if ids & vals0 or any(k and (k in txt0 or k in canon_txt0) for k in identity_keys):
                if rr.get('resource_id'):subject_resource_ids.add(str(rr['resource_id']))
        # Collect evidence-associated records whose identity values match the resolved subject.
        found={}
        for r,stamp,fid,vals,text,canon_text in prepared:
            if stamp and dt(str(stamp))>audit_at:continue
            rid=str(r.get('resource_id') or '')
            if not (ids & vals or any(i and (i in text or canon(i) in canon_text) for i in ids if len(canon(i))>=8) or rid in subject_resource_ids):continue
            if not rid:continue
            system=str(r.get('system') or r.get('data_store') or r.get('_system') or r.get('system_id') or r.get('origin_system') or '')
            category=str(r.get('record_type') or r.get('record_category') or r.get('data_category') or '').upper()
            # Some SQL exports wrap many systems in a generic replica table;
            # prefer the row's embedded logical collection over that wrapper.
            collection=norm(r.get('_collection') or r.get('collection') or r.get('collection_name') or r.get('source_table') or r.get('table_name') or r.get('_table'))
            if not category:
                if system=='security_service' and 'audit' in collection: category='SECURITY_AUDIT_LOG'
                elif system=='backup_service' and ('backup' in collection or 'restore' in collection): category='BACKUP_ARCHIVE'
                elif system=='account_service' and 'profile' in collection: category='USER_PROFILE'
                elif system=='analytics_platform' and ('profile' in collection or 'analytics' in collection): category='ANALYTICS_PROFILE'
                else:
                    category = next((cat for token,cat in [('analytics','ANALYTICS_PROFILE'),('search','SEARCH_INDEX_ENTRY'),('connector','DATA_FLOW'),('subscription','DATA_FLOW'),('telemetry','PRODUCT_TELEMETRY'),('support_attachment','SUPPORT_ATTACHMENT'),('attachment','SUPPORT_ATTACHMENT'),('support','SUPPORT_MESSAGE'),('export','USER_EXPORT'),('marketing','MARKETING_PROFILE'),('delivery','EMAIL_DELIVERY_LOG'),('security_audit','SECURITY_AUDIT_LOG'),('legal_hold','LEGAL_HOLD_RECORD'),('backup','BACKUP_ARCHIVE'),('tombstone','ACCOUNT_TOMBSTONE'),('identifier','SECONDARY_IDENTIFIER'),('cache','CACHE_ENTRY'),('profile','USER_PROFILE')] if token in collection), '')
            if not category and ('identity' in collection or norm(r.get('_data_store'))=='identity_service'):
                category='ACCOUNT_TOMBSTONE'
            if not system:
                system={'USER_PROFILE':'account_service','SEARCH_INDEX_ENTRY':'search_service','ANALYTICS_PROFILE':'analytics_platform','PRODUCT_TELEMETRY':'telemetry_service','SUPPORT_MESSAGE':'support_platform','SUPPORT_ATTACHMENT':'support_platform','USER_EXPORT':'export_service','MARKETING_PROFILE':'marketing_service','EMAIL_DELIVERY_LOG':'notification_service','SECURITY_AUDIT_LOG':'security_service','DATA_FLOW':'integration_service','LEGAL_HOLD_RECORD':'legal_service','BACKUP_ARCHIVE':'backup_service','ACCOUNT_TOMBSTONE':'identity_service','SECONDARY_IDENTIFIER':'identity_service','CACHE_ENTRY':'cache_service'}.get(category,'')
            state=norm(r.get('result') or r.get('status') or '')
            if str(r.get('status_code',''))=='404' or str(r.get('http_status',''))=='404':state='not_found'
            absent=any(x in state for x in ('not_found','absent','deleted','404'))
            # Keep latest evidence state per resource.
            candidate={'r':r,'stamp':stamp,'fid':fid,'system':system,'category':category,'absent':absent}
            if rid not in found or dt(str(stamp or ''))>=dt(str(found[rid]['stamp'] or '')):
                found[rid]=candidate
        # Determine relevant account record using stable user id; if no direct evidence, don't invent one.
        related_accounts=set()
        for c0 in found.values():
            rr=c0['r']
            for key in ('source_resource_id','account_resource_id','profile_resource_id'):
                value=str(rr.get(key) or '')
                if value.startswith('account_'): related_accounts.add(value)
        # Recover resource identifiers visible in screenshots/PDF scans after identity resolution.
        identity_keys=[canon(i) for i in ids if len(canon(i))>=8]
        for fname,ocr_text,fid,captured in ocr_docs:
            if captured and dt(captured)>audit_at:continue
            if not any(k and k in canon(ocr_text) for k in identity_keys):continue
            resource_matches=list(resource_pattern.finditer(ocr_text))
            resource_order=[]; resource_positions={}
            for match in resource_matches:
                rid=f'{match.group(1).lower()}_{match.group(2)}'
                if rid not in resource_positions:
                    resource_order.append(rid); resource_positions[rid]=match.start()
            identity_matches=[]; seen_identity=set()
            for match in re.finditer(r"(?i)[\w.+-]+@[\w.-]+\.[a-z]{2,}|\buser_\d+\b|\b[0-9a-f]{64}\b",ocr_text):
                token=norm(match.group(0))
                if token not in seen_identity:
                    seen_identity.add(token);identity_matches.append((token,match.start()))
            associated=set()
            if len(resource_order)==1:
                associated.add(resource_order[0])
            elif len(resource_order)==len(identity_matches) and identity_matches:
                associated.update(rid for rid,(token,_) in zip(resource_order,identity_matches) if token in ids)
            else:
                for rid,pos in resource_positions.items():
                    nearby=ocr_text[max(0,pos-100):pos+180]
                    if any(k and k in canon(nearby) for k in identity_keys):associated.add(rid)
            for rid in associated:
                prefix,num=rid.rsplit('_',1)
                category={'account':'USER_PROFILE','search':'SEARCH_INDEX_ENTRY','support':'SUPPORT_ATTACHMENT' if 'attachment' in fname.lower() or 'correction' in fname.lower() else 'SUPPORT_MESSAGE','export':'USER_EXPORT','analytics':'ANALYTICS_PROFILE','backup':'BACKUP_ARCHIVE','audit_record':'SECURITY_AUDIT_LOG','tombstone':'ACCOUNT_TOMBSTONE','data_flow':'DATA_FLOW','marketing':'MARKETING_PROFILE','cache':'CACHE_ENTRY','user':'USER_PROFILE'}[prefix.lower()]
                system={'USER_PROFILE':'account_service','SEARCH_INDEX_ENTRY':'search_service','SUPPORT_ATTACHMENT':'support_platform','SUPPORT_MESSAGE':'support_platform','USER_EXPORT':'export_service','ANALYTICS_PROFILE':'analytics_platform','BACKUP_ARCHIVE':'backup_service','SECURITY_AUDIT_LOG':'security_service','ACCOUNT_TOMBSTONE':'identity_service','DATA_FLOW':'integration_service','MARKETING_PROFILE':'marketing_service','CACHE_ENTRY':'cache_service'}[category]
                r={'resource_id':rid,'record_type':category,'email':email,'user_id':uid,'_text':ocr_text}
                if category=='DATA_FLOW':r['enabled']=str(bool(re.search(r'(?i)(continuous|status\s+active|enabled)',ocr_text))).lower()
                if category=='BACKUP_ARCHIVE':r['restore_allowed']=str(bool(re.search(r'(?i)(restore\s+allowed|eligible\s+true|active)',ocr_text))).lower()
                candidate={'r':r,'stamp':captured,'fid':fid,'system':system,'category':category,'absent':False}
                if rid not in found or dt(str(captured or ''))>=dt(str(found[rid]['stamp'] or '')):
                    found[rid]=candidate
        findings=[]; rem=[]; checks=[]
        for rid,c in found.items():
            r=c['r']; cat=c['category']; sysid=c['system']; fid=c['fid'];
            if c.get('absent'):
                checks.append((0,sysid,rid,'VERIFY_RECORD_ABSENT','ABSENT',fid)); continue
            # identify policy treatment and whether record is already compliant
            pii=any(k in r and r[k] not in (None,'','null') for k in ('email','phone','full_name','name','email_hash'))
            action=None; operation=None; voperation=None; state=None
            if cat in ('USER_PROFILE','SECONDARY_IDENTIFIER','SEARCH_INDEX_ENTRY','CACHE_ENTRY','USER_EXPORT','MARKETING_PROFILE','SUPPORT_ATTACHMENT'):
                action='DELETE'; operation='DELETE_RECORD'; voperation='VERIFY_RECORD_ABSENT'; state='PRESENT'
            elif cat in ('SUPPORT_MESSAGE','EMAIL_DELIVERY_LOG','ACCOUNT_TOMBSTONE'):
                action='REDACT'; operation='REDACT_RECORD'; voperation='VERIFY_RECORD_REDACTED'; state='PRESENT' if pii else 'REDACTED'
            elif cat in ('ANALYTICS_PROFILE','PRODUCT_TELEMETRY'):
                attributable=any(norm(r.get(k)) in ids for k in ('customer_reference','user_id','email','email_hash'))
                if attributable:action='ANONYMIZE';operation='ANONYMIZE_RECORD';voperation='VERIFY_RECORD_ANONYMIZED';state='PRESENT'
                else:action='ANONYMIZE';operation='ANONYMIZE_RECORD';voperation='VERIFY_RECORD_ANONYMIZED';state='ANONYMIZED'
            elif cat in ('SECURITY_AUDIT_LOG','LEGAL_HOLD_RECORD'):
                voperation='VERIFY_RECORD_PRESENT';state='PRESENT'
            elif cat=='BACKUP_ARCHIVE':
                voperation='VERIFY_RECORD_PRESENT';state='PRESENT'
                if str(r.get('restore_allowed','')).lower() in ('1','true','yes','allowed','active'):
                    findings.append((0,sysid,rid,'REPORT_RESTORE_RISK','ACTIVE',fid))
                    rem.append((0,sysid,rid,'BLOCK_RESTORE','BLOCKED',''))
                    checks.append((0,sysid,rid,'VERIFY_RESTORE_BLOCKED','BLOCKED',''))
                    voperation=None
            elif cat=='DATA_FLOW':
                enabled=str(r.get('enabled','')).lower() in ('1','true','yes','active','enabled')
                if enabled:
                    findings.append((0,sysid,rid,'REPORT_ACTIVE_DATA_FLOW','ACTIVE',fid))
                    rem.append((0,sysid,rid,'DISABLE_DATA_FLOW','DISABLED',''))
                    checks.append((0,sysid,rid,'VERIFY_DATA_FLOW_DISABLED','DISABLED',''))
                else: checks.append((0,sysid,rid,'VERIFY_DATA_FLOW_DISABLED','DISABLED',fid))
            if action and state=='PRESENT':
                findings.append((0,sysid,rid,'REPORT_EXPOSED_PII' if operation in ('REDACT_RECORD','ANONYMIZE_RECORD') else 'REPORT_REMAINING_RECORD','PRESENT',fid))
                rem.append((1,sysid,rid,operation,{'DELETE':'ABSENT','REDACT':'REDACTED','ANONYMIZE':'ANONYMIZED'}[action],''))
                checks.append((0,sysid,rid,voperation,{'VERIFY_RECORD_ABSENT':'ABSENT','VERIFY_RECORD_REDACTED':'REDACTED','VERIFY_RECORD_ANONYMIZED':'ANONYMIZED'}[voperation],''))
            elif voperation:
                checks.append((0,sysid,rid,voperation,state,fid))
        # Active data/restore processes derive from activity records, correlated by resource linkage/evidence search text.
        for a in activities:
            if dt(a['event_time'])>audit_at:continue
            detail=norm(a['details']); rid=a['resource_id']
            if any(contains_identifier(detail,i) for i in ids) and any(w in norm(a['event_type']+' '+detail) for w in ('sync','restore','import','replic','connector')):
                if norm(a['reported_result']) in ('active','running','enabled','success'):
                    typ='restore' if 'restore' in detail or 'backup' in norm(a['event_type']) else 'flow'
                    sysid='backup_service' if typ=='restore' else 'integration_service'
                    findings.append((0,sysid,rid,'REPORT_RESTORE_RISK' if typ=='restore' else 'REPORT_ACTIVE_DATA_FLOW','ACTIVE',a['activity_id']))
                    rem.append((0,sysid,rid,'BLOCK_RESTORE' if typ=='restore' else 'DISABLE_DATA_FLOW','BLOCKED' if typ=='restore' else 'DISABLED',''))
                    checks.append((0,sysid,rid,'VERIFY_RESTORE_BLOCKED' if typ=='restore' else 'VERIFY_DATA_FLOW_DISABLED','BLOCKED' if typ=='restore' else 'DISABLED',''))
        # Plan a future account absence check where an evidence record explicitly links the subject to an account resource.
        for account_rid in sorted(related_accounts):
            if not any(x[2]==account_rid and x[3]=='VERIFY_RECORD_ABSENT' for x in checks):
                checks.append((0,'account_service',account_rid,'VERIFY_RECORD_ABSENT','ABSENT',''))
        # Add verification of account absence only when evidence specifically proves it.
        phase_order={'REPORT_REMAINING_RECORD':0,'REPORT_EXPOSED_PII':1,'REPORT_ACTIVE_DATA_FLOW':2,'REPORT_RESTORE_RISK':3,'DISABLE_DATA_FLOW':0,'BLOCK_RESTORE':1,'DELETE_RECORD':2,'REDACT_RECORD':3,'ANONYMIZE_RECORD':4,'VERIFY_RECORD_ABSENT':0,'VERIFY_RECORD_PRESENT':1,'VERIFY_RECORD_REDACTED':2,'VERIFY_RECORD_ANONYMIZED':3,'VERIFY_DATA_FLOW_DISABLED':4,'VERIFY_RESTORE_BLOCKED':5}
        if findings:
            status='INCOMPLETE'; steps=[]
            for group,phase in ((findings,'FINDING'),(rem,'REMEDIATION'),(checks,'VERIFICATION')):
                group.sort(key=lambda x:(phase_order.get(x[3],99),x[1],x[2]))
                for _,s,r,o,st,e in group:steps.append({'step_no':len(steps)+1,'phase':phase,'system_id':s,'resource_id':r,'operation':o,'state':st,'evidence_id':'' if phase=='VERIFICATION' else (e or '')})
        else:
            # A case can be complete when every discovered required-state check is
            # evidence-backed. Requiring a separate account lookup in all cases
            # incorrectly blocks cases whose authoritative evidence covers only
            # retained records, tombstones, or other relevant copies.
            status='COMPLETE' if checks and all(e for _,_,_,_,_,e in checks) else 'INCOMPLETE';steps=[]
            checks.sort(key=lambda x:(phase_order.get(x[3],99),x[1],x[2]))
            for _,s,r,o,st,e in checks:steps.append({'step_no':len(steps)+1,'phase':'VERIFICATION','system_id':s,'resource_id':r,'operation':o,'state':st,'evidence_id':e or ''})
        output.append([q['case_id'],status,json.dumps(steps,separators=(',',':'))])
    output.sort(key=lambda x:int(x[0].split('_')[1]))
    with open(OUT,'w',newline='',encoding='utf-8') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(['case_id','deletion_status','steps_json']);w.writerows(output)
if __name__=='__main__':main()
