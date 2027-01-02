#!/usr/bin/env python3
"""Signal to noise board: one-shot data refresh. Run from the pipeline folder: python3 refresh.py
Reads events.json, playbooks.json, changelog.json, template.html. Writes data.json, index.html (comparison page)
and actions.html (action page), plus copies in the repository root for GitHub Pages. Use --rebuild to rebuild from the last data.json.
Every figure comes from a public source fetched in this run. A failed fetch aborts; nothing is estimated.
Sources: CISA KEV (GitHub mirror), CVE Program cvelistV5, FIRST EPSS API, nomi-sec/PoC-in-GitHub,
GitHub issue search, projectdiscovery/nuclei-templates, rapid7/metasploit-framework.
Optional channels (extra_sources.py): Hacker News and GDELT news. These need open internet access and run in GitHub Actions."""
import json, os, sys, glob, time, subprocess, urllib.parse, datetime as dt
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from concurrent.futures import ThreadPoolExecutor
HERE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(HERE,'raw'); os.makedirs(os.path.join(RAW,'cve'),exist_ok=True)
NOW=dt.datetime.now(dt.timezone.utc); ASOF=NOW.date(); KEV_START=dt.date(2021,11,3); MINREPOS=10
def curl(url,path,tries=4,pause=3):
    for i in range(tries):
        r=subprocess.run(['curl','-s','-L','-m','120','-w','%{http_code}','-o',path,url],capture_output=True,text=True)
        if r.stdout.strip()=='200' and os.path.getsize(path)>0: return True
        time.sleep(pause*(i+1))
    if os.path.exists(path): os.remove(path)
    return False
def need(url,name,fresh=True):
    p=os.path.join(RAW,name)
    if fresh or not os.path.exists(p):
        if not curl(url,p): sys.exit('FETCH FAILED: '+url)
    return p
def cve_path(c):
    y,n=c.split('-')[1],c.split('-')[2]; return f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{(n[:-3] if len(n)>3 else '0')}xxx/{c}.json"
def cve_record(c,required=True):
    p=os.path.join(RAW,'cve',c+'.json')
    if not curl(cve_path(c),p,tries=3,pause=1):
        if required: sys.exit('FETCH FAILED: CVE record '+c)
        return None
    return json.load(open(p))
def ssvc_of(rec):
    for a in rec['containers'].get('adp',[]):
        for m in a.get('metrics',[]):
            o=m.get('other')
            if o and o.get('type')=='ssvc':
                d={}
                for x in o['content'].get('options',[]): d.update(x)
                return {'expl':d.get('Exploitation'),'auto':d.get('Automatable')=='yes','impact':d.get('Technical Impact'),'date':(o['content'].get('timestamp') or '')[:10]}
    return None
def vector_of(rec):
    for cont,src in [(rec['containers']['cna'],'the CVE issuer')]+[(a,a.get('providerMetadata',{}).get('shortName','ADP')) for a in rec['containers'].get('adp',[])]:
        for m in cont.get('metrics',[]):
            for k,v in m.items():
                if k.startswith('cvss') and isinstance(v,dict) and v.get('vectorString'):
                    parts=dict(x.split(':',1) for x in v['vectorString'].split('/')[1:] if ':' in x)
                    return {'av':parts.get('AV'),'pr':parts.get('PR'),'ui':parts.get('UI'),'ver':v.get('version'),'src':src}
    return None
def weakness_of(rec,k):
    out=[]
    for pt in rec['containers']['cna'].get('problemTypes',[]):
        for d in pt.get('descriptions',[]):
            if d.get('description') and d['description'] not in out: out.append(d['description'][:120])
    if not out and k: out=list(k.get('cwes') or [])
    return out[:3]
def links_of(rec,k):
    seen=[];
    def add(u,label):
        if u and u.startswith('http') and u not in [x['url'] for x in seen]: seen.append({'url':u,'from':label})
    if k:
        for tok in (k.get('notes') or '').replace(';',' ').split():
            if tok.startswith('http'): add(tok.rstrip('.,'),'CISA KEV notes')
    for r in rec['containers']['cna'].get('references',[]): add(r.get('url'),'CVE record')
    for a in rec['containers'].get('adp',[]):
        for r in a.get('references',[]): add(r.get('url'),'CVE record ('+a.get('providerMetadata',{}).get('shortName','ADP')+')')
    return seen[:10]
def affected_of(rec):
    """Affected products and version ranges exactly as the CVE record states them. 'before X' is the record's lessThan bound; nothing is inferred."""
    prods={}; order=[]; comps=[]
    for a in rec['containers']['cna'].get('affected',[]):
        name=a.get('product') or a.get('packageName') or ''
        if not name or name.lower()=='n/a': continue
        default=(a.get('defaultStatus') or '').lower(); vs=[]
        for v in a.get('versions',[]):
            if (v.get('status') or 'affected')!='affected': continue
            ver=str(v.get('version') or ''); lt=str(v.get('lessThan') or ''); le=str(v.get('lessThanOrEqual') or '')
            if ver.lower() in ('n/a','unspecified','0'): ver=''
            if lt and '*' not in lt: txt=(('from '+ver+', ') if ver else '')+'before '+lt
            elif le: txt=((ver+' through ') if ver and ver!=le else '' if ver else 'up to and including ')+le
            elif ver: txt=ver+(' onward' if lt else '')
            else: continue
            ch=v.get('changes') or []
            if ch: txt+=' ('+', '.join(str(c.get('at'))+' '+str(c.get('status')) for c in ch[:6])+(', and more' if len(ch)>6 else '')+')'
            vs.append(txt)
        if not vs and default!='affected': continue
        for mo in a.get('modules') or []:
            if mo not in comps: comps.append(mo)
        if name not in prods: prods[name]=[]; order.append(name)
        for x in vs:
            if x not in prods[name]: prods[name].append(x)
    out=[]
    for name in order:
        vs=prods[name]
        out.append((name+(': '+'; '.join(vs[:4])+(' (and %d more ranges)'%(len(vs)-4) if len(vs)>4 else '') if vs else ': listed as affected, no version range given'))[:300])
    wk=rec['containers']['cna'].get('workarounds') or []
    return {'list':out[:6],'more':max(0,len(out)-6),'components':comps[:4],'workaround':(wk[0].get('value') or '').strip()[:420] if wk else ''}
NOT_ADVISORY_SITES={'twitter.com','x.com','news.ycombinator.com','packetstormsecurity.com','seclists.org','exploit-db.com'}
def ref_sites(recs):
    """Distinct sites the CVE record(s) link to, most-linked first. Exploit archives and social sites are left out; nothing else is classified."""
    cnt={}
    for rec in recs:
        refs=[x.get('url','') for x in rec['containers']['cna'].get('references',[])]
        for ad in rec['containers'].get('adp',[]): refs+=[x.get('url','') for x in ad.get('references',[])]
        for u in set(refs):
            h=urllib.parse.urlparse(u).netloc.lower()
            if h.startswith('www.'): h=h[4:]
            if h and '.' in h and h not in NOT_ADVISORY_SITES: cnt[h]=cnt.get(h,0)+1
    hosts=sorted(cnt,key=lambda h:(-cnt[h],h))
    return {'n':len(hosts),'hosts':hosts[:10]}
def cvss_of(rec):
    for cont,src in [(rec['containers']['cna'],'CNA')]+[(a,a.get('providerMetadata',{}).get('shortName','ADP')) for a in rec['containers'].get('adp',[])]:
        for m in cont.get('metrics',[]):
            for k,v in m.items():
                if k.startswith('cvss') and isinstance(v,dict): return {'score':v.get('baseScore'),'ver':v.get('version'),'src':src}
    return None

def collect():
    # 1. KEV
    kev=json.load(open(need('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json','kev.json')))
    kevmap={v['cveID']:v for v in kev['vulnerabilities']}
    # 2. Repository index (full clone, depth 1)
    repo_dir=os.path.join(RAW,'pocrepo')
    if os.path.isdir(repo_dir): subprocess.run(['git','-C',repo_dir,'pull','--quiet','--depth','1'],check=False)
    else:
        if subprocess.run(['git','clone','--depth','1','--quiet','https://github.com/nomi-sec/PoC-in-GitHub.git',repo_dir]).returncode!=0: sys.exit('FETCH FAILED: PoC-in-GitHub clone')
    def repo_dates(c):
        p=os.path.join(repo_dir,c.split('-')[1],c+'.json')
        if not os.path.exists(p): return []
        return [r['created_at'][:10] for r in json.load(open(p))]
    # 3. Tooling
    msf=json.load(open(need('https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json','msf.json')))
    nuc=set(); nucpath={}
    for line in open(need('https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json','nuclei-cves.json')):
        line=line.strip()
        if line:
            try:
                j=json.loads(line); nuc.add(j['ID'].upper()); nucpath[j['ID'].upper()]=j.get('file_path')
            except Exception: pass
    # 4. Named events
    def epss(cve,date=None):
        u='https://api.first.org/data/v1/epss?cve='+cve+(('&date='+str(date)) if date else '')
        p=os.path.join(RAW,'epss.tmp')
        if not curl(u,p): sys.exit('FETCH FAILED: '+u)
        d=json.load(open(p)).get('data',[]); return (float(d[0]['epss']),d[0].get('date')) if d else (None,None)
    def issue_count(term,before=None):
        q=term+' is:issue'+((' created:<='+str(before)) if before else '')
        p=os.path.join(RAW,'iss.tmp')
        for i in range(8):
            tok=os.environ.get('GITHUB_TOKEN'); hdr=['-H','Authorization: Bearer '+tok] if tok else []
            subprocess.run(['curl','-s','-m','40']+hdr+['-o',p,'https://api.github.com/search/issues?per_page=1&q='+urllib.parse.quote(q)])
            try:
                j=json.load(open(p))
                if 'total_count' in j: time.sleep(2.3); return j['total_count']
            except Exception: pass
            time.sleep(25)
        sys.exit('FETCH FAILED: GitHub issue search '+q)
    events=[]; epss_date=None
    for ev in json.load(open(os.path.join(HERE,'events.json'))):
        recs=[cve_record(c) for c in ev['cves']]; rec=recs[0]
        pub=dt.date.fromisoformat(rec['cveMetadata']['datePublished'][:10]); age=(ASOF-pub).days
        k=kevmap.get(ev['cves'][0]); s=ssvc_of(rec) or {'expl':None,'auto':False,'impact':None,'date':''}; cv=cvss_of(rec)
        days=sorted((dt.date.fromisoformat(x)-pub).days for c in ev['cves'] for x in repo_dates(c))
        now,nd=epss(ev['cves'][0]); epss_date=nd or epss_date
        hist={}
        for n in (1,3,7,14,30,90):
            if pub+dt.timedelta(days=n)<ASOF:
                v,_=epss(ev['cves'][0],pub+dt.timedelta(days=n))
                if v is not None: hist[str(n)]=v
                time.sleep(0.3)
        term=' OR '.join(ev['cves'])
        iss={w:issue_count(term,pub+dt.timedelta(days=int(w))) for w in ('5','14','30')}; iss['all']=issue_count(term)
        mods={name:m.get('type') for name,m in msf.items() if any(r.upper() in ev['cves'] for r in m.get('references',[]))}
        events.append({'n':ev['n'],'cves':ev['cves'],'product':ev['product'],'pub':str(pub),'age':age,
          'kev':k and k['dateAdded'],'kevDay':k and (dt.date.fromisoformat(k['dateAdded'])-pub).days,'kevDue':k and k.get('dueDate'),'forensic':k and k.get('forensicTriage'),
          'ransom':bool(k and k['knownRansomwareCampaignUse']=='Known'),'expl':s['expl'],'auto':s['auto'],'impact':s['impact'],'ssvcDate':s['date'],
          'cvss':cv and cv['score'],'cvssVer':cv and cv['ver'],'cvssSrc':cv and cv['src'],'epssNow':now,'epss':hist,'days':days,'iss':iss,
          'affected':affected_of(rec),'nucleiPath':next((nucpath[c] for c in ev['cves'] if c in nucpath),None),'msfNames':sorted(mods)[:4],
      'refSites':ref_sites(recs),
      'vector':vector_of(rec),'weakness':weakness_of(rec,k),'links':links_of(rec,k),'kevName':k and k.get('vulnerabilityName'),'desc':((rec['containers']['cna'].get('descriptions') or [{}])[0].get('value') or '')[:420],
      'nuclei':any(c in nuc for c in ev['cves']),'msfExploit':sum(1 for t in mods.values() if t=='exploit'),'msfAux':sum(1 for t in mods.values() if t!='exploit')})
        print('event',ev['n'],len(days),iss,file=sys.stderr)
    # 5. Baseline population: published since KEV began, and on KEV or with >= MINREPOS repositories
    cand=set(c for c in kevmap if int(c.split('-')[1])>=2021)
    for y in range(2021,ASOF.year+1):
        for f in glob.glob(os.path.join(repo_dir,str(y),'CVE-*.json')):
            try:
                if len(json.load(open(f)))>=MINREPOS: cand.add(os.path.basename(f)[:-5])
            except Exception: pass
    with ThreadPoolExecutor(12) as ex: recs=dict(zip(sorted(cand),ex.map(lambda c:cve_record(c,False),sorted(cand))))
    pop=[];missing=[]
    named={c:e['n'] for e in events for c in e['cves']}
    for c in sorted(cand):
        rec=recs[c]
        if not rec or not rec['cveMetadata'].get('datePublished'): missing.append(c); continue
        pub=dt.date.fromisoformat(rec['cveMetadata']['datePublished'][:10])
        if pub<KEV_START: continue
        k=kevmap.get(c); s=ssvc_of(rec); d=[(dt.date.fromisoformat(x)-pub).days for x in repo_dates(c)]
        prod=(k['vendorProject']+' '+k['product']) if k else ' '.join(x for x in [((rec['containers']['cna'].get('affected') or [{}])[0].get('vendor') or ''),((rec['containers']['cna'].get('affected') or [{}])[0].get('product') or '')] if x and x.lower()!='n/a')
        pop.append([c,str(pub),(ASOF-pub).days,sum(x<=5 for x in d),sum(x<=14 for x in d),sum(x<=30 for x in d),len(d),
                    (dt.date.fromisoformat(k['dateAdded'])-pub).days if k else None,int(bool(k and k['knownRansomwareCampaignUse']=='Known')),int(bool(s and s['auto'])),prod[:60],named.get(c,'')])
    if len(missing)>25: sys.exit('Too many CVE records missing: %d'%len(missing))
    # 5a. What CISA has been adding to the exploited list: products ranked by additions in the last 365 days, with the 365 days before
    def within(v,a,b): return a < (ASOF-dt.date.fromisoformat(v['dateAdded'])).days <= b
    cnt={}
    for v in kev['vulnerabilities']:
        key=(v['vendorProject']+' '+v['product']).strip()
        c=cnt.setdefault(key,[0,0,0,0,0,0])   # last year, prior year, then last four 91-day quarters (oldest first)
        age=(ASOF-dt.date.fromisoformat(v['dateAdded'])).days
        if 0<=age<=365: c[0]+=1
        elif 365<age<=730: c[1]+=1
        if 0<=age<364: c[5-age//91]+=1
    trend=sorted(([k2]+v2 for k2,v2 in cnt.items() if v2[0]>0),key=lambda r:(-r[1],-r[2],r[0]))[:12]
    kev_year=sum(v2[0] for v2 in cnt.values()); kev_prior=sum(v2[1] for v2 in cnt.values())
    # 5b. Optional channels (Hacker News, news). Unavailable channels are recorded as such; they never stop the build.
    import extra_sources
    rows,extra=extra_sources.collect_extra([{'n':e['n'],'cves':e['cves'],'pub':e['pub']} for e in events])
    for e in events: e['hn']=rows[e['n']]['hn']; e['news']=rows[e['n']]['news']
    data={'asOf':str(ASOF),'kevVersion':kev['catalogVersion'],'epssDate':epss_date,'events':events,'pop':pop,'popMissing':len(missing),'minRepos':MINREPOS,'extra':extra,'kevTrend':trend,'kevYear':kev_year,'kevPrior':kev_prior,'kevTotal':len(kev['vulnerabilities'])}
    json.dump(data,open(os.path.join(HERE,'data.json'),'w'),separators=(',',':'))
    return data

# --rebuild reuses the last data.json (for guidance or template edits); the default fetches everything again
data=json.load(open(os.path.join(HERE,'data.json'))) if '--rebuild' in sys.argv else collect()
events,pop=data['events'],data['pop']
# 6. Build
t=open(os.path.join(HERE,'template.html')).read()
stamp=dt.datetime.now(dt.timezone.utc); build='SNR-'+stamp.strftime('%Y%m%d-%H%MZ')
cl=json.load(open(os.path.join(HERE,'changelog.json')))
for c in cl:
    if c['build']=='THIS': c['build']=build
json.dump(cl,open(os.path.join(HERE,'changelog.json'),'w'),indent=1)
for a,b in (('__DATA__',json.dumps(data,separators=(',',':'))),('__PLAYBOOKS__',open(os.path.join(HERE,'playbooks.json')).read()),('__CHANGELOG__',open(os.path.join(HERE,'changelog.json')).read()),('__BUILD__',build),('__STAMP__',stamp.strftime('%Y-%m-%d %H:%M:%S'))):
    t=t.replace(a,b)
PAGES={
 'index.html':{'__PAGE__':'compare','__TITLE__':'Signal to noise board','__H1__':'Signal to noise board','__SUB__':'How loud a named vulnerability was, against the public evidence that it was exploited.',
   '__SEARCH__':'A dashboard comparing how loud named software vulnerabilities were against the public evidence that they were exploited. Pick two to compare side by side, change the time window, and read a map, a ranked ledger and the full data. Dark or light analyst console. Also called a hype versus reality tracker.'},
 'actions.html':{'__PAGE__':'actions','__TITLE__':'Signal to noise action board','__H1__':'Action board','__SUB__':'What is moving, what is being attacked, which doors to check in your own environment, and what each team does about it.',
   '__SEARCH__':'An action page for security teams built from public vulnerability records. It lists fast-moving new vulnerabilities, the products most often added to the CISA exploited list, settings and versions to check, and team tasks for analysts, responders, forensics and detection engineers, each with its source.'}}
for name,subs in PAGES.items():   # one template, two pages; CSS shows each page its own sections
    page=t
    for k,v in subs.items(): page=page.replace(k,v)
    open(os.path.join(HERE,name),'w').write(page)
    if os.path.isdir(os.path.join(HERE,'..','.git')): open(os.path.join(HERE,'..',name),'w').write(page)  # GitHub Pages serves the repo root
print(build,'events',len(events),'population',len(pop),'missing',data['popMissing'])
