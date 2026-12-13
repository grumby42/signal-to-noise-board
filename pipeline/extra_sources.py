#!/usr/bin/env python3
"""Optional noise channels that need open internet access (they run in GitHub Actions).
Writes extra.json. A channel that cannot be fetched is recorded as unavailable with the reason; nothing is estimated.
Channels, both searched by CVE id only (the same rule as the GitHub channels):
  hn    Hacker News stories and comments naming the CVE (hn.algolia.com), by day since publication
  news  News articles naming the CVE (GDELT DOC 2.0 API), by day; GDELT only searches a rolling recent window"""
import json, os, sys, time, subprocess, urllib.parse, datetime as dt
HERE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(HERE,'raw'); os.makedirs(RAW,exist_ok=True)
NOW=dt.datetime.now(dt.timezone.utc); ASOF=NOW.date(); GDELT_DAYS=330
def get(url,tries=3,pause=6):
    p=os.path.join(RAW,'extra.tmp'); last=''
    for i in range(tries):
        r=subprocess.run(['curl','-s','-L','-m','60','-A','signal-to-noise-board (github.com/grumby42/signal-to-noise-board)','-w','%{http_code}','-o',p,url],capture_output=True,text=True)
        code=r.stdout.strip()
        if code=='200':
            try: return json.load(open(p)),None
            except Exception: last='HTTP 200 but not JSON: '+open(p,errors='replace').read(160).replace('\n',' ')
        else: last='HTTP '+code
        time.sleep(pause*(i+1))
    return None,last
def epoch(d): return int(dt.datetime(d.year,d.month,d.day,tzinfo=dt.timezone.utc).timestamp())
def hn(cves,pub):
    out={'5':0,'14':0,'30':0,'all':0}
    for c in cves:
        for w in out:
            f='' if w=='all' else '&numericFilters='+urllib.parse.quote('created_at_i<%d'%epoch(pub+dt.timedelta(days=int(w)+1)))
            j,err=get('https://hn.algolia.com/api/v1/search_by_date?query='+urllib.parse.quote('"'+c+'"')+'&tags='+urllib.parse.quote('(story,comment)')+'&hitsPerPage=0'+f)
            if j is None or 'nbHits' not in j: return None,err or 'no nbHits in answer'
            out[w]+=j['nbHits']; time.sleep(0.4)
    return out,None
def news(cves,pub):
    if (ASOF-pub).days>GDELT_DAYS: return None,'published more than %d days ago, outside the window this pipeline asks GDELT for'%GDELT_DAYS
    q=' OR '.join('"'+c+'"' for c in cves); q='('+q+')' if len(cves)>1 else q
    start=(pub-dt.timedelta(days=2)).strftime('%Y%m%d000000'); end=NOW.strftime('%Y%m%d%H%M%S')
    time.sleep(20)
    j,err=get('https://api.gdeltproject.org/api/v2/doc/doc?query='+urllib.parse.quote(q)+'&mode=timelinevolraw&format=json&startdatetime='+start+'&enddatetime='+end,tries=4,pause=30)
    if j is None: return None,err
    try:
        days={}
        for pt in j['timeline'][0]['data']:
            d=dt.datetime.strptime(pt['date'][:8],'%Y%m%d').date(); days[(d-pub).days]=days.get((d-pub).days,0)+int(pt['value'])
        return {'byDay':{str(k):v for k,v in sorted(days.items()) if v},'total':sum(days.values()),'points':len(j['timeline'][0]['data'])},None
    except Exception as e:
        return None,'unexpected answer shape: '+repr(e)[:80]+' keys='+str(list(j.keys()))[:80]
data=json.load(open(os.path.join(HERE,'data.json'))); pubs={e['n']:e['pub'] for e in data['events']}
res={'asOf':str(ASOF),'fetched':NOW.strftime('%Y-%m-%dT%H:%M:%SZ'),'events':{},'status':{}}
fail={'hn':[], 'news':[]}; ok={'hn':0,'news':0}; skipped=0
for ev in json.load(open(os.path.join(HERE,'events.json'))):
    pub=dt.date.fromisoformat(pubs[ev['n']]); row={}
    h,err=hn(ev['cves'],pub); row['hn']=h
    if h is None: fail['hn'].append(ev['n']+': '+str(err))
    else: ok['hn']+=1
    n,err=news(ev['cves'],pub); row['news']=n
    if n is None:
        if err and err.startswith('published more than'): skipped+=1; row['newsWhy']='outside window'
        else: fail['news'].append(ev['n']+': '+str(err))
    else: ok['news']+=1
    res['events'][ev['n']]=row; print(ev['n'],row,file=sys.stderr)
diag={}
for label,q in (('cve_quoted','"CVE-2026-142748"'),('cve_bare','CVE-2026-142748'),('name','NemesIIS'),('name_artlist','NemesIIS')):
    time.sleep(25)
    mode='artlist&maxrecords=5' if label=='name_artlist' else 'timelinevolraw'
    u='https://api.gdeltproject.org/api/v2/doc/doc?query='+urllib.parse.quote(q)+'&mode='+mode+'&format=json&timespan=14d'
    r=subprocess.run(['curl','-s','-L','-m','60','-w','\n%{http_code}','-A','signal-to-noise-board (github.com/grumby42/signal-to-noise-board)',u],capture_output=True,text=True)
    diag[label]=r.stdout[-700:] if len(r.stdout)>700 else r.stdout
    diag[label+'_head']=r.stdout[:500]
res['diag']=diag
res['status']={'hn':{'ok':ok['hn'],'failed':fail['hn']},'news':{'ok':ok['news'],'failed':fail['news'],'outsideWindow':skipped,'windowDays':GDELT_DAYS}}
json.dump(res,open(os.path.join(HERE,'extra.json'),'w'),indent=1)
print(json.dumps(res['status']))
