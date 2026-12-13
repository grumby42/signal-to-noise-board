#!/usr/bin/env python3
"""Optional noise channels that need open internet access (they run in GitHub Actions).
A channel that cannot be fetched is recorded as unavailable with the reason; nothing is estimated or carried forward.
Both channels search by CVE id only, the same rule as the GitHub channels:
  hn    Hacker News stories and comments naming the CVE (hn.algolia.com), counted by days since publication
  news  News articles naming the CVE (GDELT DOC 2.0 API). GDELT only searches a rolling recent window."""
import json, os, sys, time, subprocess, urllib.parse, datetime as dt
HERE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(HERE,'raw'); os.makedirs(RAW,exist_ok=True)
GDELT_DAYS=330; UA='signal-to-noise-board (github.com/grumby42/signal-to-noise-board)'
def get(url,tries=3,pause=6):
    p=os.path.join(RAW,'extra.tmp'); last=''
    for i in range(tries):
        r=subprocess.run(['curl','-s','-L','-m','60','-A',UA,'-w','%{http_code}','-o',p,url],capture_output=True,text=True)
        code=r.stdout.strip()
        if code=='200':
            try: return json.load(open(p)),None
            except Exception: last='HTTP 200 but not JSON: '+open(p,errors='replace').read(120).replace('\n',' ')
        else: last='HTTP '+code
        if i<tries-1: time.sleep(pause*(i+1))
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
def news(cves,pub,now):
    q=' OR '.join('"'+c+'"' for c in cves); q='('+q+')' if len(cves)>1 else q
    start=(pub-dt.timedelta(days=2)).strftime('%Y%m%d000000'); end=now.strftime('%Y%m%d%H%M%S')
    time.sleep(40)  # GDELT rate-limits shared build servers; space the requests well apart
    j,err=get('https://api.gdeltproject.org/api/v2/doc/doc?query='+urllib.parse.quote(q)+'&mode=timelinevolraw&format=json&startdatetime='+start+'&enddatetime='+end,tries=2,pause=45)
    if j is None: return None,err
    if 'timeline' not in j: return None,'GDELT answered with no timeline for this search'
    try:
        days={}
        for pt in j['timeline'][0]['data']:
            d=dt.datetime.strptime(pt['date'][:8],'%Y%m%d').date(); days[(d-pub).days]=days.get((d-pub).days,0)+int(pt['value'])
        return {'byDay':{str(k):v for k,v in sorted(days.items()) if v},'total':sum(days.values())},None
    except Exception as e:
        return None,'unexpected answer shape: '+repr(e)[:80]
def collect_extra(events):
    """events: list of {'n','cves','pub'}. Returns (rows by name, status)."""
    now=dt.datetime.now(dt.timezone.utc); rows={}; fh=[]; fn=[]; okh=okn=skipped=0
    for ev in events:
        pub=dt.date.fromisoformat(ev['pub']); row={}
        h,err=hn(ev['cves'],pub); row['hn']=h
        if h is None: fh.append(ev['n']+': '+str(err))
        else: okh+=1
        if (now.date()-pub).days>GDELT_DAYS: row['news']=None; skipped+=1
        else:
            n,err=news(ev['cves'],pub,now); row['news']=n
            if n is None: fn.append(ev['n']+': '+str(err))
            else: okn+=1
        rows[ev['n']]=row; print('extra',ev['n'],row,file=sys.stderr)
    return rows,{'fetched':now.strftime('%Y-%m-%dT%H:%M:%SZ'),'hn':{'ok':okh,'failed':fh},'news':{'ok':okn,'failed':fn,'outsideWindow':skipped,'windowDays':GDELT_DAYS}}
if __name__=='__main__':
    data=json.load(open(os.path.join(HERE,'data.json')))
    rows,status=collect_extra([{'n':e['n'],'cves':e['cves'],'pub':e['pub']} for e in data['events']])
    json.dump({'events':rows,'status':status},open(os.path.join(HERE,'extra.json'),'w'),indent=1); print(json.dumps(status))
