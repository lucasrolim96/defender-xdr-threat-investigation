#!/usr/bin/env python3
"""Build original synthetic Defender-style records and reproduce the evidence.
No Windows commands, binaries, registry changes, external connections or Defender API calls.
"""
import csv, hashlib, json
from pathlib import Path
from datetime import datetime
ROOT = Path(__file__).resolve().parents[1]
DATA, EVID = ROOT/'data', ROOT/'evidence'
DATA.mkdir(exist_ok=True); EVID.mkdir(exist_ok=True)
BASE = '2026-01-15T'
def t(s): return BASE+s+'Z'
def sha(s): return hashlib.sha1(('SYNTHETIC-PLACEHOLDER:'+s).encode()).hexdigest()
a,b='DEMO-WS-07','DEMO-WS-12'
bad, benign = 'document-viewer-update.exe','approved-updater.exe'
p = r'C:\Users\demo.user\Downloads' + chr(92) + bad
q = r'C:\Program Files\Demo Tools' + chr(92) + benign
def file(ts, device, rid, name, path, initiator, origin=''):
    return dict(Timestamp=t(ts),DeviceId=device,DeviceName=device.lower()+'.example',ReportId=rid,ActionType='FileCreated',FileName=name,FolderPath=path,SHA1=sha(name),InitiatingProcessFileName=initiator,FileOriginUrl=origin)
def proc(ts, device, rid, pid, name, path, parent, account='demo.user'):
    return dict(Timestamp=t(ts),DeviceId=device,DeviceName=device.lower()+'.example',ReportId=rid,ActionType='ProcessCreated',FileName=name,FolderPath=path,SHA1=sha(name),ProcessId=pid,ProcessCreationTime=t(ts),InitiatingProcessFileName=parent,AccountName=account)
def net(ts, device, rid, pid, start, name, ip, port=443):
    return dict(Timestamp=t(ts),DeviceId=device,DeviceName=device.lower()+'.example',ReportId=rid,ActionType='ConnectionSuccess',InitiatingProcessId=pid,InitiatingProcessCreationTime=t(start),InitiatingProcessFileName=name,RemoteIP=ip,RemotePort=port)
def reg(ts, device, rid, pid, start, name, value, data):
    return dict(Timestamp=t(ts),DeviceId=device,DeviceName=device.lower()+'.example',ReportId=rid,ActionType='RegistryValueSet',InitiatingProcessId=pid,InitiatingProcessCreationTime=t(start),InitiatingProcessFileName=name,RegistryKey=r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run',RegistryValueName=value,RegistryValueData=data)
tables={
'DeviceFileEvents': [
file('09:00:10',a,101,bad,p,'msedge.exe','https://downloads.example/document-viewer-update.exe'),
file('09:00:11',a,102,'meeting-notes.pdf',r'C:\Users\demo.user\Downloads\meeting-notes.pdf','msedge.exe','https://intranet.example/meeting-notes.pdf'),
file('09:01:00',b,103,benign,q,'services.exe')],
'DeviceProcessEvents': [
proc('08:59:30',a,201,'3900','msedge.exe',r'C:\Program Files\Demo Browser\msedge.exe','explorer.exe'),
proc('09:02:00',a,202,'4512',bad,p,'explorer.exe'),
proc('09:02:04',b,203,'4512',benign,q,'services.exe'),
proc('09:03:00',a,204,'4610','calc.exe',r'C:\Windows\System32\calc.exe','explorer.exe'),
proc('09:22:00',a,205,'4512',benign,q,'services.exe')],
'DeviceNetworkEvents': [
net('09:00:02',a,301,'3900','08:59:30','msedge.exe','192.0.2.10'),
net('09:02:05',a,302,'4512','09:02:00',bad,'203.0.113.42'),
net('09:02:08',b,303,'4512','09:02:04',benign,'198.51.100.20'),
net('09:04:00',a,304,'4512','09:02:00',bad,'203.0.113.42'),
net('09:22:10',a,305,'4512','09:22:00',benign,'198.51.100.20')],
'DeviceRegistryEvents': [
reg('09:02:17',a,401,'4512','09:02:00',bad,'Demo Viewer',p),
reg('09:02:30',b,402,'4512','09:02:04',benign,'Approved Demo Updater',q)]}
def write(path, rows):
    assert rows
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def read(path):
    with path.open(newline='',encoding='utf-8') as f: return list(csv.DictReader(f))
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
for name,rows in tables.items(): write(DATA/f'{name}.csv',rows)
files,procs,nets,regs=[read(DATA/f'Device{x}Events.csv') for x in ('File','Process','Network','Registry')]
# Q1: initial triage candidates. Original synthetic fixtures, not real portal output.
candidates=[x for x in procs if x['ActionType']=='ProcessCreated' and x['InitiatingProcessFileName'].lower()=='explorer.exe'
            and '\\downloads\\' in x['FolderPath'].lower() and x['FileName'].lower().endswith('.exe')]
assert len(candidates)==1
target=candidates[0]
def dt(x): return datetime.fromisoformat(x.replace('Z','+00:00'))
def match_actor(event, process):
    return (event['DeviceId'],event['InitiatingProcessId'],event['InitiatingProcessCreationTime']) == (
        process['DeviceId'],process['ProcessId'],process['ProcessCreationTime']) and dt(event['Timestamp'])>=dt(process['Timestamp'])
file_matches=[x for x in files if (x['DeviceId'],x['SHA1'],x['FolderPath'].lower())==
  (target['DeviceId'],target['SHA1'],target['FolderPath'].lower()) and 0 <= (dt(target['Timestamp'])-dt(x['Timestamp'])).total_seconds() <= 900]
network=[x for x in nets if match_actor(x,target)]
registry=[x for x in regs if match_actor(x,target) and x['RegistryKey'].lower().endswith('\\run') and x['RegistryValueData'].lower()==target['FolderPath'].lower()]
assert [x['ReportId'] for x in file_matches]==['101']
assert [x['ReportId'] for x in network]==['302','304']
assert [x['ReportId'] for x in registry]==['401']
assert not any(x['ReportId'] in ['303','305'] for x in network), 'Cross-device or reused PID false association'
for name,rows in [('E01_download',file_matches),('E02_execution',candidates),('E03_network',network),('E04_registry',registry)]:
    write(EVID/f'{name}.csv',rows)
timeline=[]
for rows,source,summary in [(file_matches,'DeviceFileEvents','Browser creates executable'),(candidates,'DeviceProcessEvents','Explorer starts executable'),
                          (network,'DeviceNetworkEvents','Successful outbound connection'),(registry,'DeviceRegistryEvents','Run-key value recorded')]:
    for x in rows: timeline.append(dict(Timestamp=x['Timestamp'],Source=source,ReportId=x['ReportId'],Observation=summary))
timeline.sort(key=lambda x:x['Timestamp'])
write(EVID/'E05_timeline.csv',timeline)
counts={k:len(v) for k,v in tables.items()}
summary={'data_origin':'Synthetic fixtures, generated locally; not exported from Microsoft Defender',
         'table_counts':counts,'total_records':sum(counts.values()),'candidate_processes':len(candidates),
         'matched_downloads':len(file_matches),'matched_network_events':len(network),'matched_registry_events':len(registry),
         'timeline_events':len(timeline),'same_pid_other_device_excluded':True,'reused_pid_same_device_excluded':True,
         'tested':'Python correlation assertions passed; KQL templates not executed in Defender'}
(EVID/'validation.json').write_text(json.dumps(summary,indent=2)+'\n')
# Images are original visualizations of the generated dataset, not portal screenshots.
try:
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':12})
    fig,ax=plt.subplots(figsize=(12,5.9),facecolor='#f6f8fb')
    ax.set_facecolor('#f6f8fb')
    colors=['#2563eb','#0f766e','#c2410c','#7c3aed','#c2410c']
    events=[dt(x['Timestamp']) for x in timeline]
    y=list(range(len(timeline)))[::-1]
    for i,(x,yy,row) in enumerate(zip(events,y,timeline)):
        ax.scatter(x,yy,s=170,color=colors[i],zorder=3)
        ax.hlines(yy,events[0],x,color='#cbd5e1',linewidth=1.7)
        ax.annotate(row['Observation']+'  |  #'+row['ReportId'],(x,yy),xytext=(12,0),textcoords='offset points',va='center',color='#0f172a')
    from datetime import timedelta
    ax.set_xlim(events[0]-timedelta(seconds=15),events[-1]+timedelta(minutes=3,seconds=45))
    ax.set_ylim(-.6,4.6);ax.set_yticks([]);ax.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
    ax.set_xlabel('Time (UTC)  |  15 Jan 2026');ax.grid(axis='x',linestyle=':',color='#cbd5e1')
    for spine in ax.spines.values(): spine.set_visible(False)
    fig.text(.06,.94,'Endpoint activity timeline',fontsize=23,fontweight='bold',color='#0f172a')
    fig.text(.06,.88,'SYNTHETIC DEMO  •  Correlated events on DEMO-WS-07',fontsize=12,color='#475569')
    fig.subplots_adjust(left=.06,right=.96,top=.82,bottom=.15)
    fig.savefig(EVID/'E06_timeline.png',dpi=170);plt.close(fig)
    fig, ax=plt.subplots(figsize=(11,5.5));fig.patch.set_facecolor('#f6f8fb');ax.set_facecolor('#f6f8fb')
    labels=['Download','Process','Network','Registry']; total=[3,5,5,2]; relevant=[1,1,2,1]
    pos=list(range(4));ax.barh(pos,total,color='#dbe4ef',height=.62,label='All rows')
    ax.barh(pos,relevant,color='#0f766e',height=.62,label='Correlated rows')
    for i,(n,m) in enumerate(zip(total,relevant)): ax.text(n+.10,i,f'{m} of {n}',va='center',fontweight='bold',color='#0f172a')
    ax.set_yticks(pos,labels);ax.invert_yaxis();ax.set_xlim(0,6.1);ax.set_xticks(range(7));ax.grid(axis='x',color='#e2e8f0',linestyle=':')
    ax.set_axisbelow(True);ax.legend(loc='lower right',frameon=False)
    for spine in ax.spines.values():spine.set_visible(False)
    fig.text(.06,.945,'Evidence correlation results',fontsize=22,fontweight='bold',color='#0f172a')
    fig.text(.06,.885,'SYNTHETIC DEMO  •  15 source records / 5 linked events',fontsize=12,color='#475569')
    fig.subplots_adjust(left=.19,right=.95,top=.81,bottom=.11)
    fig.savefig(EVID/'E07_correlation.png',dpi=170);plt.close(fig)
except ImportError:
    print('Optional matplotlib not installed; CSV and validation still generated.')
paths=sorted([*DATA.glob('*.csv'),*EVID.glob('*.csv'),*EVID.glob('*.json'),*EVID.glob('*.png')])
(EVID/'SHA256SUMS.txt').write_text(''.join(f'{digest(x)}  {x.relative_to(ROOT).as_posix()}\n' for x in paths))
print(json.dumps(summary,indent=2))
