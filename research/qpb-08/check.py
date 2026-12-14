"""Offline consistency checks on sanitized measurements. No proof acceptance here."""
from pathlib import Path
import csv, hashlib, json, re, statistics, sys
root=Path(__file__).resolve().parent
ev=root/'evidence'
def read(name):
    return json.loads((ev/(name+'.json')).read_text())
def profile(name):
    r=read(name)
    return r.get('profile',r)
assert read('lineage')==json.loads((root.parent/'qpb-07/evidence/lineage.json').read_text())
assert read('lineage')['checks']==41
lean=(ev/'lean.log').read_text()
assert lean==(root.parent/'qpb-07/evidence/lean.log').read_text()
assert lean.count("'QPB07.")==8 and 'sorryAx' not in lean
assert read('native')['negative_controls']==393
c=read('compact')
assert c['canonical_bytes']==sum(read('lineage')['canonical_link_bytes'])==72070
assert c['packet_bytes']==51304 and c['negative_cases']==10
assert [b['n'] for b in c['batches']]==[1,2,4,8,16,32]
for label in ['fors','hmsg']:
    p=profile(label)
    assert p['relation_sha256']==profile('cpu-'+label)['relation_sha256']
    assert p['public_sha256']==profile('cpu-'+label)['public_sha256']
    assert read(label)['fixture_sha256']==read('native')['profiles'][0]['input_sha256']
for mode in ['cpu']+(['compare','cuda'] if '--gpu' in sys.argv else []):
    for label in ['ledger','fors','hmsg']:
        stem=mode+'-'+label
        p=profile(stem)
        ref=profile('cpu-'+label)
        assert p['status']=='PASS' and p['relation_sha256']==ref['relation_sha256']
        assert p['public_sha256']==ref['public_sha256']
        assert p['malformed_proofs_rejected']==3
        assert p['constraint_mutations_rejected']==(6 if label=='hmsg' else 7)
        assert p['proof_statement_mutations_rejected']==2*p['constraint_mutations_rejected']
        log=(ev/(stem+'.log')).read_text()
        assert log.count('device_bytes=')=={'cpu':0,'compare':3,'cuda':12}[mode]
        warm=list(map(int,re.findall(r'warm_prove_us=(\d+)',log)))
        assert len(warm)==(0 if mode=='compare' else 3)
        print(stem,p['proof_bytes'],p['prove_ms'],statistics.median(warm)/1000 if warm else '-')
ledger=profile('cpu-ledger')
for part in ['proof','public']:
    data=(ev/f'ledger.{part}.bin').read_bytes()
    assert hashlib.sha256(data).hexdigest()==ledger[part+'_sha256']
assert ledger['public_sha256']==c['statement_sha256']
hybrid=read('hybrid')
assert hybrid['rejected']==4
assert hybrid['wire_bytes']==c['packet_bytes']+hybrid['proof_bytes']
assert hybrid['proof_bytes']==ledger['proof_bytes']
print('saved bytes',72070-hybrid['wire_bytes'])
for name in ['batch']+(['slh'] if '--gpu' in sys.argv else []):
    rows=list(csv.DictReader((ev/(name+'.csv')).open()))
    assert len(rows)==18
    for n in [1,2,4,8,16,32]:
        samples=[float(r.get('cpu_ms') or r['total_ms']) for r in rows if int(r['n'])==n]
        assert len(samples)==3 and min(samples)>0
        print(name,n,statistics.median(samples))
