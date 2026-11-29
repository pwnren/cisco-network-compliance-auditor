"""Regenerate the documented catalog from the rule engine (no external dependencies)."""
import csv
from pathlib import Path
from auditor import RULES
COLUMNS=['ID','Category','Severity','Control','Mode','NSA v1.2 section','Hardening baseline domain','Cisco guide section','STIG ID','Platform','Device role','Scored by default','OT caution','Framework topics','Guidance']
def rows():
    for r in RULES:
        yield [r.rule,r.category,r.severity,r.title,'Manual' if r.kind=='manual' else 'Informational' if r.kind=='info' else 'Configuration',r.nsa,r.baseline,r.cisco,r.stig,r.platform,r.role,'Y' if r.scored else 'N','Y' if r.ot else 'N',r.framework,r.remediation]
if __name__=='__main__':
    with (Path(__file__).parent/'controls.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(COLUMNS); w.writerows(rows())
