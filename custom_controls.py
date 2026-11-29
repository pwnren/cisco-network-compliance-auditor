"""Local custom policy definitions; never store imported configurations here."""
import json
import re
import uuid
from pathlib import Path
from dataclasses import dataclass, asdict
from auditor import Finding, parse, matches, ev

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Informational')
MODES = ('Require all commands', 'Prohibit any command', 'Manual review')
SCOPES = ('Global commands', 'All parsed commands')
POLICY_PATH = Path.home() / '.cisco-compliance-auditor' / 'custom-controls.json'

@dataclass(frozen=True)
class CustomControl:
    rule: str
    name: str
    severity: str
    mode: str
    scope: str
    commands: str
    remediation: str
    enabled: bool = True

    @classmethod
    def create(cls, name, severity, mode, scope, commands='', remediation='', enabled=True, rule=None):
        name = name.strip()
        commands = '\n'.join(x.strip() for x in commands.splitlines() if x.strip())
        if not name or len(name) > 150: raise ValueError('Enter a control name (1–150 characters).')
        if severity not in SEVERITIES or mode not in MODES or scope not in SCOPES: raise ValueError('Invalid severity, mode or scope.')
        if mode != 'Manual review' and not commands: raise ValueError('Enter at least one command, or select Manual review.')
        if len(commands)>10000 or len(remediation)>4000: raise ValueError('Control text is too long.')
        if not isinstance(enabled,bool): raise ValueError('Enabled must be true or false.')
        if rule is not None and not re.fullmatch(r'CUSTOM-[A-F0-9]{12}',rule): raise ValueError('Invalid custom control ID.')
        return cls(rule or 'CUSTOM-'+uuid.uuid4().hex[:12].upper(), name, severity, mode, scope, commands, remediation.strip(), enabled)


def normalize(s): return ' '.join(s.split()).casefold()


def audit_custom(config, controls):
    top, blocks, _ = parse(config)
    complete = bool(matches(top,r'version\s+.+') and matches(top,r'end'))
    findings=[]
    for c in controls:
        if not c.enabled: continue
        lines = top if c.scope == SCOPES[0] else top + [line for _,_,body in blocks for line in body]
        required = {normalize(s) for s in c.commands.splitlines() if s.strip()}
        matched = [(i,normalize(s)) for i,s in lines if normalize(s) in required]
        seen = {s for _,s in matched}
        if c.mode == MODES[2]:
            status='Review'; detail='Manual review required.'; matched=[]
        elif c.mode == MODES[0]:
            missing=len(required-seen)
            status='Pass' if not missing else 'Fail' if complete else 'Review'
            detail=f'{len(seen)}/{len(required)} required exact command(s) found. Missing: {missing}.'
        else:
            status='Fail' if seen else 'Pass' if complete else 'Review'
            detail=f'{len(seen)} prohibited exact command(s) found.'
        if c.mode != MODES[2]: detail += ' Presence/absence only; verify context, effective state and capture completeness.'
        findings.append(Finding(c.rule,c.severity,status,c.name,c.remediation or 'Review against your local security policy.','Custom audit controls','User-defined local policy',ev([i for i,_ in matched])+' '+detail))
    return findings


def load_controls(path=POLICY_PATH):
    if not path.exists(): return []
    data=json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data,list): raise ValueError('Custom policy must be a list.')
    controls=[CustomControl.create(**item) for item in data]
    if len({c.rule for c in controls})!=len(controls): raise ValueError('Duplicate custom control IDs.')
    return controls


def save_controls(controls,path=POLICY_PATH):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps([asdict(c) for c in controls],indent=2),encoding='utf-8')
    tmp.replace(path)
