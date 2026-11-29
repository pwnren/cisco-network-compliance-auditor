"""Conservative additional IOS predicates; no raw command values in evidence."""
import re
from auditor import matches

def evaluate(r,top,blocks,banners,complete):
    k=r.kind; lines=[]; status='Review'; detail='Verify effective configuration and local policy.'
    def m(p): return matches(top,p)
    def result(states):
        return 'Fail' if 'Fail' in states else 'Review' if not states or 'Review' in states else 'Pass' if 'Pass' in states else 'N/A'
    interfaces=[b for b in blocks if b[0].lower().startswith('interface ')]
    edge=[b for b in interfaces if matches(b[2],r'switchport mode access') and not matches(b[2],r'shutdown')]
    if k=='web':
        active=m(r'ip http (?:secure-)?server'); disabled=m(r'no ip http (?:secure-)?server')
        acl=m(r'ip http access-class\s+.+'); aaa=m(r'ip http authentication aaa(?:\s+.*)?'); lines=active+acl+aaa+disabled
        if active: status='Pass' if acl and aaa else 'Fail' if complete or m(r'ip http authentication (?!aaa\b).+') else 'Review'
        elif len(disabled)==2: status='N/A'
        detail='Explicit service and ACL/AAA presence only; verify approved exposure and ACL contents.'
    elif k=='ssh_limits':
        states=[]
        for pat,maxval in [(r'ip ssh time-out (\d+)',60),(r'ip ssh authentication-retries (\d+)',3)]:
            vals=[(i,int(v.group(1))) for i,s in top if (v:=re.fullmatch(pat,s,re.I))]; lines += [i for i,_ in vals]; states.append('Review' if not vals else 'Pass' if all(1<=v<=maxval for _,v in vals) else 'Fail')
        status=result(states)
    elif k=='interface_mop':
        states=[]
        for name,i,c in interfaces:
            bad=matches(c,r'mop enabled'); good=matches(c,r'no mop enabled'); lines+=bad+good
            if bad or good: states.append('Fail' if bad else 'Pass')
        status='Fail' if 'Fail' in states else 'Review'; detail='Explicit MOP directives only; confirm unsupported interfaces and defaults.'
    elif k=='console':
        states=[]
        for name,i,c in blocks:
            if re.match(r'line (?:con(?:sole)?|aux)\b',name,re.I):
                if name.lower().startswith('line aux'):
                    good=matches(c,r'no exec'); trans=matches(c,r'transport input none'); bad=matches(c,r'exec|transport input (?!none$).+'); lines+=good+trans+bad; states.append('Fail' if bad else 'Pass' if good and trans else 'Review')
                else:
                    vals=[(n,list(map(int,v.groups(default='0')))) for n,s in c if (v:=re.fullmatch(r'exec-timeout (\d+)(?: (\d+))?',s,re.I))]; lines += [n for n,_ in vals]; auth=matches(c,r'login authentication\s+\S+'); lines+=auth; states.append('Fail' if any(not 0<a*60+b<=600 for _,(a,b) in vals) else 'Pass' if vals and auth else 'Review')
        status=result(states)
    elif k=='sources':
        for service,pat in [(r'logging host\s+.+',r'logging source-interface\s+.+'),(r'ntp server\s+.+',r'ntp source\s+.+'),(r'(?:tacacs|radius) server\s+.+',r'ip (?:tacacs|radius) source-interface\s+.+'),(r'snmp-server host\s+.+',r'snmp-server (?:trap-source|source-interface traps)\s+.+')]:
            if m(service): lines+=m(pat)
        detail='Source-interface evidence only; review each enabled management service individually.'
    elif k=='snmp_acl':
        states=[]
        for i,s in top:
            if re.match(r'snmp-server community\s+',s,re.I):
                lines.append(i); states.append('Review' if re.search(r'\b(?:RO|RW)\s+\S+',s,re.I) else 'Fail' if re.fullmatch(r'snmp-server community\s+\S+(?:\s+(?:RO|RW))?',s,re.I) else 'Review')
            elif re.match(r'snmp-server group\s+',s,re.I): lines.append(i); states.append('Review')
        status='Fail' if 'Fail' in states else 'N/A' if not states and m(r'no snmp-server') else 'Review'
        detail='Check every ACL attachment and contents; complex community/group syntax requires review.'
    elif k=='enable_secret':
        bad=m(r'enable password\s+.+'); good=m(r'enable secret\s+(?:level 15\s+)?[89]\s+.+'); weak=[i for i,s in top if re.fullmatch(r'enable secret\s+.+',s,re.I) and i not in good]; lines=bad+good+weak; status='Fail' if bad or weak else 'Pass' if good else 'Review'
    elif k=='priv_accounts':
        lines=m(r'username\s+\S+\s+.*\bprivilege 15\b.*'); detail=f'{len(lines)} visible privilege-15 account directive(s); review authorization and shared accounts.'
    elif k=='aaa_lines':
        central={v.group(1).lower() for _,s in top if (v:=re.fullmatch(r'aaa authentication login (\S+) group\s+\S+(?:\s+.*)?',s,re.I))}; states=[]
        for name,i,c in blocks:
            if not re.match(r'line (?:vty|con(?:sole)?)\b',name,re.I): continue
            if name.lower().startswith('line vty') and matches(c,r'transport input none'): continue
            vals=[(n,v.group(1).lower()) for n,s in c if (v:=re.fullmatch(r'login authentication (\S+)',s,re.I))]; lines += [n for n,_ in vals]
            local=matches(c,r'login local(?:-case)?'); lines+=local
            states.append('Fail' if local else 'Pass' if vals and all(v in central for _,v in vals) else 'Review')
        status=result(states)
    elif k=='ntp_policy':
        lines=m(r'ntp access-group\s+.+')+m(r'ntp master(?:\s+.*)?'); detail='Verify ACL contents, NTP roles and authorization of any master; no universal pass/fail policy.'
    elif k=='l2_vlan':
        def vlans(spec):
            result=set()
            for part in spec.replace(' ','').split(','):
                if not re.fullmatch(r'\d+(?:-\d+)?',part): return None
                ns=list(map(int,part.split('-'))); a,b=ns[0],ns[-1]
                if not 1<=a<=b<=4094:return None
                result.update(range(a,b+1))
            return result
        if k=='l2_vlan':
            scope_pat=r.bad if r.rule=='L2-08' else r.pattern; covered=set(); unknown=False
            for i,s in top:
                if (v:=re.fullmatch(scope_pat,s,re.I)):
                    lines.append(i); parsed=vlans(v.group(1)); unknown |= parsed is None; covered.update(parsed or set())
            access=set()
            for _,i,c in edge:
                for n,s in c:
                    if (v:=re.fullmatch(r'switchport access vlan (\d+)',s,re.I)): access.add(int(v.group(1)))
            neg=m(r'no ip dhcp snooping') if r.rule=='L2-08' else []; lines+=neg
            status='Fail' if neg and access else 'Pass' if access and access<=covered and not unknown and (r.rule!='L2-08' or m(r.pattern)) else 'Review'
            detail=f'{len(access)} explicit access VLAN(s), {len(covered)} configured inspection VLAN(s); review trust ports and implicit VLANs.'
    elif k=='edge':
        states=[]
        for _,i,c in edge:
            found=matches(c,r.pattern); lines+=found or [i]; states.append('Pass' if found else 'Review')
        status=result(states)
    elif k=='vlan1':
        for name,i,c in interfaces:
            if matches(c,r'shutdown'): continue
            if matches(c,r'switchport access vlan 1') or (name.lower()=='interface vlan1' and matches(c,r'ip address\s+.+')): lines.append(i)
        status='Fail' if lines else 'Review'; detail='Explicit VLAN 1 endpoint/SVI evidence only; implicit VLAN and unused-port policy require review.'
    elif k=='routed_hardening':
        for _,i,c in interfaces:
            if matches(c,r'ip address\s+.+'):
                lines+=matches(c,r'(?:no )?ip (?:redirects|unreachables|directed-broadcast|mask-reply)(?:\s+.*)?')
        detail='Routed interface evidence only; policy varies. Avoid indiscriminate ICMP suppression.'
        if any(matches(c,r'ip directed-broadcast(?:\s+.*)?') for _,_,c in interfaces): status='Fail'
    elif k=='fhrp':
        for _,_,c in interfaces: lines+=matches(c,r'(?:standby|vrrp|glbp)\s+.+')
        status='N/A' if complete and not lines else 'Review'
    elif k=='passive':
        for name,i,c in blocks:
            if re.match(r'router (?:ospf|eigrp|rip|isis)\b',name,re.I): lines+=matches(c,r'(?:no )?passive-interface\s+.+') or [i]
        status='N/A' if complete and not lines else 'Review'
    elif k in ('protocol','bgp'):
        routers=[b for b in blocks if re.fullmatch(r.pattern if k=='protocol' else r'router bgp\s+.+',b[0],re.I)]
        lines=[i for _,i,_ in routers] if k=='protocol' else [n for _,_,c in routers for n in matches(c,r.pattern)]
        status='N/A' if complete and not routers else 'Review'; detail='Review all peers, interface/area or address-family context; presence alone is not compliance.'
    elif k=='banners':
        status='Pass' if {'exec','motd'}<=banners else 'Review'; detail='Banner presence only; verify actual wording and policy.'
    return status,lines,detail
