"""Offline Cisco IOS / IOS XE baseline checks. No device communication."""
import re, json, csv, html
from pathlib import Path
from dataclasses import dataclass, asdict, replace

NSA_URL = 'https://media.defense.gov/2022/Jun/15/2003018261/-1/-1/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF'
PLATFORM = 'Cisco IOS / IOS XE'
CISCO_URL = 'https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html'
XE_URL = 'https://sec.cloudapps.cisco.com/security/center/resources/IOS_XE_hardening'
CIS_URL = 'https://www.cisecurity.org/benchmark/cisco'
NIST_URL = 'https://csrc.nist.gov/pubs/sp/800/82/r3/final'
REF_URLS = [NSA_URL, CISCO_URL, XE_URL, CIS_URL, NIST_URL, 'https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final']
VERSION = '1.4.0'
SCORE_LABEL = 'Baseline Security Score'
DISCLAIMER = 'This application is an independent, open-source network configuration security assessment tool intended for educational purposes and authorized infrastructure assessments.\n\nThe application references publicly available industry and government security guidance. It is not affiliated with, sponsored by, endorsed by, or certified by Cisco Systems, the National Security Agency (NSA), the Center for Internet Security (CIS), or any other referenced organization.\n\nSecurity checks and scoring represent application-defined hardening criteria and do not constitute formal compliance certification against any third-party standard or benchmark.\n\nAll third-party trademarks and referenced materials belong to their respective owners. The MIT license applies only to the original application code and does not grant rights to third-party copyrighted materials.\n\nUsers are responsible for independently validating findings and remediation recommendations before implementing changes in production environments.'

@dataclass(frozen=True)
class Rule:
    rule: str
    category: str
    severity: str
    title: str
    nsa: str
    baseline: str
    remediation: str
    kind: str
    pattern: str = ''
    bad: str = ''
    cisco: str = ''
    stig: str = ''
    platform: str = 'Both'
    role: str = 'Both'
    scored: bool = True
    ot: bool = False
    framework: str = ''
    @property
    def reference(self):
        return ' | '.join(x for x in [f'NSA v1.2 §{self.nsa}' if self.nsa else '', f'Hardening baseline domain: {self.baseline}' if self.baseline else '', ('Cisco guide: '+self.cisco) if self.cisco else '', self.framework] if x)

@dataclass
class Finding:
    rule: str
    severity: str
    status: str
    description: str
    remediation: str
    category: str
    reference: str
    evidence: str
    nsa: str = ''
    baseline: str = ''
    cisco: str = ''
    stig: str = ''
    applicable_platform: str = 'Both'
    device_role: str = 'Both'
    scored: bool = True
    ot_caution: bool = False
    framework: str = ''
    evaluated_role: str = 'Unknown'

M='Management & services'; A='AAA & credentials'; L='Logging & time'; S='Layer 2 & interfaces'; R='Routing & segmentation'; O='Operational review'
MG='Management Plane Security'; LG='Logging & Auditing'; L2='Layer 2 Protection Controls'; SEG='Segmentation & Boundary Enforcement'
RULES=[]
def add(id,cat,sev,title,nsa,base,fix,kind='present',pattern='',bad=''):
    RULES.append(Rule(id,cat,sev,title,nsa,base,fix,kind,pattern,bad))
add('SSH-01',M,'High','Explicit SSH version 2','7.11.1',MG,'Verify supported SSH settings; use ip ssh version 2 where applicable.','present',r'ip ssh version 2',r'ip ssh version 1(?:\.99)?')
add('VTY-01',M,'Critical','Restrict inbound VTY transport','7.1, 7.11.1',MG,'Restrict each VTY range to SSH or none after validating console access.','vty_transport')
add('VTY-02',M,'High','Inbound management ACL','7.4, 7.11.1',MG,'Apply an approved management ACL to all remotely accessible VTY ranges; verify ACL contents and VRF behavior.','vty_acl')
add('VTY-03',M,'Medium','VTY idle timeout ≤ 5 minutes','7.5, 7.11.1',MG,'Review local timeout policy; exec-timeout 5 0 is an example.','vty_timeout')
add('VTY-04',M,'Medium','Disable outbound VTY transport','7.7','', 'If not operationally needed, configure transport output none on each VTY range.','vty_out')
add('HTTP-01',M,'High','Disable plain HTTP','7.1',MG,'If not required, use no ip http server; verify management dependencies.','present',r'no ip http server',r'ip http server')
add('HTTP-02',M,'Medium','Review HTTPS management access','7.11.2','', 'Verify HTTPS necessity, certificate, TLS policy and management ACL.','manual')
add('SVC-01',M,'Low','Disable PAD','7.9',MG,'Use no service pad where supported.','present',r'no service pad',r'service pad')
add('SVC-02',M,'Medium','Disable TCP small servers','7.9',MG,'Use no service tcp-small-servers where supported.','present',r'no service tcp-small-servers',r'service tcp-small-servers')
add('SVC-03',M,'Medium','Disable UDP small servers','7.9',MG,'Use no service udp-small-servers where supported.','present',r'no service udp-small-servers',r'service udp-small-servers')
add('SVC-04',M,'Medium','Remove TFTP server directives','7.1','', 'Remove unnecessary TFTP service definitions; use secure file transfer.','absent',r'tftp-server\s+.+')
add('SVC-05',M,'Medium','Review discovery protocol exposure','7.10',MG,'Verify CDP/LLDP are limited to trusted links; use no cdp enable / no lldp transmit/receive where appropriate.','manual')
add('SVC-06',M,'Low','TCP keepalive for management','7.6','', 'Review and enable inbound and outbound TCP keepalive if appropriate.','both',r'service tcp-keepalives-in',r'service tcp-keepalives-out')
add('SSH-02',M,'High','SSH key strength and algorithms','7.2, 7.11.1',MG,'Verify host key size and permitted SSH algorithms with operational commands and platform guidance.','manual')
add('SNMP-01',M,'High','No legacy SNMP communities','7.1, 7.8, 7.11.3',LG,'Migrate to SNMPv3 authPriv where supported; coordinate monitoring before removing legacy communities.','absent',r'snmp-server community\s+.+')
add('SNMP-02',M,'Medium','SNMPv3 privacy group','7.11.3',LG,'Verify SNMPv3 authPriv group, users, access ACLs and operational polling; users may not appear in running-config.','present',r'snmp-server group\s+\S+\s+v3\s+priv(?:\s+.*)?')
add('AAA-01',A,'High','AAA framework enabled','4.1, 4.2',MG,'Plan AAA migration and console fallback; verify aaa new-model is appropriate.','present',r'aaa new-model',r'no aaa new-model')
add('AAA-02',A,'High','Centralized authentication configuration','4.1, 4.2',MG,'Configure approved TACACS+ or RADIUS servers and group; verify reachability and fallback.','present',r'aaa authentication login\s+\S+\s+.*\bgroup\s+\S+.*')
add('AAA-03',A,'Medium','AAA exec authorization','4.3',MG,'Verify centralized exec authorization and fallback before changes.','present',r'aaa authorization exec\s+.+')
add('AAA-04',A,'Medium','AAA exec accounting','4.4',MG,'Configure approved exec accounting and verify records arrive.','present',r'aaa accounting exec\s+.+')
add('AAA-05',A,'Medium','Local authentication fallback','4.2',MG,'Review method-list ordering and secure emergency access.','present',r'aaa authentication login\s+\S+\s+.*\blocal(?:-case)?\s*$')
add('AAA-06',A,'Medium','Authentication attempt limits','4.6','', 'Review login block-for and SSH retry settings against local policy.','present',r'login block-for\s+\d+\s+attempts\s+\d+\s+within\s+\d+')
add('SECRET-01',A,'High','No weak local password directives','5.4',MG,'Review local accounts; migrate weak password storage to supported modern secret hashes and rotate exposed credentials.','weak')
add('SECRET-02',A,'Medium','AES reversible key encryption','5.4',MG,'Review platform support for password encryption aes and secure handling of the master key; this is not a substitute for secret hashing.','present',r'password encryption aes',r'no password encryption aes')
add('LOG-01',L,'Medium','Remote syslog destination','6.2',LG,'Configure approved log destinations and validate receipt.','present',r'logging (?:host\s+\S+|(?:\d{1,3}\.){3}\d{1,3})(?:\s+.*)?')
add('LOG-02',L,'Medium','Buffered logging','6.1, 6.3',LG,'Set local logging buffer size and severity per policy.','present',r'logging buffered(?:\s+.*)?',r'no logging buffered')
add('LOG-03',L,'Low','Log timestamps with milliseconds and timezone','6.3',LG,'Review service timestamps log datetime msec and show-timezone; align with local time policy.','present',r'service timestamps log datetime(?=.*\bmsec\b)(?=.*\bshow-timezone\b).*')
add('LOG-04',L,'Medium','Log successful and failed logins','6.3',LG,'Review login on-success log and login on-failure log.','both',r'login on-success log(?:\s+.*)?',r'login on-failure log(?:\s+.*)?')
add('LOG-05',L,'Medium','Configuration change logging','',MG,'Review archive / log config / logging enable and hidekeys; verify change log retention.','archive')
add('NTP-01',L,'Medium','At least two configured NTP servers','6.4','', 'Configure redundant approved time sources and verify synchronization.','ntp')
add('NTP-02',L,'Medium','NTP authentication configuration','6.4','', 'Verify authenticated time sources, trusted keys and operational status.','ntp_auth')
add('BANNER-01',M,'Low','Login notification banner','10.1','', 'Configure an organization-approved login banner and review its actual text.','banner')
add('STP-01',S,'Medium','Rapid PVST mode','',L2,'Verify spanning-tree mode rapid-pvst is appropriate; do not change mode without impact analysis.','present',r'spanning-tree mode rapid-pvst',r'spanning-tree mode (?:pvst|mst)')
add('STP-02',S,'Medium','Global PortFast default','',L2,'Review global PortFast default and interface roles before enabling.','present',r'spanning-tree portfast(?: edge)? default',r'no spanning-tree portfast(?: edge)? default')
add('STP-03',S,'High','Global BPDU Guard default','',L2,'Review spanning-tree portfast bpduguard default (or edge variant) and edge roles.','present',r'spanning-tree portfast(?: edge)? bpduguard default',r'no spanning-tree portfast(?: edge)? bpduguard default')
add('STP-04',S,'Medium','Root Guard placement','',L2,'Verify designated downstream boundaries and use root guard only where appropriate.','manual')
add('STP-05',S,'Medium','Loop Guard placement','',L2,'Verify loop guard placement on appropriate non-designated links.','manual')
add('L2-01',S,'Medium','UDLD aggressive configuration','',L2,'Review fiber interfaces and UDLD support; verify aggressive mode where appropriate.','present',r'udld aggressive')
add('L2-02',S,'Medium','LACP active-mode baseline','',L2,'Verify both ends of each bundle before changing EtherChannel mode.','lacp')
add('L2-03',S,'Medium','No dynamic switchport mode','9.1','', 'Set explicit access or trunk modes after verifying port roles.','dynamic')
add('L2-04',S,'Medium','Access port security configuration','9.2',L2,'Review endpoint roles, sticky MAC, maximum and violation action; do not enable blindly.','port_security')
add('L2-05',S,'Medium','Non-default trunk native VLAN','9.3','', 'Verify native VLAN matches peers and approved policy.','native')
add('L2-06',S,'Medium','Unused interfaces disabled','9.4','', 'Cross-check inventory, link state and unused VLAN assignments; shutdown only verified unused ports.','manual')
add('L2-07',S,'Medium','SPAN session authorization','9.5','', 'Review monitoring sessions and validate business justification.','manual')
add('L3-01',R,'Medium','Disable source routing','8.1','', 'Use no ip source-route where supported; verify effective setting.','present',r'no ip source-route',r'ip source-route')
add('L3-02',R,'Medium','Routing authentication','8.3','', 'Verify routing neighbors, key chains, authentication and approved algorithms.','manual')
add('L3-03',R,'High','VRF and trust-boundary policy','2.2, 2.4',SEG,'Review VRF routes, route leaking, ACLs, firewall paths and diagrams. Config presence is not isolation proof.','manual')
add('L3-04',R,'Medium','uRPF applicability','8.2','', 'Review routing symmetry and interface roles before selecting an anti-spoofing policy.','manual')
add('L3-05',R,'Medium','Proxy ARP policy','9.6','', 'Review routed interface roles and disable proxy ARP when not required.','manual')
add('OPS-01',O,'High','Supported software and hardware','3.3, 3.4','', 'Verify model, software version, advisory exposure and vendor support lifecycle.','manual')
add('OPS-02',O,'High','Configuration and image integrity','3.1, 3.2','', 'Verify trusted image hashes, boot variables and secure configuration backups.','manual')
add('OPS-03',O,'High','IT/OT network segmentation','2.1–2.5',SEG,'Review Purdue zones, IDMZ, explicit flows, firewall rules and network access controls.','manual')


# Additional original baseline predicates; presence is not operational proof.
def new(id,cat,sev,title,fix,kind='manual',pattern='',bad='',role='Both',scored=True,ot=False):
    RULES.append(Rule(id,cat,sev,title,'','',fix,kind,pattern,bad,role=role,scored=scored,ot=ot))
new('SVC-07',M,'Critical','Smart Install service disabled','Verify model/release support and Cisco advisory CVE-2018-0171; disable unused Smart Install, patch affected software.','present',r'no vstack',r'vstack(?: enable)?',role='Switch',ot=True)
new('HTTP-03',M,'High','HTTPS management disabled unless approved','Disable unused HTTPS; if needed, validate access restrictions, authentication and software fixes. See HTTP-04.','present',r'no ip http secure-server',r'ip http secure-server',ot=True)
new('HTTP-04',M,'Medium','Web management ACL and AAA','If web management is needed, configure approved access-class and AAA; verify ACL contents and TLS.','web',ot=True)
new('SVC-08',M,'Medium','BOOTP server disabled','Verify support; disable unused BOOTP service.','present',r'no ip bootp server',r'ip bootp server')
new('SVC-09',M,'Medium','Network configuration autoload disabled','Disable legacy network configuration loading when not required.','present',r'no service config',r'service config')
new('SVC-10',M,'Low','Ident service disabled','Disable identd where supported; absent commands may be defaults.','present',r'no ip identd',r'ip identd')
new('SVC-11',M,'Low','DNS lookup policy','Review DNS dependencies before disabling CLI DNS lookup; approved DNS may be necessary.','present',r'no ip domain[- ]lookup',r'ip domain[- ]lookup',scored=False)
new('SVC-12',M,'Low','MOP interface service disabled','Check platform and interface applicability; disable unused MOP.','interface_mop',ot=True)
new('SSH-03',M,'Medium','SSH timeout and retry limits','Review SSH timeout (1–60 seconds) and authentication retries (1–3); local policy thresholds; see AAA-06.','ssh_limits')
new('SSH-04',M,'Low','Secure file transfer policy','Verify SCP/SFTP or approved secure transfer; an enabled SCP server does not prove transfer policy. Review TFTP/FTP exposure.','manual')
new('MGMT-01',M,'Medium','Console and AUX line hardening','Review console AAA and idle timeout; disable unused AUX execution and inbound transport. Preserve emergency access.','console',ot=True)
new('MGMT-02',M,'Low','Management traffic source interfaces','Review source addresses for syslog, NTP, AAA and SNMP traps when these services are in use.','sources')
new('MGMT-03',M,'Medium','Dedicated management VRF or out-of-band access','Verify management isolation, routes, and emergency access.','manual')
new('SNMP-03',M,'High','SNMP access restrictions','Review ACL attachment for every community/group and verify contents; syntax variants require review.','snmp_acl',ot=True)
new('SNMP-04',M,'High','No read-write legacy SNMP community','Remove unnecessary RW access after validating monitoring dependencies.','absent',r'snmp-server community\s+\S+\s+.*\bRW\b.*',ot=True)
new('SECRET-03',A,'High','Modern enable secret without enable password','Use type 8/9 where supported; type 5 is legacy and type 7 reversible. Rotate weak credentials safely.','enable_secret',ot=True)
new('SECRET-04',A,'Informational','Legacy password obfuscation (defense in depth only)','Type 7 is reversible, not secure hashing. Never use this as evidence of strong credentials.','info',r'service password-encryption',scored=False)
new('AAA-07',A,'Medium','Local privileged account inventory','Review multiple privilege-15 accounts and shared account patterns; a single account does not establish compliance.','priv_accounts')
new('AAA-08',A,'Medium','Privileged command authorization','Verify required AAA commands 15 authorization and method order; maintain emergency access.','present',r'aaa authorization commands 15\s+.+',ot=True)
new('AAA-09',A,'High','Central authentication applied to management lines','Verify effective named/default login methods on console and each enabled VTY range; maintain emergency fallback.','aaa_lines',ot=True)
new('LOG-06',L,'Low','Remote logging severity policy','Verify configured trap threshold against local policy and collector capacity.','manual')
new('LOG-07',L,'Low','Syslog source interface','Verify source-interface selection and collector reachability.','present',r'logging source-interface\s+.+')
new('LOG-08',L,'Low','Console logging impact','Review console logging disabled or appropriately rate limited.','present',r'no logging console')
new('LOG-09',L,'Low','Debug timestamps configured','Configure debug timestamps per local policy.','present',r'service timestamps debug (?:datetime|uptime)(?:\s+.*)?')
new('NTP-03',L,'Medium','NTP access restrictions and master policy','Verify NTP access-group restrictions and whether a local master is authorized.','ntp_policy',ot=True)
new('L2-08',S,'Medium','DHCP snooping access VLANs','Verify VLAN scope, DHCP trust uplinks and bindings before enabling.','l2_vlan',r'ip dhcp snooping',r'ip dhcp snooping vlan (.+)',role='Switch',ot=True)
new('L2-09',S,'Medium','Dynamic ARP inspection access VLANs','Verify DHCP bindings, static ARP ACLs and trust boundaries before enabling.','l2_vlan',r'ip arp inspection vlan (.+)',role='Switch',ot=True)
new('L2-10',S,'Low','IP Source Guard policy','Verify endpoint addressing and bindings; use only where supported and approved.','edge',r'ip verify source(?:\s+.*)?',role='Switch',scored=False,ot=True)
new('L2-11',S,'Medium','Access port storm control','Review per-port broadcast storm-control thresholds with traffic baselines.','edge',r'storm-control broadcast level\s+.+',role='Switch',ot=True)
new('L2-12',S,'Medium','VTP transparent or off','Validate VLAN management and VTP domain before any mode changes.','present',r'vtp mode (?:transparent|off)',r'vtp mode (?:server|client)',role='Switch',ot=True)
new('L2-13',S,'Low','Avoid VLAN 1 for endpoints and management','Review VLAN 1 access ports, routed SVI and inventory of unused ports; confirm unused VLAN policy.','vlan1',role='Switch',ot=True)
new('L2-14',S,'Medium','802.1X / MAB access policy','Verify endpoint compatibility, authentication design and fail-open/closed policy.','manual',role='Switch',ot=True)
new('L3-06',R,'Medium','Routed interface IP feature hardening','Review redirects, unreachables, directed broadcasts and mask replies on routed interfaces; do not suppress required ICMP.','routed_hardening',ot=True)
new('L3-07',R,'Medium','FHRP authentication','Verify authentication per HSRP/VRRP/GLBP group and peer compatibility; support varies.','fhrp',ot=True)
new('L3-08',R,'Medium','Routing passive-interface policy','Review passive-interface default and intended exceptions for IGP adjacency.','passive',ot=True)
new('L3-09',R,'Medium','BGP peer hardening overview','Review peer-specific authentication, TTL, max-prefix and filters; see L3-09A–D.','protocol',r'router bgp\s+.+',scored=False,ot=True)
new('L3-09A',R,'Medium','BGP peer TTL protection','Review direct/multihop peer TTL security and applicability.','bgp',r'neighbor\s+\S+\s+ttl-security hops\s+\d+',ot=True)
new('L3-09B',R,'Medium','BGP maximum-prefix protection','Review peer and address-family max-prefix limits.','bgp',r'neighbor\s+\S+\s+maximum-prefix\s+.+',ot=True)
new('L3-09C',R,'Medium','BGP prefix filter policy','Review inbound/outbound prefix lists or route maps per peer and address family.','bgp',r'neighbor\s+\S+\s+(?:prefix-list|route-map|filter-list)\s+\S+\s+(?:in|out)',ot=True)
new('L3-09D',R,'Medium','BGP peer authentication','Review per-peer authentication and key management; values are not exported.','bgp',r'neighbor\s+\S+\s+password\s+.+',ot=True)
new('L3-10',R,'Low','Management path ACL hygiene','Manually review permit-any rules, deny logging, direction and ACL attachment.','manual',ot=True)
new('L3-11',R,'Medium','Control plane policing','Review platform-specific CoPP policy, classes and rates; test before changing.','manual',ot=True)
new('L3-12',R,'Low','IPv6 security policy','Review IPv6 use, RA Guard and extension-header handling with platform support.','manual',ot=True)
new('L3-13',R,'Low','Traffic flow visibility','Review NetFlow or equivalent telemetry and collection.','manual')
new('L3-02A',R,'Medium','OSPF authentication review','Review area/interface authentication, keys and peer compatibility.','protocol',r'router ospf(?:v3)?\s+.+',ot=True)
new('L3-02B',R,'Medium','EIGRP authentication review','Review classic/named mode authentication and key chains.','protocol',r'router eigrp\s+.+',ot=True)
new('OPS-04',O,'Medium','Configuration archive and retention','Review archive destinations, protection and retention; LOG-05 covers change logging.','manual')
new('OPS-05',O,'Low','Resilient configuration and trusted boot','Verify platform support, signed images, secure boot and recovery design.','manual')
new('OPS-06',O,'Low','Vendor security advisory process','Review Cisco PSIRT monitoring and patch/change management evidence.','manual')
new('OPS-07',O,'Informational','Password recovery policy','Disabling recovery can cause permanent loss of remote access. Evaluate policy; never apply automatically.','info',r'no service password-recovery(?:\s+.*)?',scored=False,ot=True)
new('BANNER-02',M,'Low','EXEC and MOTD banners','Review approved banner text and whether EXEC/MOTD banners are required.','banners')

new('HTTP-05',M,'High','IOS XE web UI advisory and patch review','Verify installed IOS XE release against Cisco PSIRT web UI advisories, including CVE-2023-20198; review approved management exposure.','manual',ot=True)
RULES[-1]=replace(RULES[-1],platform='IOS XE')

# Broad headings, not exact vendor checklist equivalence.
CISCO_GROUPS={
 'Management Plane': 'SSH-01 SSH-02 SSH-03 SSH-04 VTY-01 VTY-02 VTY-03 VTY-04 HTTP-01 HTTP-02 HTTP-03 HTTP-04 HTTP-05 SVC-01 SVC-02 SVC-03 SVC-04 SVC-05 SVC-06 SVC-08 SVC-09 SVC-10 SVC-12 MGMT-01 MGMT-02 MGMT-03 SNMP-01 SNMP-02 SNMP-03 SNMP-04 AAA-01 AAA-02 AAA-03 AAA-04 AAA-05 AAA-06 AAA-07 AAA-08 AAA-09 SECRET-01 SECRET-02 SECRET-03 SECRET-04 LOG-01 LOG-02 LOG-03 LOG-04 LOG-06 LOG-07 LOG-08 LOG-09 NTP-01 NTP-02 NTP-03 BANNER-01 BANNER-02 OPS-07',
 'Control Plane': 'L3-02 L3-02A L3-02B L3-06 L3-08 L3-09 L3-09A L3-09B L3-09C L3-09D L3-11',
 'Data Plane': 'L3-01 L3-03 L3-04 L3-05 L3-10 L3-12 L2-08 L2-09 L2-10 L2-11',
 'Secure Operations': 'LOG-05 OPS-01 OPS-02 OPS-04 OPS-05 OPS-06 L3-13'}
CISCO_MAP={id: heading for heading,ids in CISCO_GROUPS.items() for id in ids.split()}
for idx,r in enumerate(RULES):
    changes={}
    if r.rule in CISCO_MAP: changes['cisco']=CISCO_MAP[r.rule]
    if r.category==S: changes.update(role='Switch',ot=True)
    if r.rule in ('SECRET-02','SVC-06','L3-02'):
        changes.update(scored=False)
    if r.rule=='SECRET-02': changes.update(kind='info',severity='Informational')
    if r.rule=='SVC-06': changes.update(kind='info',severity='Informational')
    if r.rule=='VTY-03': changes['remediation']=r.remediation+' See MGMT-01 for console/AUX.'
    if r.rule=='AAA-05': changes.update(pattern=r'aaa authentication login\s+\S+\s+group\s+\S+.*\blocal(?:-case)?\s*$',remediation='Pass means a visible login method list begins with centralized authentication and ends with local fallback; verify emergency account restrictions, all applied method lists and access testing.')
    if r.rule=='L3-02': changes['remediation']=r.remediation+' See L3-02A/B, L3-07 and L3-09D.'
    if r.rule in ('OPS-03','L3-03','MGMT-03'): changes['framework']='NIST SP 800-82r3 / IEC 62443 (segmentation); NIST SP 800-53 SC'; changes['ot']=True
    elif r.category==A: changes['framework']='NIST SP 800-53 IA / AC'
    elif r.category==L: changes['framework']='NIST SP 800-53 AU'
    elif r.category==O: changes['framework']='NIST SP 800-53 CM'
    elif r.category in (S,R): changes['framework']='NIST SP 800-53 SC'
    if r.rule in ('VTY-01','VTY-02','AAA-01','AAA-02','AAA-03','AAA-05','L3-04','L3-05'): changes['ot']=True
    RULES[idx]=replace(r,**changes)

# Capture only top-level commands and indented blocks. Banner content is ignored.
def parse(text):
    top=[]; blocks=[]; cur=None; delim=None; banners=set()
    for i,raw in enumerate(text.splitlines(),1):
        s=raw.strip()
        if delim is not None:
            if delim in s: delim=None
            continue
        m=re.match(r'^banner\s+(\S+)\s+(.+)$',s,re.I) if not raw[:1].isspace() else None
        if m:
            value=m[2]; d='^C' if value.startswith('^C') else value[0]
            banners.add(m[1].lower()); delim=None if d in value[len(d):] else d
            cur=None; continue
        if not s or s.startswith('!'):
            if s.startswith('!') and not raw[:1].isspace(): cur=None
            continue
        if not raw[:1].isspace():
            top.append((i,s)); cur=(s,i,[]); blocks.append(cur)
        elif cur is not None: cur[2].append((i,s))
    return top,blocks,banners

def matches(lines,pat): return [i for i,s in lines if re.fullmatch(pat,s,re.I)]
def ev(lines): return 'Config line(s): '+', '.join(map(str,sorted(set(lines))[:30])) if lines else 'No conclusive explicit evidence in supplied configuration.'

def audit(config, platform=PLATFORM, selected=None, device_role="Unknown"):
    if platform not in (PLATFORM,'IOS / IOS-XE','IOS','IOS XE'): raise ValueError('Only Cisco IOS / IOS XE is supported.')
    if not config.strip(): raise ValueError('Empty configuration.')
    top,blocks,banners=parse(config)
    if not any(re.match(r'(?:hostname|version|interface|line vty|aaa|ip ssh|snmp-server|ntp server|logging)\b',s,re.I) for _,s in top):
        raise ValueError('No recognizable Cisco IOS configuration commands found.')
    if any(re.match(r'(?:feature\s+|!Command:|vrf context\s+)',s,re.I) for _,s in top) or re.search(r'(?im)^!\s*(?:device:.*Arista|Command: show running-config)',config):
        raise ValueError('Possible unsupported platform; use Cisco IOS / IOS XE only.')
    complete=bool(matches(top,r'version\s+.+') and matches(top,r'end'))
    selected=set(selected) if selected is not None else {r.rule for r in RULES}
    vty=[b for b in blocks if re.match(r'line vty\b',b[0],re.I)]
    interfaces=[b for b in blocks if re.match(r'interface\s+',b[0],re.I)]
    if device_role not in ('Unknown','Switch','Router'): raise ValueError('Invalid device role')
    if device_role=='Unknown' and any(matches(c,r'switchport(?:\s+.*)?') for _,_,c in interfaces): device_role='Switch'
    results=[]
    for r in RULES:
        if r.rule not in selected: continue
        status='Review'; lines=[]; detail=''; k=r.kind
        if r.platform!='Both' and platform in ('IOS','IOS XE') and r.platform!=platform: status='N/A'; detail='Selected platform does not match.'
        elif r.role!='Both' and device_role!='Unknown' and r.role!=device_role: status='N/A'; detail='Selected device role does not match.'
        elif r.role!='Both' and device_role=='Unknown' and r.kind!='manual': status='Review'; detail='Device role unknown; select the device role or confirm platform support.'
        elif k=='info':
            lines=matches(top,r.pattern) if r.pattern else []
            if r.rule=='SVC-06': lines+=matches(top,r.bad)
            detail='Informational only; excluded from score. Explicit directive '+('found.' if lines else 'not found.')
        elif k=='present':
            good=matches(top,r.pattern); bad=matches(top,r.bad) if r.bad else []
            status='Fail' if bad else 'Pass' if good else 'Review'; lines=bad or good
            if r.rule=='HTTP-03' and bad and not good:
                status='Review'; detail='HTTPS is enabled; confirm business approval, ACL, AAA and software fixes (HTTP-04). '
        elif k=='both':
            a=matches(top,r.pattern); b=matches(top,r.bad); lines=a+b; status='Pass' if a and b else 'Review'
        elif k=='absent':
            lines=matches(top,r.pattern); status='Fail' if lines else 'Pass' if complete else 'Review'; detail='No matching prohibited directive found; verify complete configuration and effective state.' if not lines else ''
        elif k=='manual': detail='Manual review required; configuration alone cannot establish this control.'
        elif k=='banner': status='Pass' if 'login' in banners else 'Review'; detail='Banner presence only; wording requires manual verification.'
        elif k=='weak':
            candidates=[(i,s) for i,s in top if re.match(r'(?:username\s+\S+\s+.*\b(?:password|secret)\s+|enable (?:password|secret)\s+)',s,re.I)]
            for i,s in candidates:
                if re.search(r'\bpassword\s+',s,re.I) or re.search(r'\bsecret\s+(?!(?:8|9)\s+)',s,re.I): lines.append(i)
            status='Fail' if lines else 'Pass' if candidates else 'Review'; detail='Local password directives only; credential values are never exported.'
        elif k=='archive':
            a=[b for b in blocks if b[0].lower()=='archive']; lines=[i for _,_,c in a for i,s in c if s.lower()=='logging enable']; status='Pass' if lines else 'Review'; detail='Verify archive log config context, hidekeys and retention.'
        elif k=='ntp':
            servers=[(i,s.split()[2]) for i,s in top if re.match(r'ntp server\s+\S+',s,re.I)]; lines=[i for i,_ in servers]; status='Pass' if len({v.lower() for _,v in servers})>=2 and all(v.lower()!='vrf' for _,v in servers) else 'Review'; detail='VRF-qualified server syntax requires manual review.' if any(v.lower()=='vrf' for _,v in servers) else ''
        elif k=='ntp_auth':
            enable=matches(top,r'ntp authenticate'); keys=matches(top,r'ntp authentication-key\s+.+'); trusted=matches(top,r'ntp trusted-key\s+.+'); srv=matches(top,r'ntp server\s+.+\bkey\s+\d+(?:\s+.*)?'); lines=enable+keys+trusted+srv; status='Review'; detail='Verify key identifiers match every time source; configuration presence is not proof of authentication.'
            if matches(top,r'no ntp authenticate'): status='Fail'; lines=matches(top,r'no ntp authenticate')
        elif k.startswith('vty_'):
            states=[]
            for name,i,cmds in vty:
                def values(prefix): return [(n,s[len(prefix):].strip().lower()) for n,s in cmds if s.lower().startswith(prefix)]
                t=values('transport input ')
                if k=='vty_transport':
                    if not t: state='Review'
                    elif any(v not in ('ssh','none') for _,v in t): state='Fail'
                    else: state='Pass'
                    lines.extend(n for n,_ in t)
                elif t and all(v=='none' for _,v in t): state='N/A'
                elif k=='vty_acl':
                    acl=matches(cmds,r'(?:ipv6\s+)?access-class\s+\S+\s+in(?:\s+.*)?'); lines+=acl; state='Pass' if acl else 'Review'
                elif k=='vty_out':
                    vals=values('transport output '); lines.extend(n for n,_ in vals); state='Review' if not vals else 'Pass' if all(v=='none' for _,v in vals) else 'Fail'
                else:
                    vals=values('exec-timeout '); lines.extend(n for n,_ in vals); state='Review'
                    for _,v in vals:
                        if re.fullmatch(r'\d+(?:\s+\d+)?',v):
                            nums=list(map(int,v.split())); seconds=nums[0]*60+(nums[1] if len(nums)>1 else 0); state='Pass' if 0<seconds<=300 else 'Fail'
                states.append(state)
            status='Fail' if 'Fail' in states else 'Review' if not states or 'Review' in states else 'Pass' if 'Pass' in states else 'N/A'; detail=f'{len(vty)} visible VTY range(s); verify all lines, defaults and access policy.'
        elif k in ('lacp','dynamic','port_security','native'):
            states=[]
            for name,i,cmds in interfaces:
                if k=='lacp':
                    found=matches(cmds,r'channel-group\s+\d+\s+mode\s+\S+(?:\s+.*)?'); good=matches(cmds,r'channel-group\s+\d+\s+mode active(?:\s+.*)?');
                    if found: states.append('Pass' if found==good else 'Fail'); lines+=found
                elif k=='dynamic':
                    found=matches(cmds,r'switchport mode dynamic\s+.*'); explicit=matches(cmds,r'switchport mode (?:access|trunk)');
                    if found: states.append('Fail'); lines+=found
                    elif explicit: states.append('Pass'); lines+=explicit
                elif k=='port_security' and matches(cmds,r'switchport mode access') and not matches(cmds,r'shutdown'):
                    found=matches(cmds,r'switchport port-security'); states.append('Pass' if found else 'Review'); lines+=found or [i]
                elif k=='native' and matches(cmds,r'switchport mode trunk'):
                    found=matches(cmds,r'switchport trunk native vlan\s+\d+'); bad=matches(cmds,r'switchport trunk native vlan 1'); states.append('Fail' if bad else 'Pass' if found else 'Review'); lines+=found or [i]
            status='Fail' if 'Fail' in states else 'Review' if not states or 'Review' in states else 'Pass'; detail=f'{len(states)} explicit applicable interface(s) examined; verify implicit defaults, topology and platform support.'
        else:
            from extended_checks import evaluate
            status,lines,detail=evaluate(r,top,blocks,banners,complete)
        if r.ot: detail += ' OT caution: validate impact, maintenance window and rollback before changes.'
        results.append(Finding(r.rule,r.severity,status,r.title,r.remediation,r.category,r.reference,ev(lines)+(' '+detail if detail else ''),r.nsa,r.baseline,r.cisco,r.stig,r.platform,r.role,r.scored,r.ot,r.framework,device_role))
    return results

def score(rows):
    weights={'Critical':5,'High':4,'Medium':3,'Low':1,'Informational':0}
    assessed=[r for r in rows if r.status in ('Pass','Fail') and r.scored and weights[r.severity]>0]; total=sum(weights[r.severity] for r in assessed)
    return round(100*sum(weights[r.severity] for r in assessed if r.status=='Pass')/total) if total else None

def export(path, records):
    path=Path(path); cols=['device','platform','rule','category','severity','status','description','evidence','reference','remediation','nsa','baseline','cisco','stig','applicable_platform','device_role','evaluated_role','scored','ot_caution','framework']
    if path.suffix.lower()=='.json': path.write_text(json.dumps({'scope':'Selected controls only; not certified compliance','version':VERSION,'references':REF_URLS,'score_label':SCORE_LABEL,'disclaimer':DISCLAIMER,'findings':records},indent=2),encoding='utf-8')
    elif path.suffix.lower()=='.csv':
        with path.open('w',newline='',encoding='utf-8-sig') as f:
            w=csv.DictWriter(f,fieldnames=cols+['disclaimer']); w.writeheader()
            for row in records: w.writerow({**{k:("'"+v if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')) else v) for k,v in row.items() if k in cols}, 'disclaimer':DISCLAIMER})
    elif path.suffix.lower()=='.html':
        body=''.join('<tr class="'+html.escape(r['status'])+'">'+''.join('<td>'+html.escape(str(r.get(c,'')))+'</td>' for c in cols)+'</tr>' for r in records)
        path.write_text('<!doctype html><meta charset="utf-8"><title>Cisco configuration audit</title><style>body{font:14px system-ui;margin:28px;color:#172033}table{border-collapse:collapse}td,th{padding:8px;border:1px solid #ddd;text-align:left;vertical-align:top}th{background:#e2e8f0}.Fail{background:#fee2e2}.Review{background:#fef3c7}.Pass{background:#dcfce7}</style><h1>Cisco configuration audit v1.4.0</h1><p>Selected controls only. Review items are unresolved. Passing checks do not establish compliance. Baseline Security Score is application-defined.</p><h2>Disclaimer</h2>'+''.join('<p>'+html.escape(p)+'</p>' for p in DISCLAIMER.split('\n\n'))+'<p><a href="'+NSA_URL+'">NSA guide</a> | <a href="'+CISCO_URL+'">Cisco guide</a> | <a href="'+CIS_URL+'">CIS benchmarks (general resource)</a></p><table><tr>'+''.join('<th>'+c+'</th>' for c in cols)+'</tr>'+body+'</table>',encoding='utf-8')
    else: raise ValueError('Choose HTML, CSV or JSON.')
