"""Run with python3 test/cli-json.py [build-directory] after make."""

import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


build = Path(sys.argv[1] if len(sys.argv) > 1 else '.').resolve()


def query(command, *, client='birdc', restricted=False, rc=0):
    args = [build / client, '-s', ctl]
    if restricted:
        args.append('-r')
    result = subprocess.run(args + [command], stdout=subprocess.PIPE, timeout=10)
    assert result.returncode == rc, result.stdout
    return json.loads(result.stdout)


def check():
    status = query('show status | DISPLAY JSON', restricted=True)
    assert status['status']['router_id'] == '192.0.2.1'
    assert status['ok'] is True and status['message'] == 'OK'
    # Suffix glued to the command and without spaces still works
    assert query('show status|json')['ok'] is True

    # show memory
    mem = query('show memory | json')
    assert mem['ok'] is True and mem['message'] == 'OK'
    assert mem['memory']['total']['effective'] > 0
    assert mem['memory']['pages']['page_size'] > 0

    # show symbols
    syms = query('show symbols | json')
    assert syms['ok'] is True
    sym_map = {s['name']: s['type'] for s in syms['symbols']}
    assert sym_map['master4'] == 'routing table'
    assert sym_map['fixture'] == 'protocol'
    one_sym = query('show symbols master4 | json')
    assert one_sym['ok'] is True and one_sym['symbols'] == [{'name': 'master4', 'type': 'routing table'}]

    # show interfaces & summary
    ifaces = query('show interfaces | json')
    assert ifaces['ok'] is True and isinstance(ifaces['interfaces'], list)
    assert len(ifaces['interfaces']) >= 1
    lo = next(i for i in ifaces['interfaces'] if i['loopback'])
    assert lo['state'] == 'up' and lo['mtu'] > 0 and isinstance(lo['addresses'], list)
    ifsum = query('show interfaces summary | json')
    assert ifsum['ok'] is True and any(i['name'] == lo['name'] for i in ifsum['interfaces'])

    # show protocols & show protocols all (including pipe)
    protos = query('show protocols | json')
    assert protos['ok'] is True
    pmap = {p['name']: p for p in protos['protocols']}
    assert pmap['fixture']['protocol'] == 'Static' and pmap['fixture']['state'] == 'up'
    assert pmap['p1']['protocol'] == 'Pipe'
    protos_all = query('show protocols all | display json')
    assert protos_all['ok'] is True
    pamap = {p['name']: p for p in protos_all['protocols']}
    assert pamap['fixture']['channels'][0]['routes']['imported'] == 5000
    assert pamap['p1']['channels'][0]['peer_table'] == 'alt4'
    no_proto = query('show protocols "nonexistent_pattern_*" | json', rc=1)
    assert no_proto['ok'] is False and 'No protocols match' in no_proto['message']

    # show static
    st = query('show static | json')
    assert st['ok'] is True
    smap = {p['protocol']: p['routes'] for p in st['protocols']}
    assert len(smap['fixture']) == 5000
    assert smap['alternate'][0]['dest'] == 'prohibited'

    # show bfd sessions
    bfd = query('show bfd sessions | json')
    assert bfd['ok'] is True
    assert bfd['protocols'][0]['protocol'] == 'bfd1' and bfd['protocols'][0]['sessions'] == []

    # show mpls ranges
    mpls = query('show mpls ranges | json')
    assert mpls['ok'] is True
    dom = next(d for d in mpls['domains'] if d['name'] == 'mdom')
    rng = next(r for r in dom['ranges'] if r['name'] == 'r1')
    assert rng['start'] == 100 and rng['length'] == 100 and rng['end'] == 200

    # show radv interfaces
    radv = query('show radv interfaces | json')
    assert radv['ok'] is True and radv['protocols'][0]['protocol'] == 'radv1'
    assert isinstance(radv['protocols'][0]['interfaces'], list)

    # show rip interfaces & neighbors
    rip_if = query('show rip interfaces | json')
    assert rip_if['ok'] is True and rip_if['protocols'][0]['protocol'] == 'rip1'
    assert isinstance(rip_if['protocols'][0]['interfaces'], list)
    rip_nb = query('show rip neighbors | json')
    assert rip_nb['ok'] is True and rip_nb['protocols'][0]['neighbors'] == []

    # show babel interfaces, neighbors, entries, routes
    for sub, key in [('interfaces', 'interfaces'), ('neighbors', 'neighbors'),
                     ('entries', 'entries'), ('routes', 'routes')]:
        bab = query(f'show babel {sub} | json')
        assert bab['ok'] is True and bab['protocols'][0]['protocol'] == 'babel1'
        assert isinstance(bab['protocols'][0][key], list)

    # show ospf, neighbors, interface, lsadb
    ospf = query('show ospf | json')
    assert ospf['ok'] is True and ospf['protocols'][0]['protocol'] == 'ospf1'
    assert ospf['protocols'][0]['areas'][0]['backbone'] is True
    ospf_nb = query('show ospf neighbors | json')
    assert ospf_nb['ok'] is True and ospf_nb['protocols'][0]['neighbors'] == []
    ospf_if = query('show ospf interface | json')
    assert ospf_if['ok'] is True and isinstance(ospf_if['protocols'][0]['interfaces'], list)
    assert any(i['stub'] is True for i in ospf_if['protocols'][0]['interfaces'])
    lsadb = query('show ospf lsadb | json')
    assert lsadb['ok'] is True and lsadb['protocol'] == 'ospf1'
    assert isinstance(lsadb['lsas'], list)
    for sub in ('state', 'state all', 'topology', 'topology all'):
        st_ospf = query(f'show ospf {sub} | json')
        assert st_ospf['ok'] is True and st_ospf['protocol'] == 'ospf1'
        assert isinstance(st_ospf['areas'], list)

    # show route (all, stats, count, exact, missing, parse error, restricted)
    doc = query('show route all stats | display json')
    assert doc['command'] == 'show route all stats'
    assert doc['ok'] is True and doc['totals']['routes'] == 5002
    tables = {t['name']: t for t in doc['tables']}
    routes = tables['master4']['routes']
    assert len(routes) == tables['master4']['stats']['shown'] == 5001
    assert tables['master6']['routes'][0]['dest'] == 'unreachable'
    pair = [r for r in routes if r['prefix'] == '10.0.0.0/24']
    assert len(pair) == 2 and sum(r['primary'] for r in pair) == 1
    attrs = next(r['attributes'] for r in pair if r['protocol'] == 'fixture')
    assert attrs['BGP.as_path'] == '65001'
    assert attrs['BGP.community'].split() == [f'(65001,{n})' for n in range(120)]
    count = query('show route count | json', client='birdcl')
    assert count['totals'] == doc['totals']
    assert all('routes' not in t for t in count['tables'])
    missing = query('show route 192.0.2.0/24 | json', rc=1)
    assert missing['ok'] is False and missing['tables'] == [] and 'Network not found' in missing['message']
    syn = query('show route where { | json', rc=1)
    assert syn['ok'] is False and 'syntax error' in syn['message']
    denied = query('disable fixture | json', restricted=True, rc=1)
    assert denied['ok'] is False and 'Access denied' in denied['message']
    # Unconverted command still returns valid JSON with proper quote escaping
    ev = query('eval "hello" | json')
    assert ev['ok'] is True and 'hello' in ev['message']
    # '||' is not a JSON suffix; the command fails as a text-mode parse error
    r = subprocess.run([build / 'birdc', '-s', ctl, 'show status || json'],
                       stdout=subprocess.PIPE, timeout=10)
    assert r.returncode == 1 and b'syntax error' in r.stdout

    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(ctl))
        with sock.makefile('rb') as f:
            assert f.readline().startswith(b'0001 ')
            sock.sendall(b'show route 10.0.0.0/24 all | json\nshow status\n')
            data = bytearray()
            while True:
                line = f.readline()
                assert line.endswith(b'\n') and len(line) <= 512
                data.extend(line[5:-1])
                if line.startswith(b'0000 '):
                    break
                assert line.startswith(b'1100-')
            assert len(json.loads(data)['tables'][0]['routes']) == 2
            assert f.readline().startswith(b'1000-BIRD ')


with tempfile.TemporaryDirectory() as tmp:
    ctl = Path(tmp) / 'bird.ctl'
    config = Path(tmp) / 'bird.conf'
    communities = ''.join(f'.add((65001,{n}))' for n in range(120))
    routes = '\n'.join(f'route 10.{n//256}.{n%256}.0/24 blackhole;' for n in range(1, 5000))
    config.write_text(f'''
        router id 192.0.2.1;
        ipv4 table alt4;
        mpls domain mdom {{
          label range r1 {{ start 100; length 100; }};
        }}
        protocol device {{ scan time 10; }}
        protocol bfd bfd1 {{}}
        protocol radv radv1 {{}}
        protocol rip rip1 {{ ipv4; }}
        protocol babel babel1 {{ ipv4; ipv6; }}
        protocol ospf v2 ospf1 {{
          ipv4 {{ import none; export none; }};
          area 0 {{
            interface "*" {{ stub; }};
          }};
        }}
        protocol pipe p1 {{
          table master4;
          peer table alt4;
          import none;
          export none;
        }}
        protocol static fixture {{
          ipv4;
          route 10.0.0.0/24 blackhole {{
            bgp_path.prepend(65001);
            bgp_community = -empty-{communities};
          }};
          {routes}
        }}
        protocol static alternate {{ ipv4; route 10.0.0.0/24 prohibit; }}
        protocol static six {{ ipv6; route 2001:db8::/32 unreachable; }}
    ''')
    with subprocess.Popen([build / 'bird', '-f', '-c', config, '-s', ctl], cwd=tmp) as daemon:
        try:
            deadline = time.monotonic() + 10
            while not ctl.exists():
                if daemon.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('BIRD failed to start')
                time.sleep(0.02)
            check()
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
