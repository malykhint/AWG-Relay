#!/usr/bin/env python3
"""Offline structural checks. No network, server mutations or real credentials."""
import base64
import configparser
import ipaddress
import json
from pathlib import Path
import re
import struct
import zlib
import unicodedata
from urllib.parse import unquote
import xml.etree.ElementTree as ET

from package_profile import encode_profile, make_profile, parse_ini
from build_incy_subscription import build


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'templates'
TOKEN = re.compile(r'__[A-Z0-9_]+__')
FIXTURE = {
    'BRANCH': 'nl',
    'REVERSE_PORT': '14445',
    'REVERSE_PORT_REGEX': '14445',
    'AWG_PORT': '51833',
    'SSH_PORT': '22',
    'CHISEL_SERVER_PORT': '18085',
    'MSK_DOMAIN': 'msk.example.com',
    'CLIENT_DOMAIN': 'connect.example.com',
    'MSK_PANEL_DOMAIN': 'panel.msk.example.com',
    'EXIT_PANEL_DOMAIN': 'panel.nl.example.com',
    'ACME_DOMAINS': 'msk.example.com panel.msk.example.com',
    'FI_IP': '198.51.100.20',
    'NL_IP': '203.0.113.30',
    'MSK_IP': '192.0.2.10',
    'EXIT_IP': '203.0.113.30',
    'ADMIN_CIDR': '192.0.2.100/32',
    'EXIT_LABEL': '🇳🇱 Нидерланды',
    'PROFILE_NAME': '🇳🇱 Нидерланды · test',
    'CLIENT_ADDRESS': '10.205.0.2/32',
    'OBFUSCATION_FIELDS_FROM_PANEL': 'Jc = 4\nJmin = 40\nJmax = 70',
    'AWG_CONTAINER_ID': 'amnezia-awg',
    'AWG_PROTOCOL_OBJECT_KEY': 'awg',
    'CLIENT_PROTOCOL_VERSION': '2',
    'LAST_CONFIG_JSON_STRING': json.dumps(json.dumps({'config': 'TEST_ONLY'})),
    'VLESS_UUID': '00000000-0000-4000-8000-000000000001',
    'SERVICE_SUB_ID': 'TEST_ONLY_SUB_ID',
    'REALITY_SHORT_ID': '0123456789abcdef',
    'REALITY_SERVER_NAME': 'www.example.com',
    'REALITY_PRIVATE_KEY': 'TEST_ONLY_NOT_A_KEY',
    'REALITY_PUBLIC_KEY': 'TEST_ONLY_NOT_A_KEY',
    'CLIENT_PRIVATE_KEY': 'TEST_ONLY_FI_KEY',
    'AWG_SERVER_PUBLIC_KEY': 'TEST_ONLY_SERVER_KEY',
    'AWG_PRESHARED_KEY': 'TEST_ONLY_PSK',
    'ADGUARD_BCRYPT_HASH': 'TEST_ONLY_NOT_A_HASH',
    'RELAY_AUTH_USER': 'relay-nl',
    'RELAY_AUTH_PASSWORD': 'TEST_ONLY_NOT_A_PASSWORD',
    'CHISEL_FINGERPRINT': 'TEST_ONLY_FINGERPRINT',
    'SUBSCRIPTION_TOKEN': 'TEST_ONLY_NOT_A_TOKEN',
    'PANEL_BACKEND_IP': '172.21.0.1',
    'PANEL_CA_PATH_IN_CADDY': '/config/panel.crt',
    'FI_AWG_INI_BASE64URL': 'VEVTVF9PTkxZ',
    'NL_AWG_INI_BASE64URL': 'VEVTVF9PTkxZ',
}


def render(text):
    result = TOKEN.sub(lambda match: FIXTURE[match.group()[2:-2]], text)
    assert not TOKEN.search(result)
    return result


def heading_anchors(text):
    anchors = set()
    counts = {}
    for heading in re.findall(r'^#{1,6} (.+)$', text, re.MULTILINE):
        slug = ''.join(c for c in heading.lower() if c in '-_ ' or unicodedata.category(c)[0] in 'LN').replace(' ', '-')
        index = counts.get(slug, 0)
        counts[slug] = index + 1
        anchors.add(slug if index == 0 else f'{slug}-{index}')
    return anchors


ORIGINAL_DOMAIN = re.compile(r'(?i)(?<![a-z0-9-])(?:[a-z0-9-]+\.)*(?:linuxops\.ru|nucleia\.ru)(?![a-z0-9.-])')


def main():
    assert ORIGINAL_DOMAIN.search('https://panel.nucleia.ru/control/')
    assert ORIGINAL_DOMAIN.search('LINUXOPS.RU')
    assert not ORIGINAL_DOMAIN.search('https://example.com/')
    json_count = 0
    for path in TEMPLATES.rglob('*'):
        if not path.is_file():
            continue
        text = path.read_text()
        if path.name.endswith(('.json', '.json.in')) or path.name == 'AdGuardHome.yaml.in':
            json.loads(render(text))
            json_count += 1
        if path.suffix == '.in':
            render(text)

    msk = json.loads((TEMPLATES / 'xray/msk-rules.json').read_text())
    assert msk[0]['port'] == '53' and msk[1]['port'] == '53'
    assert msk[2]['outboundTag'] == 'vpn-block'
    assert msk[3]['outboundTag'] == 'moscow-direct'
    assert msk[-2]['outboundTag'] == 'exit-fi'
    assert msk[-1]['outboundTag'] == 'exit-nl'
    assert 'domain:ru' in msk[3]['domain']

    for branch, reverse in [('fi', 14444), ('nl', 14445)]:
        FIXTURE.update(BRANCH=branch, REVERSE_PORT=str(reverse), REVERSE_PORT_REGEX=str(reverse))
        outbound = json.loads(render((TEMPLATES / 'xray/msk-outbound.json.in').read_text()))
        inbound = json.loads(render((TEMPLATES / 'xray/exit-inbound.json.in').read_text()))
        rules = json.loads(render((TEMPLATES / 'xray/exit-rules.json.in').read_text()))
        assert outbound['settings']['vnext'][0]['address'] == '127.0.0.1'
        assert outbound['settings']['vnext'][0]['port'] == reverse
        assert inbound['listen'] == '127.0.0.1'
        assert inbound['settings']['clients'][0]['id'] == outbound['settings']['vnext'][0]['users'][0]['id']
        assert rules[0]['port'] == '53' and rules[1]['outboundTag'] == 'exit-block'
        assert rules[2]['outboundTag'] == 'exit-direct'
        auth = json.loads(render((TEMPLATES / 'chisel/auth.json.in').read_text()))
        acl = next(iter(auth.values()))[0]
        assert re.fullmatch(acl, 'R:127.0.0.1:' + str(reverse))
        assert not re.fullmatch(acl, 'R:0.0.0.0:' + str(reverse))
        assert not re.fullmatch(acl, 'R:127.0.0.1:22')

    adguard = json.loads(render((TEMPLATES / 'adguard/AdGuardHome.yaml.in').read_text()))
    assert adguard['dns']['bind_hosts'] == ['127.0.0.1']
    assert adguard['dns']['port'] == 5353
    assert adguard['http']['address'] == '127.0.0.1:3000'
    for path in (TEMPLATES / 'systemd').glob('*.in'):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(render(path.read_text()))
        assert parser['Service']['Restart'] == 'always'

    raw_fi = render((TEMPLATES / 'client/awg.conf.in').read_text())
    raw_nl = raw_fi.replace('TEST_ONLY_FI_KEY', 'TEST_ONLY_NL_KEY')
    parse_ini(raw_fi)
    for invalid in ('', '[Other]\nFoo = bar', raw_fi + '\n[Peer]\n', raw_fi + '\n[Other]\nFoo = bar'):
        try:
            parse_ini(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError('Malformed INI accepted')
    assert 'Endpoint = connect.example.com:' in raw_fi
    assert 'Endpoint = panel.' not in raw_fi
    inventory = json.loads((TEMPLATES / 'inventory.example.json').read_text())
    assert inventory['msk']['client_domain'] == FIXTURE['CLIENT_DOMAIN']
    assert inventory['msk']['domain'] == FIXTURE['MSK_DOMAIN']
    assert inventory['msk']['client_domain'] != inventory['msk']['panel_domain']
    profile = make_profile(raw_fi, '🇫🇮 Финляндия', 'amnezia-awg', 'awg', '2')
    packed = encode_profile(profile).strip()[6:]
    decoded = base64.urlsafe_b64decode(packed + '=' * (-len(packed) % 4))
    body = zlib.decompress(decoded[4:])
    assert len(body) == struct.unpack('!I', decoded[:4])[0]
    restored = json.loads(body)
    assert restored['name'] == restored['displayName'] == restored['description']
    assert json.loads(restored['containers'][0]['awg']['last_config'])['config'] == raw_fi
    subscription = build(raw_fi, raw_nl)
    assert len(subscription['servers']) == 2
    try:
        build(raw_fi, raw_fi)
    except ValueError:
        pass
    else:
        raise AssertionError('Shared peer key was not rejected')

    links = 0
    for path in ROOT.rglob('*.md'):
        if any(part in {'.git', '.openclaw', '.venv'} for part in path.relative_to(ROOT).parts):
            continue
        for target in re.findall(r'\]\(([^)]+)\)', path.read_text()):
            if '://' in target:
                continue
            filename, _, fragment = unquote(target).partition('#')
            destination = (path.parent / filename).resolve() if filename else path.resolve()
            assert destination.is_relative_to(ROOT) and destination.is_file(), f'Broken link in {path.relative_to(ROOT)}: {target}'
            if fragment and destination.suffix == '.md':
                assert fragment in heading_anchors(destination.read_text()), f'Broken heading link: {target}'
            links += 1
    diagrams = 0
    for path in (ROOT / 'docs/diagrams').glob('*.svg'):
        svg = path.read_text().strip()
        ET.fromstring(svg)
        html = path.with_suffix('.html').read_text()
        assert svg == re.search(r'<svg\b.*?</svg>', html, re.DOTALL).group(), f'SVG/HTML mismatch: {path.name}'
        assert not re.search(r'<script\b|<foreignObject\b|(?:href|src)=[\"\']https?://', svg, re.IGNORECASE), 'Non-local or active SVG content'
        diagrams += 1
    assert diagrams == 5
    license_text = (ROOT / 'LICENSE').read_text()
    assert 'CC0 1.0 Universal' in license_text and '4. Limitations and Disclaimers.' in license_text
    assert '.openclaw/' in (ROOT / '.gitignore').read_text()
    # Only documentation-reserved public server addresses may occur in the kit.
    allowed_public = {ipaddress.ip_address(ip) for ip in ['1.1.1.1', '9.9.9.9', '0.0.0.0']}
    reserved = [ipaddress.ip_network(s) for s in ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '10.0.0.0/8', '127.0.0.0/8', '172.16.0.0/12']]
    for path in ROOT.rglob('*'):
        if not path.is_file() or any(part in {'.git', '.openclaw', '__pycache__', '.venv'} for part in path.parts):
            continue
        text = path.read_text()
        if path.suffix != '.py':
            assert not re.search(r'/(?:home/nowl|Users/[^/]+)/', text), 'Personal filesystem path in public kit'
            assert not re.search(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', text), 'Private key material in public kit'
            assert not ORIGINAL_DOMAIN.search(text), f'Original infrastructure domain in {path.relative_to(ROOT)}'
        if path.suffix in {'.md', '.html', '.svg'}:
            assert not any(c in text for c in ('\u2014', '\u2013')), f'Long dash in {path.relative_to(ROOT)}'
        for value in re.findall(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])', text):
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            assert address in allowed_public or any(address in network for network in reserved), 'Unexpected public IP in public kit'
    print(f'PASS: {json_count} JSON templates; FI/NL routing and ACL; DNS binds; native round-trip; INCY key separation; {links} local links and anchors; {diagrams} SVG/HTML pairs; CC0; address/domain scan')
    print('NOT TESTED: live deployment, service parsers, app import, throughput, failover and reboot')


if __name__ == '__main__':
    main()
