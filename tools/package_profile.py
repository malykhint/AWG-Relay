#!/usr/bin/env python3
"""Wrap an existing AWG export; does not generate keys or configure a server."""
import argparse
import base64
import json
import os
from pathlib import Path
import struct
import zlib


def parse_ini(raw):
    sections = {}
    current = None
    for original in raw.splitlines():
        line = original.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            current = line[1:-1]
            if current not in ('Interface', 'Peer') or current in sections:
                raise ValueError('Only one Interface and one Peer are supported')
            sections[current] = {}
            continue
        if current is None or '=' not in line:
            raise ValueError('Invalid INI structure; input contents withheld')
        key, value = line.split('=', 1)
        key, value = key.strip(), value.strip()
        if key in sections[current]:
            raise ValueError('Duplicate INI field; input contents withheld')
        sections[current][key] = value
    if set(sections) != {'Interface', 'Peer'}:
        raise ValueError('Exactly one Interface and one Peer are required')
    interface, peer = sections['Interface'], sections['Peer']
    for key in ('PrivateKey', 'Address', 'DNS'):
        if not interface.get(key):
            raise ValueError('Missing required Interface field: ' + key)
    for key in ('PublicKey', 'Endpoint', 'AllowedIPs'):
        if not peer.get(key):
            raise ValueError('Missing required Peer field: ' + key)
    return interface, peer


def make_profile(raw, name, container, protocol_key, protocol_version):
    interface, peer = parse_ini(raw)
    host, port = peer['Endpoint'].rsplit(':', 1)
    if not host or not 1 <= int(port) <= 65535:
        raise ValueError('Invalid endpoint')
    dns = [item.strip() for item in interface['DNS'].split(',') if item.strip()]
    if not dns:
        raise ValueError('No DNS address in input')
    last = {
        'config': raw,
        'hostName': host,
        'port': int(port),
        'client_priv_key': interface['PrivateKey'],
        'client_ip': interface['Address'],
        'server_pub_key': peer['PublicKey'],
        'mtu': interface.get('MTU', '1280'),
        'persistent_keep_alive': peer.get('PersistentKeepalive', '25'),
        'allowed_ips': [item.strip() for item in peer['AllowedIPs'].split(',')],
    }
    if 'PresharedKey' in peer:
        last['psk_key'] = peer['PresharedKey']
    # Keep raw INI authoritative; preserve extra AWG fields without guessing types.
    for key, value in interface.items():
        if key not in ('PrivateKey', 'Address', 'DNS', 'MTU'):
            last[key] = value
    profile = {
        'containers': [{
            'container': container,
            protocol_key: {
                'last_config': json.dumps(last, ensure_ascii=False),
                'isThirdPartyConfig': True,
                'port': port,
                'transport_proto': 'udp',
                'protocol_version': protocol_version,
            },
        }],
        'defaultContainer': container,
        'description': name,
        'name': name,
        'displayName': name,
        'nameOverriddenByUser': True,
        'hostName': host,
        'dns1': dns[0],
        'dns2': dns[1] if len(dns) > 1 else dns[0],
    }
    return profile


def encode_profile(profile):
    body = json.dumps(profile, ensure_ascii=False).encode()
    packed = struct.pack('!I', len(body)) + zlib.compress(body)
    encoded = base64.urlsafe_b64encode(packed).decode().rstrip('=')
    decoded = base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4))
    restored = zlib.decompress(decoded[4:])
    if struct.unpack('!I', decoded[:4])[0] != len(restored):
        raise ValueError('Length round-trip failed')
    if json.loads(restored) != profile:
        raise ValueError('JSON round-trip failed')
    return 'vpn://' + encoded + '\n'


def write_private(path, value):
    # O_EXCL refuses overwrite, including an existing symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as target:
        target.write(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--container', required=True)
    parser.add_argument('--protocol-key', required=True)
    parser.add_argument('--protocol-version', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if not args.name.strip():
        parser.error('Non-empty profile name required')
    raw = args.input.read_text(encoding='utf-8')
    profile = make_profile(raw, args.name, args.container, args.protocol_key, args.protocol_version)
    write_private(args.output, encode_profile(profile))
    print('Native import created; INI preserved; verify the target app import separately')


if __name__ == '__main__':
    main()
