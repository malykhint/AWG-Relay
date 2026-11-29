#!/usr/bin/env python3
"""Combine two existing, dedicated INCY peer exports; never prints credentials."""
import argparse
import base64
import json
import os
from pathlib import Path

from package_profile import parse_ini, write_private


def build(fi_raw, nl_raw):
    fi_interface, _ = parse_ini(fi_raw)
    nl_interface, _ = parse_ini(nl_raw)
    if fi_interface['PrivateKey'] == nl_interface['PrivateKey']:
        raise ValueError('FI and NL must have different private keys')
    servers = []
    for name, raw in [('🇫🇮 Финляндия', fi_raw), ('🇳🇱 Нидерланды', nl_raw)]:
        # Normalize only the optional leading display-name comment.
        lines = raw.splitlines(keepends=True)
        if lines and lines[0].startswith('# Name'):
            raw = ''.join(lines[1:])
        raw = '# Name = ' + name + '\n' + raw
        servers.append({
            'name': name,
            'config': base64.urlsafe_b64encode(raw.encode()).decode().rstrip('='),
        })
    return {'type': 'amneziawg', 'version': 1, 'servers': servers}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fi', type=Path, required=True)
    parser.add_argument('--nl', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result = build(args.fi.read_text(), args.nl.read_text())
    write_private(args.output, json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('INCY payload created: two independent peers; URL publication is a separate step')


if __name__ == '__main__':
    main()
