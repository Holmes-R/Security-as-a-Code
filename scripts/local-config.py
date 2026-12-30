"""Render isolated development identity settings; never edit the checked-in realm."""
import json
import sys
from pathlib import Path


def render(destination, web_port, identity_port):
    ports = [int(web_port), int(identity_port)]
    if any(not 1024 <= port <= 65535 for port in ports) or ports[0] == ports[1]:
        raise ValueError('distinct unprivileged ports required')
    root = Path(__file__).resolve().parents[1]
    destination.mkdir(parents=True, exist_ok=True)
    realm = json.loads((root / 'deploy/realm.json').read_text())
    client = next(c for c in realm['clients'] if c['clientId'] == 'appsec-local')
    client['redirectUris'] = [f'http://localhost:{ports[0]}/oauth2/callback']
    client['webOrigins'] = [f'http://localhost:{ports[0]}']
    (destination / 'realm.json').write_text(json.dumps(realm, indent=2)+'\n')
    gateway = (root / 'deploy/oauth2-proxy.cfg').read_text()
    gateway = gateway.replace('http://localhost:4180', f'http://localhost:{ports[0]}').replace('http://localhost:8080', f'http://localhost:{ports[1]}')
    gateway += f'\ncookie_name = "_appsec_{ports[0]}"\n'
    (destination / 'oauth2-proxy.cfg').write_text(gateway)


if __name__ == '__main__':
    render(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
