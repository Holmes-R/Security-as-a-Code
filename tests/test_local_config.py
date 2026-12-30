import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('local_config', 'scripts/local-config.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class LocalConfigTests(unittest.TestCase):
    def test_independent_ports_and_checked_in_files_unchanged(self):
        original = Path('deploy/realm.json').read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            for web, identity in [(4180, 8080), (14180, 18080)]:
                target = Path(directory) / str(web)
                module.render(target, web, identity)
                client = json.loads((target / 'realm.json').read_text())['clients'][0]
                self.assertEqual(client['redirectUris'], [f'http://localhost:{web}/oauth2/callback'])
                gateway = (target / 'oauth2-proxy.cfg').read_text()
                self.assertIn(f'http://localhost:{identity}/realms/appsec', gateway)
                self.assertIn(f'cookie_name = "_appsec_{web}"', gateway)
                self.assertIn('http://identity:8080/', gateway)
        self.assertEqual(Path('deploy/realm.json').read_bytes(), original)

    def test_invalid_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            for web, identity in [(80, 8080), (4180, 4180), (65536, 8080)]:
                with self.assertRaises(ValueError):
                    module.render(Path(directory), web, identity)
