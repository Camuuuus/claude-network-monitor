"""Offline Windows tests. Never connect to public hosts or start Claude."""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import policy,guard,activation,shield,locations,route,live

class Discovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/'中文 文件夹'
        self.root.mkdir()

    def manifest(self,version='1.0.0.0',rel='app/Claude.exe'):
        family=policy.FAMILY
        package='Claude_'+version+'_x64__'+family.split('_')[1]
        root=self.root/package
        image=root/rel
        image.parent.mkdir(parents=True)
        image.touch()
        return dict(root=str(root),family=family,entry='Claude',package=package,file=rel)

    def test_registered_upgrade(self):
        first=self.manifest()
        second=self.manifest('2.0.0.0','new/app/Claude.exe')
        with patch.object(policy,'ps',side_effect=[json.dumps(first),json.dumps(second)]):
            a=policy.target()
            b=policy.target()
        self.assertNotEqual(policy.scope_key([a]),policy.scope_key([b]))
        self.assertIn('2.0.0.0',policy.summary([b]))
        self.assertIsInstance(activation.manager(b),activation.Manager)

    def test_invalid_registration_cannot_fall_through(self):
        good=self.manifest()
        for edit in (dict(file='../Claude.exe'),dict(file='bin/other.exe'),dict(entry='ClaudeDirect'),dict(family='fake')):
            with patch.object(policy,'ps',return_value=json.dumps(dict(good,**edit))),patch.object(policy,'legacy_target') as legacy:
                with self.assertRaises(RuntimeError): policy.target()
                legacy.assert_not_called()

    def test_classic_version_and_signature(self):
        for version in ['1.2.0','1.10.0']:
            folder=self.root/('app-'+version)
            folder.mkdir()
            (folder/'Claude.exe').touch()
        with patch.object(policy,'ps',return_value='NONE'),patch.object(policy,'legacy_roots',return_value=[self.root]):
            with patch.object(policy,'signed',side_effect=RuntimeError):
                with self.assertRaises(RuntimeError): policy.target()
            with patch.object(policy,'signed',return_value=True) as signed:
                image=policy.target()
                self.assertTrue(signed.call_args.kwargs['desktop'])
                self.assertIn('1.10.0',image)
                self.assertIsInstance(activation.manager(image),activation.Classic)

    def test_missing(self):
        with patch.object(policy,'ps',return_value='NONE'),patch.object(policy,'legacy_roots',return_value=[self.root]):
            with self.assertRaises(RuntimeError):policy.target()

    def test_inner_code_is_optional_and_checked(self):
        exe=policy.package_image(self.manifest())
        code=self.root/'bundle'/'code'
        with patch.object(policy,'CODE_ROOT',code):
            self.assertEqual(policy.images(exe),(exe,))
            image=code/'3.4.5'/'123456789abc'/'claude.exe'
            image.parent.mkdir(parents=True)
            image.touch()
            with patch.object(policy,'signed',return_value=True):
                self.assertEqual(len(policy.images(exe)),2)
            with patch.object(policy,'signed',side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):policy.images(exe)

    def test_new_session_rechecks_rules(self):
        image=policy.package_image(self.manifest())
        data=dict(exe=image,ip='192.0.2.1',name='demo',digest='fixture')
        with patch.object(guard,'fixed',return_value={}),patch.object(guard,'settings',return_value=data),\
             patch.object(guard,'ensure_stopped'),patch.object(guard,'log'),\
             patch.object(policy,'images',return_value=(image,)),patch.object(policy,'target',return_value=image),\
             patch.object(policy,'verify') as check,patch.object(route,'Transport'),\
             patch.object(guard,'start_client') as start,patch.object(route,'Gate') as gate:
            gate.return_value.stop.is_set.return_value=False
            gate.return_value.events.changed=''
            gate.return_value.enhanced=True
            check.return_value=0
            self.assertIsNone(guard.launch(data,lambda *_:False))
            start.assert_not_called()
            check.side_effect=[0,2]
            with self.assertRaises(RuntimeError):guard.launch(data,lambda *_:True)
            start.assert_not_called()
            check.side_effect=[0,0]
            guard.launch(data,lambda *_:True)
            start.assert_called_once()

    def test_candidate_core_change(self):
        file=self.root/'test mihomo.exe'
        file.write_bytes(b'inert test data')
        cfg=self.root/'config.yaml'
        cfg.write_text('fixture',encoding='utf8')
        with patch.object(locations,'ROOT',self.root),patch.object(locations,'FILE',self.root/'paths.json'):
            locations.save(str(cfg),str(file),lambda p:{'example':{}})
            self.assertEqual(locations.core(),file.resolve(strict=True))
            file.write_bytes(b'changed')
            with self.assertRaises(RuntimeError):locations.core()

    def test_offline_gateway(self):
        self.assertEqual(len(shield.selftest()),9)
        with self.assertRaises(ValueError):route.destination(b'CONNECT untrusted.invalid:443 HTTP/1.1')
        with self.assertRaises(ValueError):route.destination(b'CONNECT claude.ai.invalid:443 HTTP/1.1')

    def test_no_automatic_fallback(self):
        g=Mock()
        g.enhanced=True
        g.images=('test',)
        with patch.object(policy,'images',return_value=g.images),patch.object(activation,'registered'),\
             patch.object(activation,'manager') as manager,patch.object(guard,'log'):
            manager.return_value.__enter__.return_value.activate.side_effect=RuntimeError
            with self.assertRaises(RuntimeError):guard.start_client('test',g,time.monotonic()+5)
            manager.return_value.__enter__.return_value.activate.assert_called_once()

if __name__=='__main__':unittest.main()
