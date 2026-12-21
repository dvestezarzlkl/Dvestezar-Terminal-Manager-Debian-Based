from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from libs.app import post_update_sync as sync
from libs.app.scheduler_state import SchedulerStateError


class PostUpdateSyncTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.kw = {'path': root / 'pending.json', 'lock': root / 'guard.lock', 'owner_uid': os.getuid()}

    def test_persistent_retry_success_and_no_duplicate(self):
        sync.mark('a' * 40, **self.kw)
        first = sync.begin(now=1000, **self.kw)
        self.assertEqual(first.sha, 'a' * 40)
        self.assertIsNone(sync.begin(now=1599, **self.kw))
        retry = sync.begin(now=1600, **self.kw)
        self.assertEqual(retry.token, first.token)
        self.assertTrue(sync.complete(retry, **self.kw))
        self.assertIsNone(sync.begin(now=2200, **self.kw))

    def test_newer_update_is_not_cleared_by_old_sync(self):
        sync.mark('a' * 40, **self.kw)
        old = sync.begin(now=1000, **self.kw)
        sync.mark('b' * 40, **self.kw)
        self.assertFalse(sync.complete(old, **self.kw))
        self.assertEqual(sync.begin(now=1001, **self.kw).sha, 'b' * 40)

    def test_request_survives_fresh_process(self):
        sync.mark('a' * 40, **self.kw)
        code = ('import os,sys; from pathlib import Path; '
                'from libs.app.post_update_sync import begin; '
                'r=begin(path=Path(sys.argv[1]),lock=Path(sys.argv[2]),owner_uid=os.getuid(),now=1000); '
                'print(r.sha)')
        output = subprocess.check_output([sys.executable, '-c', code, str(self.kw['path']), str(self.kw['lock'])], text=True)
        self.assertEqual(output.strip(), 'a' * 40)

    def test_invalid_or_unsafe_marker_fails_closed(self):
        with self.assertRaises(SchedulerStateError):
            sync.mark('not-a-sha', **self.kw)
        sync.mark('a' * 40, **self.kw)
        self.kw['path'].chmod(0o644)
        with self.assertRaises(SchedulerStateError):
            sync.begin(now=1000, **self.kw)
