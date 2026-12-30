import unittest
from unittest.mock import Mock, patch
from scripts import release_profile_v13 as r
from infra_deploy.protocol import Rejected


class WarmTests(unittest.TestCase):
    def test_warm_updates_exact_web_and_migrate_only(self):
        c = Mock()
        c.spec = {"health_url": "https://profile.techreview.io.vn/health", "health_timeout": 120}
        with patch.object(r, "database", return_value=("db-id", "mounts")), patch.object(r, "inspect", side_effect=["exited:0", r.NEW["images"]["migrate"], r.NEW["images"]["web"]]):
            r.warm(c, r.NEW, ("db-id", "mounts"), seed=True)
        commands = [call.args[0] for call in c.compose.call_args_list]
        self.assertEqual(commands[0], ["stop", "web"])
        self.assertEqual(commands[1][-1], "migrate")
        self.assertIn("portfolio:setup", commands[2])
        self.assertEqual(commands[3][-1], "web")
        self.assertTrue(all("--no-deps" in x for x in commands[1:]))
        c.check_route.assert_called_once_with(c.spec["health_url"], 120)

    def test_bad_migration_exit_never_starts_web(self):
        c = Mock()
        with patch.object(r, "database", return_value=("db-id", "mounts")), patch.object(r, "inspect", return_value="exited:1"):
            with self.assertRaises(Rejected):
                r.warm(c, r.NEW, ("db-id", "mounts"), seed=True)
        self.assertEqual(c.compose.call_count, 2)
        c.check_route.assert_not_called()

    def test_changed_database_refuses_before_stop(self):
        c = Mock()
        with patch.object(r, "database", return_value=("other", "mounts")):
            with self.assertRaises(Rejected):
                r.warm(c, r.NEW, ("db-id", "mounts"), seed=True)
        c.compose.assert_not_called()


if __name__ == "__main__":
    unittest.main()
