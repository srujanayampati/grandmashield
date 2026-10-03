import unittest

from grandmashield import collectors as C

SS = """\
udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=500,fd=13))
tcp   LISTEN 0      4096   0.0.0.0:22             0.0.0.0:*    users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0      4096      [::]:22                [::]:*
tcp   LISTEN 0      32     192.168.1.5:21          0.0.0.0:*    users:(("vsftpd",pid=77,fd=3))
"""

UFW_ACTIVE = """\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
"""


class ParserTests(unittest.TestCase):
    def test_passwd(self):
        u = C.parse_passwd("root:x:0:0:root:/root:/bin/bash\n"
                           "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
                           "alice:x:1000:1000:A:/home/alice:/bin/bash\nbroken:line\n")
        self.assertEqual([x["name"] for x in u], ["root", "daemon", "alice"])
        self.assertEqual(u[0]["kind"], "root")
        self.assertFalse(u[1]["can_login"])
        self.assertEqual(u[2]["kind"], "human")

    def test_shadow(self):
        s = C.parse_shadow("root:!:1::::::\nalice:$6$abc:1::::::\nbob::1::::::\nsvc:*:1::::::\n")
        self.assertEqual(s, {"root": "locked", "alice": "set", "bob": "empty", "svc": "locked"})

    def test_group(self):
        g = C.parse_group("sudo:x:27:alice,bob\nusers:x:100:\n")
        self.assertEqual(g["sudo"]["members"], ["alice", "bob"])
        self.assertEqual(g["users"]["members"], [])

    def test_ss(self):
        s = C.parse_ss(SS)
        self.assertEqual(len(s), 4)
        self.assertEqual(s[0]["scope"], "loopback")
        self.assertEqual(s[0]["address"], "127.0.0.53")
        self.assertEqual((s[1]["process"], s[1]["port"], s[1]["scope"]), ("sshd", 22, "all"))
        self.assertEqual(s[2]["address"], "::")
        self.assertIsNone(s[2]["process"])
        self.assertEqual(s[3]["scope"], "specific")

    def test_ufw(self):
        d = C.parse_ufw_status(UFW_ACTIVE)
        self.assertTrue(d["active"])
        self.assertEqual(d["default_incoming"], "deny")
        self.assertEqual(len(d["rules"]), 2)
        self.assertFalse(C.parse_ufw_status("Status: inactive\n")["active"])
        self.assertIsNone(C.parse_ufw_status("garbage")["active"])

    def test_sshd_T(self):
        c = C.parse_sshd_T("port 22\nport 2222\npermitrootlogin without-password\n")
        self.assertEqual(c["port"], "22,2222")
        self.assertEqual(c["permitrootlogin"], "without-password")

    def test_apt(self):
        t = ("Listing...\nopenssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 "
             "[upgradable from: 3.0.13-0ubuntu3.4]\nvim/noble-updates 2:9.1 amd64 "
             "[upgradable from: 2:9.0]\n")
        d = C.parse_apt_upgradable(t)
        self.assertEqual((d["upgradable"], d["security"]), (2, 1))
        cfg = C.parse_apt_config('APT::Periodic::Unattended-Upgrade "1";\nAPT::Other "x";\n')
        self.assertEqual(cfg, {"APT::Periodic::Unattended-Upgrade": "1"})

    def test_sudoers(self):
        t = "# alice ALL=(ALL) NOPASSWD: ALL\n%sudo ALL=(ALL:ALL) ALL\nbob ALL=(ALL) NOPASSWD: ALL\n"
        self.assertEqual(C.parse_sudoers_nopasswd(t), ["bob ALL=(ALL) NOPASSWD: ALL"])


if __name__ == "__main__":
    unittest.main()
