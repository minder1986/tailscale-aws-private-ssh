"""Offline tests. AWS and Tailscale are never invoked."""
import json
from subprocess import CompletedProcess
from unittest import TestCase, main
from unittest.mock import patch
import verify


def result(code, stdout="", stderr=""):
    return CompletedProcess([], code, stdout, stderr)


class LabTests(TestCase):
    def setUp(self):
        self.stack = json.loads((verify.HERE / "host.json").read_text())
        self.policy = json.loads((verify.HERE / "policy.example.json").read_text())
        self.instance = {
            "State": {"Name": "running"},
            "Tags": [{"Key": "Name", "Value": "private-ssh-lab"}],
            "PrivateIpAddress": "10.0.0.9",
            "NetworkInterfaces": [{"PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.9"}],
                                   "Groups": [{"GroupId": "sg-example"}]}],
        }
        self.demo = result(0, "demo\n10.0.0.9\n")
        self.denied = result(1, stderr="tailnet policy does not permit SSH as root")

    def test_reference_files(self):
        verify.check_template(self.stack, self.policy)

    def test_reject_open_ingress(self):
        self.stack["Resources"]["NoIngress"]["Properties"]["SecurityGroupIngress"] = [{}]
        with self.assertRaisesRegex(ValueError, "Inbound"):
            verify.check_template(self.stack, self.policy)

    def test_reject_additive_rule(self):
        self.policy["grants"].append({"src": ["*"], "dst": ["*"], "ip": ["*"]})
        with self.assertRaisesRegex(ValueError, "network grant"):
            verify.check_template(self.stack, self.policy)

    def test_reject_root_grant(self):
        self.policy["ssh"][0]["users"].append("root")
        with self.assertRaisesRegex(ValueError, "SSH rule"):
            verify.check_template(self.stack, self.policy)

    def test_secondary_public_ip(self):
        self.instance["NetworkInterfaces"][0]["PrivateIpAddresses"].append(
            {"Association": {"PublicIp": "192.0.2.31"}})
        with self.assertRaisesRegex(ValueError, "Public IP"):
            verify.check_instance(self.instance)

    def test_wrong_host(self):
        with self.assertRaisesRegex(ValueError, "address"):
            verify.check_login(self.demo, self.denied, "10.0.0.10")

    def test_timeout_is_not_a_denial(self):
        with self.assertRaisesRegex(ValueError, "Inconclusive"):
            verify.check_login(self.demo, result(255, stderr="timeout"), "10.0.0.9")

    def test_root_success_fails(self):
        with self.assertRaisesRegex(ValueError, "root access"):
            verify.check_login(self.demo, result(0), "10.0.0.9")

    def test_simulated_end_to_end(self):
        replies = [result(0, json.dumps({"Reservations": [{"Instances": [self.instance]}]})),
                   result(0, json.dumps({"SecurityGroups": [{"IpPermissions": []}]})),
                   self.demo, self.denied]
        with patch("verify.command", side_effect=replies) as fake, patch("builtins.print"):
            verify.live("i-12345678")
        self.assertEqual(fake.call_count, 4)
        self.assertEqual(fake.call_args.args[-2:], ("root@private-ssh-lab", "true"))


if __name__ == "__main__":
    main()
