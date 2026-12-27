"""Static lab checks by default. Optional read-only checks against your own lab."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "private-ssh-lab"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_template(stack, policy):
    """Check this exact design, not arbitrary CloudFormation or Tailscale policies."""
    resources = stack["Resources"]
    require(set(resources) == {"Host", "NoIngress"}, "Unexpected infrastructure")
    host = resources["Host"]["Properties"]
    sg = resources["NoIngress"]["Properties"]
    require(not sg.get("SecurityGroupIngress"), "Inbound rule present")
    require("KeyName" not in host and "UserData" not in host, "Unexpected bootstrap or SSH key")
    require(host["MetadataOptions"]["HttpTokens"] == "required", "Require IMDSv2")
    require(host["BlockDeviceMappings"][0]["Ebs"]["Encrypted"] is True, "Unencrypted volume")
    interfaces = host["NetworkInterfaces"]
    require(len(interfaces) == 1 and interfaces[0]["AssociatePublicIpAddress"] is False,
            "Use a single interface without public IPv4")
    require(interfaces[0]["GroupSet"] == [{"Ref": "NoIngress"}], "Unexpected group")
    require(interfaces[0]["SubnetId"] == {"Ref": "PrivateSubnet"}, "Unexpected subnet")
    require(set(policy) == {"groups", "tagOwners", "grants", "ssh", "tests", "sshTests"},
            "Review additional access rules")
    link = {"src": ["group:ssh-operators"], "dst": ["tag:lab-ssh"]}
    require(policy["grants"] == [dict(link, ip=["tcp:22"])], "Check network grant")
    require(policy["ssh"] == [dict(link, action="check", users=["demo"])], "Check SSH rule")
    require(policy["tagOwners"] == {"tag:lab-ssh": ["autogroup:admin"]}, "Check tag owners")
    require(policy["sshTests"] == [{"src": "group:ssh-operators", "dst": ["tag:lab-ssh"],
                                     "check": ["demo"], "deny": ["root"]}], "Check SSH tests")
    require(policy["tests"] == [{"src": "group:ssh-operators", "accept": ["tag:lab-ssh:22"],
                                  "deny": ["tag:lab-ssh:80", "tag:lab-ssh:443"]}], "Check port tests")


def check_instance(instance):
    require(instance["State"]["Name"] == "running", "Instance is not running")
    require(any(t.get("Key") == "Name" and t.get("Value") == TARGET
                for t in instance.get("Tags", [])), "Unexpected EC2 Name tag")
    require(not instance.get("PublicIpAddress"), "Instance has a public IPv4 address")
    nics = instance["NetworkInterfaces"]
    require(len(nics) == 1 and not nics[0].get("Ipv6Addresses"), "Expected one IPv4 interface")
    require(not nics[0].get("Association") and not any(
        ip.get("Association") for ip in nics[0]["PrivateIpAddresses"]), "Public IP association")
    groups = nics[0]["Groups"]
    require(len(groups) == 1, "Unexpected number of security groups")
    return groups[0]["GroupId"]


def check_login(demo, root, expected_ip):
    require(demo.returncode == 0, "Demo login failed or the identity check is incomplete")
    lines = demo.stdout.splitlines()
    require("demo" in lines and expected_ip in demo.stdout.split(), "Wrong user or private address")
    require(root.returncode != 0, "Unexpected root access")
    message = (root.stderr + root.stdout).lower()
    require("tailnet policy does not permit" in message and "root" in message,
            "Inconclusive root check. Confirm an explicit policy denial, not a transport failure.")


def command(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)


def aws(operation, *args):
    result = command("aws", "ec2", operation, *args, "--output", "json", "--no-cli-pager")
    require(result.returncode == 0, "AWS read failed. Check account, region and read permissions.")
    return json.loads(result.stdout)


def live(instance_id):
    require(re.fullmatch(r"i-[a-f0-9]{8}(?:[a-f0-9]{9})?", instance_id), "Invalid instance ID")
    instance = aws("describe-instances", "--instance-ids", instance_id)["Reservations"][0]["Instances"][0]
    group = check_instance(instance)
    rules = aws("describe-security-groups", "--group-ids", group)["SecurityGroups"][0]
    require(rules["IpPermissions"] == [], "Security group has inbound rules")
    print("PASS  One IPv4 interface, no public IP, zero inbound security group rules")
    demo = command("tailscale", "ssh", "demo@" + TARGET, "id -un && hostname -I")
    require(demo.returncode == 0 and instance["PrivateIpAddress"] in demo.stdout.split()
            and "demo" in demo.stdout.splitlines(), "Confirm the target and complete the demo login first")
    root = command("tailscale", "ssh", "root@" + TARGET, "true")
    check_login(demo, root, instance["PrivateIpAddress"])
    print("PASS  Demo user and private IP matched. Root received a policy denial.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", metavar="INSTANCE_ID",
                        help="query AWS and check two SSH logins on your isolated lab host")
    args = parser.parse_args()
    try:
        files = ("host.json", "policy.example.json")
        check_template(*(json.loads((HERE / name).read_text(encoding="utf-8")) for name in files))
        print("PASS  Local template and policy match the lab design")
        if args.live:
            live(args.live)
        else:
            print("OFFLINE  No AWS or Tailscale connections made")
    except (KeyError, TypeError, IndexError, OSError, ValueError, subprocess.TimeoutExpired) as err:
        print(f"CHECK FAILED  {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
