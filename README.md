# Private SSH on AWS with Tailscale

**Can the same operator reach a private EC2 instance as `demo` and be refused as `root`?** This lab separates network reachability from permission to use a Linux account. It includes an AWS CloudFormation template, a Tailscale policy with tests and a Python verifier.

## Start offline

Use Python 3.10+ from this folder. On Windows, use `py -3` in place of `python3`.

```sh
python3 verify.py
python3 -m unittest -v
```

No AWS account or Tailscale client is needed for these checks. The verifier checks the shape of this specific template and policy. Unit tests change one assumption at a time and use synthetic CLI responses. A timeout during the root login must produce an inconclusive result.

| Question | Check | Failure worth catching |
| --- | --- | --- |
| Is the host private? | EC2 network interface, public address associations and inbound rules | A public address on a second private IP |
| Can the operator reach the SSH service? | Grant from the operator group to the server tag on TCP 22 | A second grant broadens reachability |
| Which account may they use? | Tailscale SSH check for `demo`, explicit negative test for `root` | Login as root succeeds or the server simply stops responding |

### What I observed

In my July 2026 lab the demo login succeeded, the host reported no public IPv4 address, and Tailscale returned a policy denial for root. I kept the original machine details and logs private. This public edition uses an existing subnet and interactive enrolment to keep credentials out of instance user data. It has been tested offline. The July result applies to the earlier deployment.

## Optional live exercise

**Use only an isolated account and test tailnet you control.** EC2, EBS and network services can incur charges. The template creates an instance and security group. It uses your existing networking and instance profile. The security group permits outbound IPv4, so use a dedicated sandbox without access to sensitive systems.

1. **Prepare the sandbox.** Use an IPv4-only private subnet with DNS and outbound internet connectivity, an existing EC2 instance profile restricted to Systems Manager, and a region that supports the Ubuntu image parameter and `t3.micro`. Check [Session Manager prerequisites](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-prerequisites.html). Keep Session Manager access limited to the person setting up the lab. It is a separate administrative path.
2. **Set the test policy.** In a disposable tailnet, save your previous policy privately. In a local copy of [policy.example.json](policy.example.json), replace `operator@example.com` with the identity of your test user. Review the entire policy in the Tailscale editor and check its embedded port and SSH tests before saving. Other grants are additive. Use a user-owned client and ensure no existing device is named `private-ssh-lab`. Never replace a shared tailnet policy with this example.
3. **Create the host.** In AWS CloudFormation, create a standard stack using [host.json](host.json). Choose the VPC, matching subnet and instance profile **name**. Review resources and cost first. After stack creation, find the instance ID under **Outputs**. In EC2, confirm the instance has no public address and its security group has zero inbound rules.
4. **Enrol interactively.** From the instance choose **Connect → Session Manager**. Confirm you are on the new host. Create the unprivileged account, then follow the official [Linux installation steps](https://tailscale.com/docs/install/linux) for Ubuntu 24.04. If prompted to run `tailscale up`, use the command below as an authorised tag owner and complete enrolment privately. Never put keys or login links in this repository.

```sh
sudo useradd --create-home --shell /bin/bash demo
sudo passwd --lock demo
# After installing Tailscale
sudo tailscale up --ssh --hostname=private-ssh-lab --advertise-tags=tag:lab-ssh
```

5. **Check the identity.** On your operator device, confirm the tailnet and the host tag in the admin console. With MagicDNS enabled and the Tailscale CLI installed, run `tailscale ssh demo@private-ssh-lab 'id -un'`. Complete the identity check. Expect `demo`.
6. **Verify both paths.** On that device, configure the AWS CLI for the correct account and region with `ec2:DescribeInstances` and `ec2:DescribeSecurityGroups`. Replace the example ID in the command with the stack output.

```sh
python3 verify.py --live i-0123456789abcdef0
```

The live check queries AWS, matches the demo account and expected private address, then requests a harmless `true` command as root on the same test host. Only a policy-specific refusal passes. An unfamiliar error message, an expired identity check or an unavailable client needs manual review. No SSH login result proves that all other administration paths are closed.

7. **Clean up.** Remove the lab machine from Tailscale, restore the previous test policy, delete the stack and verify deletion. Check that no lab storage or network resources you provisioned separately remain. The existing profile and subnet are outside the stack.

[Policy syntax and tests](https://tailscale.com/docs/reference/syntax/policy-file) · [How grants combine](https://tailscale.com/docs/features/access-control/grants/grants-explained) · [AWS network interfaces](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-ec2-instance-networkinterface.html) · [VPC pricing](https://aws.amazon.com/vpc/pricing/)

## Trace the two access decisions

```mermaid
flowchart TD
    U["Operator identity"] --> G{"TCP 22 grant"}
    G -->|Missing| N["No network access"]
    G -->|Present| A{"SSH account policy"}
    A -->|demo after check| D["Confirm user and private IP"]
    A -->|root| R["Require explicit policy denial"]
    A -->|Timeout| T["Inconclusive"]
    S["Separate AWS operator"] -.->|Session Manager| E["Private EC2 instance"]
    D --> E
```

I treat administrative access through Session Manager separately. Passing the two SSH checks alone cannot close that route. A reviewer would need to examine its IAM permissions and session records independently.

| Observation | What to verify before claiming success |
| --- | --- |
| Neither login returns | Instance state, enrolment, name resolution and network grant |
| The demo user logs in on another host | Stop and match the CloudFormation output, instance address and tailnet name |
| Root times out | Repeat the positive control. Record the negative check as inconclusive until the policy responds |
| Root can log in | Pause the exercise and review all applicable SSH rules and group membership in the isolated tailnet |

[Automated checks](https://github.com/minder1986/tailscale-aws-private-ssh/actions)

---

[Chris MINDER](https://github.com/minder1986) · Personal lab. AI assisted with the public adaptation, documentation and test cases.
