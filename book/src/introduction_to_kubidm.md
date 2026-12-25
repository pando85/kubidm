# Introduction to Kubidm

Kubidm is an identity management server, acting as an authority on account information, authentication and authorisation
within a technical environment.

<img src="images/crab-idle.webp" alt="The Kubidm mascot, an orange crab with a green sash and a keyhole badge" width="200">

The intent of the Kubidm project is to:

- Provide a single source of truth for authorisation and authentication.
- Make system, network, application and web authentication easy and accessible.
- Be secure and reliable by default, aiming for the highest levels of quality and stability.
- Be straightforward to automate and reconcile through machine-oriented operational interfaces.

## Why do I want Kubidm?

Whether you work in a business, a volunteer organisation, or are an enthusiast who manages their personal services, you
need methods of authenticating and identifying to your systems. These systems also need to determine what authorisation
and privileges you have while accessing them.

We've probably all been in workplaces where you end up with multiple accounts on various systems - one for a
workstation, different SSH keys for different tasks, maybe some shared account passwords. Not only is it difficult for
people to manage all these different credentials and what they have access to, but it also means that sometimes these
credentials have more access or privilege than they require. In the worst case this can lead to weak credentials
(`corpname123` is a common example) or credentials that are disclosed via git repos.

Kubidm solves this problem by acting as a central authority of accounts in your organisation. This allows each account
to associate many devices and strong credentials with different privileges. An example of how this looks:

```mermaid
graph LR;
	device@{ shape: circle, label: "Your Device" };

	ssh@{ shape: processes, label: "SSH Servers" };
	website@{ shape: processes, label: "Websites" };
	wifi@{ shape: processes, label: "Wifi / VPN" };
	radius@{ shape: div-rect, label: "RADIUS Server" };

	kubidm@{ shape: lin-cyl, label: "Kubidm" };

	device-- Trusts OAuth -->website;
	website-- Reads User Data -->kubidm;
	device-- OAuth -->kubidm;

	device-- SSH -->ssh;
	ssh-- Retrieve SSH Keys -->kubidm;

	device-- Login to -->wifi;
	wifi-- RADIUS Credentials -->radius;
	radius-- Verifies Credentials -->kubidm;
```

A key design goal is that you authenticate with your device in some manner, and then your device will continue to
authenticate you in the future. Each of these different types of credentials, from SSH keys, application passwords,
RADIUS passwords and others, are "things your device knows" or "things your device has". Each credential has limited
capability and scope, and can only access that exact service or resource.

This helps improve security; a compromise of the service or the network transmission does not grant you unlimited access
to your account and all its privileges. As the credentials are specific to a device, if a device is compromised you can
revoke its associated credentials. If a specific service is compromised, only the credentials for that service need to
be revoked.

Due to this model, and the design of Kubidm to centre the device and to have more per-service credentials, workflows and
automation are added or designed to reduce human handling.

The same automation-first principle applies to operating Kubidm itself. Kubidm owns identity, database, replication, and
recovery correctness, while deployment-level policy and reconciliation can be delegated to an external control plane.
See the [Operational Model](operational_model.md) for how this boundary applies to simple and distributed deployments.

## For Developers

Looking for the `rustdoc` documentation for the libraries themselves?
[Click here!](https://pando85.github.io/kubidm/master/rustdoc/kubidm_client/)
