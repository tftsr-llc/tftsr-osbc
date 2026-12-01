# Security policy

OSBC is a session border controller that can sit in the call path of public-safety (911) networks, so security reports are taken seriously.

## Reporting a vulnerability

**Please do not open a public issue or pull request for a security problem.**

Report it privately, in either of two ways:

- on GitHub, through **Security, Report a vulnerability** on this repository (private vulnerability reporting); or
- by e-mail to **support@tftsr.com**, with "OSBC security" in the subject.

Please include what you found, how to reproduce it (a configuration or a SIP trace is ideal), which version or commit, and what you think the impact is.

## What to expect

- an acknowledgement within **5 business days**;
- an assessment and, for a confirmed problem, a fix or a mitigation on a best-effort basis: this is an open-source project, there is no 24x7 support, and no service level is promised by this document (paid support terms are agreed with the owner and are not published here);
- credit in the release notes if you want it. There is no bug bounty.

Please give us a reasonable time to fix a problem before you publish it. We will not take legal action against research that is done in good faith, stays within your own systems or test setups, and does not harm anyone's calls or data.

## What counts

In scope: the code and configuration in this repository, the generated Kamailio and RTPEngine configuration, the packaging and the SBC image, the license-checking code, and the tools in `cmd/`.

Out of scope: the upstream projects themselves (Kamailio, RTPEngine and the other components listed in `THIRD_PARTY_LICENSES.md`: report those to their maintainers, and tell us if our configuration makes a problem worse), denial of service by sheer traffic volume against an unprotected deployment, and findings that need an attacker to already have root on the SBC.

## Supported versions

There is no release yet. Until there is, fixes go to `main`; once there are releases, the latest release and `main` are supported.
