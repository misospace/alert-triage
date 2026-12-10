# Security Policy

## Reporting a vulnerability

Report suspected security vulnerabilities privately through **GitHub Private
Vulnerability Reporting**, which is enabled for this repository: open the
repository's **Security** tab and choose **Report a vulnerability**.

Do not open a public issue, discussion, or pull request with exploit details,
and do not disclose details publicly until a coordinated disclosure date has
been agreed where practical.

Reports are acknowledged within **3 business days** and receive an initial
triage or status response within **7 business days**. Remediation and
disclosure are coordinated privately with the reporter. Resolution time
depends on severity and complexity, so no fixed patch deadline is promised.

## Supported versions

- The `main` branch is supported.
- The most recent published release is supported; older releases are not
  guaranteed security fixes.

## Scope

alert-triage is a cluster-local Go service. It receives Alertmanager webhook
payloads, reads pods, events, and Flux resources from its own cluster API
server, records incident history, and posts digest embeds to Discord. It uses
a LiteLLM API key for narration and redacts sensitive values from gathered
evidence.

Reports that cross a security boundary are in scope, for example:

- leakage of secrets, credentials, or redacted evidence values into digests,
  logs, history files, or error output;
- the webhook endpoint or service exposing cluster data to unintended
  senders;
- alert or evidence content crossing a trust boundary and causing cluster
  mutation, repository writes, or issue filing;
- redaction failures that publish sensitive values from pod logs or events.

The distinction is impact, not whether a model was involved. Poor narrative
text with no boundary crossing is not a security vulnerability. Content that
crosses an authorization, secret, or cluster boundary is.

## Not security vulnerabilities

These belong in normal GitHub issues instead:

- poor or unhelpful model narration with no boundary crossing;
- noisy or duplicate incident grouping;
- ordinary CI failures;
- feature requests;
- ordinary bugs with no security impact.
