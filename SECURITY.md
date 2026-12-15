# Security

cfnrs reads templates and configuration files and prints findings; it makes no network calls and runs no code from the
templates it checks. A security problem is most likely a template that makes it crash, hang or use far more memory than
cfn-lint would.

Please report a security problem privately: **Security** tab › **Report a vulnerability**. Include the template (or the
smallest part of it that shows the problem), the command you ran and your system. You will get an answer within a few
days, and a fixed release as soon as the fix matches cfn-lint again.

Supported versions: the latest release.
