# Security policy

## Supported versions

gapwatch hasn't had a release yet. Until version 1.0, only the latest release (or the `main` branch, before the first release) gets security fixes.

## Reporting a vulnerability

**Please don't report security problems through public GitHub issues, discussions or pull requests.**

Use GitHub's private vulnerability reporting instead:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Describe the problem, how to reproduce it, and what an attacker could do with it.

You should get a reply within 7 days. Once the problem is confirmed, I'll work on a fix and agree with you on when to disclose it. With your permission, you'll be credited in the release notes.

## What counts as a vulnerability

gapwatch reads security settings and searches files for secrets, so these are especially important:

- gapwatch printing, logging or writing a secret it found without hiding it
- gapwatch changing anything on the machine (it's meant to be strictly read-only)
- gapwatch using the network during a scan, or sending data anywhere
- `update-data` accepting tampered or malicious vulnerability data
- a way to make gapwatch run code or read files it shouldn't, for example through a crafted file in a scanned folder

A check that misses a weakness or reports a false positive isn't a security vulnerability. Please open a normal issue for those.
