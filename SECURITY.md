# Reporting problems

For a sensitive problem, use the hosting repository's private vulnerability reporting feature if enabled, or contact the maintainer privately through their published profile. Keep confidential SBOMs, local paths, credentials and customer data out of public issues.

For a merge discrepancy, include the CLI version, platform, exit code and a minimal synthetic example. Include the expected identity or route and the observed finding code. Inspect generated HTML and JSON before sharing them. Both include input paths and component metadata.

The checker handles local files and reports declared relationships. Apply input and resource limits when running it on large or untrusted documents. Include the output of `sbomguard --version` and the policy you used when reporting a problem.
