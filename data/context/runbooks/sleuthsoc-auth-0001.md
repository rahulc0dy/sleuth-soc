---
rule_id: sleuthsoc-auth-0001
title: Remote interactive logon from a non-private address
benign_patterns:
  - Approved vendor access from an allowlisted range (check the allowlist and its expiry)
escalate_if:
  - The account is privileged or the host is high criticality
  - The source IP has a malicious threat-intel rating
  - New processes or outbound connections follow the logon within an hour
---
1. Confirm the logon (4624, type 10) and the source IP.
2. Look up the source IP in threat intel and the allowlist.
3. List processes the account started on the host after the logon.
4. Check for outbound connections and logons to other hosts (lateral movement).
