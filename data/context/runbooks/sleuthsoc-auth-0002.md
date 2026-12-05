---
rule_id: sleuthsoc-auth-0002
title: Remote interactive logon
benign_patterns:
  - IT-Ops administrators connecting from the jump host JUMP01 (10.0.5.10)
escalate_if:
  - The source is not a jump host
  - The account is not in an admin group
---
Check the source host against the asset inventory and the user's groups.
