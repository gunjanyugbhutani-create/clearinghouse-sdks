# Clearinghouse Python SDK

Python 3.11+ client for the Clearinghouse v3 sidecar, with zero runtime dependencies.

```python
from clearinghouse import ClearinghouseClient

client = ClearinghouseClient("http://127.0.0.1:8787")
print(client.health())
```

Pass an existing signed mandate through `mandate_token` when the sidecar requires one. Operator approval and admin methods require `admin_token`. See the repository README for tool-call examples and the included LICENSE for MIT terms.
