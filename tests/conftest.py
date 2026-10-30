import os

# Before any app import. Assigned, not setdefault: a shell may export it empty.
os.environ["SAFETY_NODE_TOKEN"] = "test-token"
