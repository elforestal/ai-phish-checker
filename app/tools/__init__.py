"""Read-only lookup tools for the agent.

Every tool takes a Link from Python's own link table (never a URL chosen by the
model), returns only allow-listed structured fields, and never opens the
submitted link itself. Live urlscan.io scans are the one exception, and only
when the feature is enabled and the visitor opted in.
"""
