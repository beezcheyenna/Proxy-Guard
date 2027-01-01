"""Only the import-safe unittest modules participate in pytest collection."""
# Historical sources may perform work at import time in a lab.
collect_ignore = ['history']
collect_ignore_glob = [
    'host/*', 'network/*', 'packaging/*', 'vm/*', 'unit/*_test.py'
]
