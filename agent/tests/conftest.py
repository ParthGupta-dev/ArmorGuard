import os

# Must be set before agent.governance.armoriq_client is first imported anywhere in the
# test session — that module picks mock-vs-real at import time based on this var, and
# these tests must never depend on (or accidentally hit) a real ArmorIQ deployment.
os.environ["ARMORIQ_MOCK"] = "true"
