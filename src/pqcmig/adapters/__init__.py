"""One module per system the tool can migrate. Everything specific to nginx, OpenSSH and so on lives in its module.

An adapter module has:
  PRODUCTS                          products whose version limits it (keys of `requires` in the policy)
  KINDS                             kinds of action it makes
  propose(planner, finding) -> bool  dispose of a finding, adding actions; False leaves it to the policy's default
  allowed(ctx, action) -> bool       independent check of an action's values, run again right before execution
  apply(root, action) -> set[str]    carry out an action; returns the files it may have changed
  jobs(ctx, plan, actions, phase)    live checks that must pass once `phase` is done (0 is before any change)
"""
from . import kafka, nats, nginx, openssh, pki, signing

ADAPTERS = {"nginx": nginx, "openssh": openssh, "pki": pki, "signing": signing, "nats": nats, "kafka": kafka}
