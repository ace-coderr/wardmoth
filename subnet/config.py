"""Settlement windows: the single source for the validator, the scripts and the deployment.

A release is scored provisionally PROVISIONAL_HOURS after it was published, and settled for good
FINAL_HOURS after it was published, using every label that has arrived by then.
"""

PROVISIONAL_HOURS = 12
FINAL_HOURS = 168  # 7 days
