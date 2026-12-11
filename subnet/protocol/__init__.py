"""Wire protocol between Wardmoth validators and miners.

Transport identity is btauth/1 (bittensor.http_auth). On top of it every
miner reply carries its own hotkey signature over a prediction commitment,
so a stored prediction can be verified by anyone, long after the HTTP
exchange, without trusting the validator.
"""
PROTOCOL = "wardmoth/1"
