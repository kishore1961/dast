# bedrock/

**Confirmed dead code — recommended for removal.** These are standalone exploratory/
manual-test scripts for calling AWS Bedrock directly, written before `llm/bedrock.py`
(the real, consolidated Bedrock client used by both `main.py` and `main_attack.py` via
`llm/factory.py`) existed. Nothing in the working pipelines imports anything from this
directory.

- `basic.py`, `check_client.py`, `cyber_models.py`, `disc.py` — one-off scripts that
  each construct their own `boto3`/`requests`-based Bedrock client, duplicating
  `llm/bedrock.py`'s `BedrockClient`.
- `check_llama.py` — a connectivity smoke-test script; has the *correct* credential
  pattern (reads `AWS_BEARER_TOKEN_BEDROCK`/`AWS_SESSION_TOKEN` from the environment).
- `test_models.py` — despite the `test_` name, this is a print-based manual script with
  zero `assert` statements, not a real pytest test. It sits outside `tests/`'s
  `testpaths` so pytest never collects it anyway.

## Security fix applied this pass

`disc.py` and `test_models.py` both had the **same live AWS Bedrock bearer API key
hardcoded directly in source** (`API_KEY = "ABSK..."`), committed to git — a second
credential leak independent of the earlier `.env`-in-git finding. Both were fixed to
read the key from the environment instead (matching `check_llama.py`'s existing correct
pattern), consistent with `llm/bedrock.py`'s approach. **This does not remove the key
from git history — it should still be rotated.**

Not deleted per explicit instruction to leave files in place this pass, but every
capability here already exists, done better, in `llm/bedrock.py` — safe to remove
whenever approved.
