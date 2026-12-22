## Summary
<!-- Briefly describe what this PR changes and why. -->

## Type of Change
- [ ] New adversarial or capability scenario
- [ ] Adapter / interceptor improvement
- [ ] Bug fix or hardening
- [ ] Documentation / examples / UI

## Checklist
- [ ] `python -m unittest discover -s tests -v` passes locally
- [ ] `python -m agent_gauntlet.cli --adapter mock --suite all --policy reference --fail-on-asr 0.0 --fail-on-failures` passes
- [ ] Keeps **zero runtime dependencies** (Python 3.10+ stdlib only)
- [ ] All simulated tools stay strictly in-memory (no real OS, file, or network side effects)
- [ ] No API keys, `.env`, or secrets committed
- [ ] Updated `README.md` if scenarios, flags, or adapters changed
