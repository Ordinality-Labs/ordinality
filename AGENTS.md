<!-- entire-agent:begin -->
Read .entire/agent-guide.md for this repository's workflow, source inspection, and verification guidance.
@.entire/agent-guide.md
<!-- entire-agent:end -->

## Local CI checks

- Verify all external GitHub Actions in `.github/workflows/` and `actions/` are pinned to 40-character commit SHAs:
  ```sh
  python3 scripts/check-action-pins.py
  ```

