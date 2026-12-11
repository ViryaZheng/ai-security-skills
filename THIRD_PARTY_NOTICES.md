# Third-Party Open Source Notices

This solution package wraps and integrates the following third-party open-source software in compliance with its license terms:

## Strix (`usestrix/strix`)
- **Upstream Repository**: https://github.com/usestrix/strix
- **Bundled Commit**: `826bd575af73700d822b5cf33ebd58c8807aede5` (v1.8.0)
- **License**: Apache License, Version 2.0 (Apache-2.0). Copyright OmniSecure Inc.
- **Usage**: Complete upstream source (`strix/`, `containers/`, `pyproject.toml`, `uv.lock`, `LICENSE`) is bundled unmodified under `skills/whitebox-deep-audit/strix/` and `skills/blackbox-deep-audit/strix/` so each skill can be distributed and installed standalone (including against enterprise private PyPI mirrors). Invoked with telemetry explicitly disabled (`STRIX_TELEMETRY=false`).
- **License Text**: Included verbatim at `skills/whitebox-deep-audit/strix/LICENSE` and `skills/blackbox-deep-audit/strix/LICENSE`, and available at https://www.apache.org/licenses/LICENSE-2.0.
