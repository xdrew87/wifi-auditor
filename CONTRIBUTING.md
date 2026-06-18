# Contributing

Thanks for contributing.

## Before You Start

- Open an issue first for major changes.
- Keep changes focused and easy to review.
- Do not bundle unrelated fixes into one pull request.

## Local Development

```powershell
git clone https://github.com/xdrew87/wifi-auditor.git
cd wifi-auditor
py main.py
```

This project currently targets Windows because it relies on `netsh wlan`.

## Contribution Guidelines

- Preserve Windows compatibility.
- Keep the terminal UX simple and readable.
- Prefer small helper functions over large duplicated blocks.
- Avoid adding dependencies unless they are clearly justified.
- Do not commit generated files from `exports/` or `logs/`.

## Bug Reports

Good bug reports usually include:

- Windows version
- Python version
- Exact menu option used
- Expected behavior
- Actual behavior
- Relevant terminal output

## Pull Requests

Before opening a pull request:

1. Run a local syntax check.
2. Test the changed menu flow manually if the change affects runtime behavior.
3. Update `README.md` if the feature or usage changed.

## Areas That Need Help

- Locale-tolerant `netsh` parsing
- Better scan filtering and sorting
- Live refresh mode
- Optional command-line arguments
- Test coverage for parser helpers
