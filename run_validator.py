#!/usr/bin/env python3
"""Root entry point for the DNS delegation glue validator."""

from dns_delegation_glue_validator.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
